"""Remote mode: drive a running NovaScan server over its REST API.

For CI pipelines that should not run the scanner themselves. ``dast-scan --server URL``
maps the ordinary scan flags onto ``POST /quickscan`` (``--saved-target NAME`` onto
``POST /targets/{name}/scan`` instead), uploads any ``--openapi``/``--postman``/``--har``
file as the scan's API definition, polls ``GET /scans/{id}`` until the scan reaches a
terminal status, downloads the requested reports and applies the same ``--fail-on``
gate as a local scan. ``dast-scan remote status|wait|report|cancel`` scripts a scan
that already exists.

Exit codes match local mode, with these remote-specific mappings:
  2    HTTP 401/403 (token or role), 422/400/404 (the server's detail, verbatim),
       bad flags, a local-only flag in remote mode
  3    connection/TLS errors, server 5xx, scan status failed/refused/cancelled, --timeout;
       or the scan did not complete (stopped early, lost its login, never reached the
       target) and the gate did not trip. Reports are still downloaded first.
  0/1  status completed (or, with --allow-partial, a partial scan with a warning)
  130  interrupted (Ctrl-C); a scan this command started is cancelled first
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import ssl
import sys
import threading
import time
from collections.abc import Iterable
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from cli.main import (
    _SEV_RANK,
    _auth_headers_from_opts,
    _gate_tripped,
    _login_from_opts,
    _print_findings,
    _scope_from_target,
    add_connection_args,
    speed_from_opts,
)

TERMINAL_STATUSES = frozenset({"completed", "failed", "refused", "stopped", "cancelled"})
DEFAULT_TIMEOUT_S = 3600.0
POLL_INITIAL_S = 1.0
POLL_MAX_S = 10.0
# Consecutive transient poll failures (connection drop, 5xx) tolerated before giving
# up: an hour-long scan should not fail a build over one network blip.
MAX_TRANSIENT_POLL_ERRORS = 5
EXIT_INTERRUPTED = 130

REPORT_PATHS = {
    "json": "report.json",
    "sarif": "report.sarif",
    "html": "report.html",
    "junit": "report.junit",
    "pdf": "report.pdf",
}

# Indirection so tests can drive the poll loop without real waiting.
_sleep = time.sleep
_clock = time.monotonic


class RemoteError(Exception):
    """A failure with the exit code it maps to."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _Timeout(Exception):
    pass


def _err(message: str) -> None:
    print(message, file=sys.stderr)


# ------------------------------------------------------------------ connection
def _verify_from_opts(opts: argparse.Namespace) -> bool | ssl.SSLContext:
    if opts.insecure and opts.ca_bundle:
        raise RemoteError(2, "error: --insecure and --ca-bundle are mutually exclusive")
    if opts.insecure:
        _err(
            "WARNING: --insecure disables TLS certificate verification. The API token and "
            "every report can be intercepted by anyone on the network path. Use "
            "--ca-bundle for a private CA instead."
        )
        return False
    if opts.ca_bundle:
        try:
            return ssl.create_default_context(cafile=opts.ca_bundle)
        except (OSError, ssl.SSLError) as exc:
            raise RemoteError(2, f"error: cannot load --ca-bundle {opts.ca_bundle}: {exc}") from exc
    return True


def _token_from_opts(opts: argparse.Namespace) -> str | None:
    if opts.token:
        _err(
            "warning: --token on the command line lands in shell history and CI logs; "
            "set NOVASCAN_TOKEN instead."
        )
        return opts.token
    return os.environ.get("NOVASCAN_TOKEN") or None


def connect(opts: argparse.Namespace, server: str) -> RemoteClient:
    parts = urlsplit(server)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise RemoteError(2, f"error: --server must be an http(s) URL (got {server!r})")
    token = _token_from_opts(opts)
    verify = _verify_from_opts(opts)
    if token and parts.scheme == "http" and parts.hostname not in {"localhost", "127.0.0.1", "::1"}:
        _err("warning: sending the API token over plain http; use https for a remote server.")
    return RemoteClient(server, token, verify)


def _detail(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return resp.text.strip()[:500] or resp.reason_phrase
    detail = body.get("detail", body) if isinstance(body, dict) else body
    if isinstance(detail, str):
        return detail
    if isinstance(detail, list):  # FastAPI validation errors
        parts = []
        for item in detail:
            if isinstance(item, dict):
                loc = ".".join(str(x) for x in item.get("loc", [])[1:])
                parts.append(f"{loc}: {item.get('msg', '')}" if loc else str(item.get("msg")))
            else:
                parts.append(str(item))
        return "; ".join(parts)
    return json.dumps(detail)


class RemoteClient:
    def __init__(self, server: str, token: str | None, verify: bool | ssl.SSLContext) -> None:
        self.server = server.rstrip("/")
        self._token = token
        self._verify = verify
        headers = {"User-Agent": "novascan-cli"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._http = httpx.Client(
            base_url=self.server,
            headers=headers,
            verify=verify,
            timeout=httpx.Timeout(60.0, connect=10.0),
        )

    def fresh(self) -> RemoteClient:
        """A new connection pool — used to cancel after an interrupted request."""
        return RemoteClient(self.server, self._token, self._verify)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> RemoteClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- plumbing
    def _transport_error(self, exc: httpx.TransportError) -> RemoteError:
        msg = f"error: cannot reach NovaScan server {self.server}: {exc}"
        if "CERTIFICATE" in str(exc).upper():
            msg += " (TLS verification failed; for a private CA pass --ca-bundle PATH)"
        return RemoteError(3, msg)

    def _check(self, resp: httpx.Response, what: str, *, download: bool = False) -> None:
        code = resp.status_code
        if code < 400:
            return
        detail = _detail(resp)
        if code in {401, 403}:
            raise RemoteError(
                2, f"error: {what}: HTTP {code} ({detail}) — check NOVASCAN_TOKEN and its role"
            )
        if code in {400, 404, 409, 422} or (download and code in {501, 503}):
            # 501/503 on a download means the server cannot render that format (no
            # Chromium); local mode treats the missing PDF renderer as exit 2 as well.
            raise RemoteError(2, f"error: {what}: {detail}")
        raise RemoteError(3, f"error: {what}: HTTP {code} ({detail})")

    def _json(self, method: str, path: str, what: str, **kw: Any) -> Any:
        try:
            resp = self._http.request(method, path, **kw)
        except httpx.TransportError as exc:
            raise self._transport_error(exc) from exc
        self._check(resp, what)
        try:
            return resp.json()
        except ValueError as exc:
            raise RemoteError(3, f"error: {what}: server returned non-JSON") from exc

    @staticmethod
    def _scan(scan_id: str, suffix: str = "") -> str:
        return f"/scans/{quote(scan_id, safe='')}{suffix}"

    # -- API
    def health(self) -> dict:
        return self._json("GET", "/healthz", "health check")

    def quickscan(self, payload: dict) -> dict:
        return self._json("POST", "/quickscan", "starting the scan", json=payload)

    def scan_target(self, ref: str, payload: dict) -> dict:
        return self._json(
            "POST", f"/targets/{quote(ref, safe='')}/scan",
            f"starting a scan of saved target {ref!r}", json=payload,
        )

    def get_scan(self, scan_id: str) -> dict:
        return self._json("GET", self._scan(scan_id), f"fetching scan {scan_id}")

    def cancel(self, scan_id: str) -> dict:
        return self._json("POST", self._scan(scan_id, "/cancel"), f"cancelling scan {scan_id}")

    def findings(self, scan_id: str) -> list[dict]:
        return self._json("GET", self._scan(scan_id, "/findings"), "fetching findings")

    def diff(self, scan_id: str) -> dict:
        return self._json("GET", self._scan(scan_id, "/report/diff"), "fetching the diff")

    def download(self, scan_id: str, suffix: str, dest: str, params: dict | None = None) -> None:
        """Stream a report to ``dest`` (via a ``.part`` file, so a failed download never
        leaves a truncated report where CI expects a complete one)."""
        what = f"downloading {suffix.lstrip('/')}"
        tmp = f"{dest}.part"
        try:
            with self._http.stream("GET", self._scan(scan_id, suffix), params=params) as resp:
                if resp.status_code >= 400:
                    resp.read()
                    self._check(resp, what, download=True)
                with open(tmp, "wb") as fh:
                    for chunk in resp.iter_bytes():
                        fh.write(chunk)
            os.replace(tmp, dest)
        except httpx.TransportError as exc:
            raise self._transport_error(exc) from exc
        except OSError as exc:
            raise RemoteError(2, f"error: cannot write {dest}: {exc}") from exc
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)


# ------------------------------------------------------------------ scan payload
_DEFINITION_FLAGS = {"openapi": "--openapi", "postman": "--postman", "har": "--har"}
# Flags that configure what a saved target already holds; passing one with
# --saved-target is a mistake to report, not something to ignore silently.
# (--authorized-by is accepted and unused: the target was attested when it was saved,
# and CI templates pass it unconditionally.)
_TARGET_OWNED = {
    "bearer": "--bearer", "basic": "--basic",
    "auth_header": "--auth-header", "login_url": "--login-url",
    "idor_username": "--idor-username", "oauth_token_url": "--oauth-token-url",
    "persona": "--persona", "persona_token": "--persona-token",
    "workspace": "--workspace", "exclude_path": "--exclude-path",
    "allow_destructive": "--allow-destructive",
}


def _read_text(path: str, flag: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        raise ValueError(f"cannot read {flag} file: {exc}") from exc


def api_definition_from_opts(opts: argparse.Namespace) -> dict | None:
    """The --openapi / --postman / --har file as an ``api_definition`` payload."""
    chosen = [dest for dest in _DEFINITION_FLAGS if getattr(opts, dest, None)]
    if len(chosen) > 1:
        raise ValueError("choose one import source, got "
                         + " ".join(_DEFINITION_FLAGS[d] for d in chosen))
    if getattr(opts, "postman_env", None) and chosen != ["postman"]:
        raise ValueError("--postman-env needs --postman")
    if not chosen:
        return None
    source = chosen[0]
    path = getattr(opts, source)
    definition: dict[str, Any] = {
        "format": source,
        "content": _read_text(path, _DEFINITION_FLAGS[source]),
        "filename": os.path.basename(path),
    }
    if source == "postman" and opts.postman_env:
        definition["environment"] = _read_text(opts.postman_env, "--postman-env")
    return definition


def _oauth_payload(opts: argparse.Namespace) -> dict | None:
    if not getattr(opts, "oauth_token_url", None):
        return None
    if not opts.oauth_client_id:
        raise ValueError("--oauth-token-url requires --oauth-client-id")
    payload: dict[str, Any] = {
        "token_url": opts.oauth_token_url,
        "client_id": opts.oauth_client_id,
        "client_secret": opts.oauth_client_secret or "",
        "grant": opts.oauth_grant,
        "use_basic_auth": bool(opts.oauth_basic_auth),
    }
    for key in ("scope", "username", "password", "refresh_token"):
        value = getattr(opts, f"oauth_{key}", None)
        if value:
            payload[key] = value
    return payload


def build_target_scan_payload(opts: argparse.Namespace) -> dict:
    """Map override flags onto TargetScanIn for ``--saved-target``."""
    if opts.target:
        raise ValueError("give either a target URL or --saved-target, not both")
    used = [flag for dest, flag in _TARGET_OWNED.items() if getattr(opts, dest, None)]
    if used:
        raise ValueError(
            f"{', '.join(used)} cannot be combined with --saved-target: the saved target "
            "holds its own authorization, credentials and scope. Edit the target instead."
        )
    if opts.timeout is not None and opts.timeout <= 0:
        raise ValueError("--timeout must be positive")
    payload: dict[str, Any] = {}
    explicit = getattr(opts, "explicit", set())
    for key in ("profile", "max_depth", "max_pages"):
        if key in explicit:
            payload[key] = getattr(opts, key)
    if opts.passive:
        payload["active"] = False
    if opts.dynamic:
        payload["dynamic"] = True
    if opts.rate_limit is not None:
        payload["rate_limit_rps"] = opts.rate_limit
    speed = speed_from_opts(opts)
    if speed:
        payload["speed"] = speed
    if opts.override_verification:
        payload["override_verification"] = True
    definition = api_definition_from_opts(opts)
    if definition is not None:
        payload["api_definition"] = definition
    return payload


def build_quickscan_payload(opts: argparse.Namespace) -> dict:
    """Map scan flags onto QuickScanIn. Raises ValueError on a usage error."""
    if not opts.target:
        raise ValueError("a target URL is required (or --saved-target NAME)")
    _scope_from_target(opts.target)  # same http(s) validation as a local scan
    if not (opts.authorized_by or "").strip():
        raise ValueError("--authorized-by is required (authorization attestation)")
    if opts.timeout is not None and opts.timeout <= 0:
        raise ValueError("--timeout must be positive")

    payload: dict[str, Any] = {
        "target_url": opts.target,
        "authorized_by": opts.authorized_by,
        "confirm": True,  # --authorized-by is the attestation, as in local mode
        "max_depth": opts.max_depth,
        "max_pages": opts.max_pages,
        "active": not opts.passive,
        "dynamic": opts.dynamic,
        "allow_destructive": opts.allow_destructive,
        "profile": opts.profile,
    }
    headers = _auth_headers_from_opts(opts)
    if headers:
        payload["auth_headers"] = headers
    login = _login_from_opts(opts)
    if login is not None:
        payload["login"] = {
            "login_url": login.login_url,
            "username_field": login.username_field,
            "password_field": login.password_field,
            "username": login.username,
            "password": login.password,
            "extra_fields": dict(login.extra_fields),
            "csrf_field": login.csrf_field,
            "cookies": dict(login.cookies),
            "verify_url": login.verify_url,
            "success_contains": login.success_contains,
            "failure_contains": login.failure_contains,
            "browser": login.browser,
            "browser_state": login.browser_state,
        }
    if opts.workspace:
        payload["workspace_id"] = opts.workspace
    if opts.rate_limit is not None:
        payload["rate_limit_rps"] = opts.rate_limit
    speed = speed_from_opts(opts)
    if speed:
        payload["speed"] = speed
    if opts.exclude_path:
        payload["exclude_paths"] = list(opts.exclude_path)
    if opts.override_verification:
        payload["override_verification"] = True
    oauth = _oauth_payload(opts)
    if oauth is not None:
        payload["oauth"] = oauth
    if getattr(opts, "idor_username", None):
        if "login" not in payload:
            raise ValueError("--idor-username requires a primary login (--login-url ...)")
        if not opts.idor_password:
            raise ValueError("--idor-username requires --idor-password")
        payload["secondary_login"] = {
            **payload["login"], "username": opts.idor_username, "password": opts.idor_password,
        }
    personas = _personas_payload(opts, payload.get("login"))
    if personas:
        payload["personas"] = personas
    definition = api_definition_from_opts(opts)
    if definition is not None:
        payload["api_definition"] = definition
    return payload


def _personas_payload(opts: argparse.Namespace, login: dict | None) -> list[dict]:
    """--persona / --persona-token as the API's ``personas`` (the server checks the
    rest: unique labels, at most five)."""
    from scanner.personas import level_and_sharing, parse_option

    out: list[dict] = []
    for raw in getattr(opts, "persona", None) or []:
        if login is None:
            raise ValueError("--persona signs in on the main login page: it needs "
                             "--login-url ... (or use --persona-token)")
        label, level, user, password = parse_option(raw, token=False)
        level, shares = level_and_sharing(level)
        out.append({"label": label, "level": level, "shares_data": shares,
                    "login": {**login, "username": user, "password": password}})
    for raw in getattr(opts, "persona_token", None) or []:
        label, level, _, token = parse_option(raw, token=True)
        level, shares = level_and_sharing(level)
        value = token if token.lower().startswith("bearer ") else f"Bearer {token}"
        out.append({"label": label, "level": level, "shares_data": shares,
                    "auth_headers": {"Authorization": value}})
    return out


def planned_downloads(opts: argparse.Namespace) -> list[tuple[str, str, dict | None]]:
    """(dest, scan-relative API path, query params) for every requested report."""
    out: list[tuple[str, str, dict | None]] = []
    for dest, fmt in (
        (opts.json_path, "json"), (opts.sarif_path, "sarif"), (opts.junit_path, "junit"),
        (opts.html_path, "html"), (opts.pdf_path, "pdf"),
    ):
        if dest:
            out.append((dest, f"/{REPORT_PATHS[fmt]}", None))
    params = {"standards": opts.compliance_standards} if opts.compliance_standards else None
    if opts.compliance_path:
        out.append((opts.compliance_path, f"/report/compliance.{opts.compliance_format}", params))
    if opts.compliance_json_path:
        out.append((opts.compliance_json_path, "/report/compliance.json", params))
    return out


# ------------------------------------------------------------------ polling
def _progress_line(scan: dict) -> str:
    result = scan.get("result") or {}
    line = f"[{scan.get('status')}]"
    if isinstance(result, dict) and result.get("phase"):
        line += f" {result['phase']}"
        if result.get("phase_total"):
            line += f" {result.get('phase_done', 0)}/{result['phase_total']}"
    return line


def poll(client: RemoteClient, scan_id: str, *, timeout: float, quiet: bool) -> dict:
    """Poll until terminal, backing off 1 s → 10 s. Raises _Timeout, RemoteError,
    or KeyboardInterrupt."""
    start = _clock()
    delay = POLL_INITIAL_S
    last_line = None
    transient = 0
    while True:
        try:
            scan = client.get_scan(scan_id)
        except RemoteError as exc:
            if exc.code != 3 or transient >= MAX_TRANSIENT_POLL_ERRORS:
                raise
            transient += 1
            if not quiet:
                _err(f"warning: poll failed ({exc.message}); retrying")
        else:
            transient = 0
            line = _progress_line(scan)
            if not quiet and line != last_line:
                _err(line)
                last_line = line
            if scan.get("status") in TERMINAL_STATUSES:
                return scan
        remaining = timeout - (_clock() - start)
        if remaining <= 0:
            raise _Timeout
        _sleep(min(delay, remaining))
        delay = min(delay * 2, POLL_MAX_S)


def _try_cancel(client: RemoteClient, scan_id: str) -> None:
    try:
        with client.fresh() as c:
            scan = c.cancel(scan_id)
        _err(f"cancelled remote scan {scan_id} (status: {scan.get('status')})")
    except (RemoteError, KeyboardInterrupt) as exc:
        reason = exc.message if isinstance(exc, RemoteError) else "interrupted"
        _err(f"warning: could not cancel remote scan {scan_id} ({reason}); "
             f"cancel it with: dast-scan remote cancel {scan_id}")


# ------------------------------------------------------------------ result
def _as_findings(rows: Iterable[dict]) -> list[SimpleNamespace]:
    return [
        SimpleNamespace(
            severity=str(r.get("severity", "")),
            cwe=str(r.get("cwe", "")),
            title=str(r.get("title", "")),
            param=r.get("param"),
            confidence=float(r.get("confidence") or 0.0),
            fingerprint=r.get("fingerprint"),
            status=r.get("status"),
        )
        for r in rows
    ]


# Server-side triage verdicts that take a finding out of the gate by default.
TRIAGED_OUT = frozenset({"false_positive", "accepted_risk"})


def conclude(
    client: RemoteClient,
    scan: dict,
    *,
    fail_on: str | None,
    fail_on_new: str | None,
    quiet: bool,
    include_triaged: bool = False,
    downloads: list[tuple[str, str, dict | None]] | None = None,
    allow_partial: bool = False,
) -> int:
    """Map a terminal scan onto an exit code: status, reports, summary, gates.

    A scan that did not complete exits 3 unless the gate tripped (1) or
    ``allow_partial`` is set: finding nothing in part of the target is not a pass."""
    scan_id, status = scan["id"], scan.get("status")
    if status not in {"completed", "stopped"}:
        _err(f"scan {status}: {scan.get('error')}")
        return 3
    partial = partial_reason(scan)
    if partial:
        _err(f"warning: {partial} These are PARTIAL results")

    for dest, suffix, params in downloads or []:
        client.download(scan_id, suffix, dest, params)

    findings = _as_findings(client.findings(scan_id))
    findings.sort(key=lambda f: (_SEV_RANK.get(f.severity, 9), -f.confidence))
    summary: dict[str, int] = {"total": len(findings)}
    for f in findings:
        summary[f.severity] = summary.get(f.severity, 0) + 1
    _print_findings(findings, summary, quiet=quiet)

    # Triage verdicts live on the findings; diff rows carry only the fingerprint, so
    # they are resolved against the findings fetched above.
    triaged = {f.fingerprint for f in findings if f.status in TRIAGED_OUT and f.fingerprint}
    excluded: set[str] = set()

    def gated(rows: list[SimpleNamespace]) -> list[SimpleNamespace]:
        if include_triaged:
            return rows
        kept = [f for f in rows if f.fingerprint not in triaged]
        excluded.update(f.fingerprint for f in rows if f.fingerprint in triaged)
        return kept

    tripped = _gate_tripped(gated(findings), fail_on) if fail_on else False
    if fail_on_new:
        diff = client.diff(scan_id)
        changed = _as_findings([*diff.get("new", []), *diff.get("regressed", [])])
        new_tripped = _gate_tripped(gated(changed), fail_on_new)
        if not quiet:
            base = diff.get("baseline_scan_id") or "none (every finding counts as new)"
            _err(f"new/regressed findings: {len(changed)} (baseline: {base})")
        tripped = tripped or new_tripped
    if excluded:
        noun = "finding" if len(excluded) == 1 else "findings"
        _err(f"{len(excluded)} {noun} excluded from the gate by triage "
             "(false_positive/accepted_risk); use --include-triaged to count them")
    if tripped:
        return 1
    if partial and not allow_partial:
        _err("gate: FAILED: the scan did not complete, so finding nothing in the rest of "
             "the target is not a pass (--allow-partial gates partial results anyway)")
        return 3
    return 0


def partial_reason(scan: dict) -> str:
    """Why the scan did not complete, or "" when it did. The server's completeness
    field covers every case (stopped, lost session, unreachable); an older server
    without it is judged on status alone."""
    done = scan.get("completeness")
    if isinstance(done, dict) and "complete" in done:
        return "" if done["complete"] else str(done.get("reason") or "The scan did not complete.")
    if scan.get("status") == "stopped":
        reason = (scan.get("result") or {}).get("stop_reason") or scan.get("error") or "budget"
        return f"The scan stopped before finishing ({reason})."
    return ""


# ------------------------------------------------------------------ scan mode
def _interrupt_on_sigterm() -> None:
    """CI runners and ``docker stop`` end a job with SIGTERM (often after SIGINT);
    treat it like Ctrl-C so the server-side scan is cancelled rather than orphaned."""
    if threading.current_thread() is not threading.main_thread():
        return

    def handler(signum: int, frame: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, handler)


def run_remote_scan(opts: argparse.Namespace, server: str) -> int:
    saved = getattr(opts, "saved_target", None)
    try:
        payload = build_target_scan_payload(opts) if saved else build_quickscan_payload(opts)
        client = connect(opts, server)
    except ValueError as exc:
        _err(f"error: {exc}")
        return 2
    except RemoteError as exc:
        _err(exc.message)
        return exc.code
    timeout = DEFAULT_TIMEOUT_S if opts.timeout is None else opts.timeout

    scan_id: str | None = None
    finished = False
    previous_sigterm = signal.getsignal(signal.SIGTERM)
    _interrupt_on_sigterm()
    with client:
        try:
            client.health()
            scan = client.scan_target(saved, payload) if saved else client.quickscan(payload)
            scan_id = scan["id"]
            if not opts.quiet:
                what = f"saved target {saved!r}" if saved else opts.target
                _err(f"remote scan {scan_id} started on {client.server} for {what}")
                summary = scan.get("api_definition")
                if summary:
                    _err(f"api definition: {summary.get('format')} — "
                         f"{summary.get('endpoints')} endpoints, {summary.get('inputs')} inputs")
            if scan.get("status") not in TERMINAL_STATUSES:
                scan = poll(client, scan_id, timeout=timeout, quiet=opts.quiet)
            finished = True
            return conclude(
                client, scan, fail_on=opts.fail_on, fail_on_new=opts.fail_on_new,
                quiet=opts.quiet, include_triaged=opts.include_triaged,
                downloads=planned_downloads(opts),
                allow_partial=getattr(opts, "allow_partial", False),
            )
        except _Timeout:
            _err(f"error: remote scan {scan_id} did not finish within {timeout:g}s")
            if opts.no_cancel_on_timeout:
                _err(f"left it running (--no-cancel-on-timeout); "
                     f"follow it with: dast-scan remote wait {scan_id}")
            else:
                _try_cancel(client, scan_id)  # type: ignore[arg-type]
            return 3
        except KeyboardInterrupt:
            _err("interrupted")
            if scan_id is None:
                _err("warning: interrupted while starting the scan; check the server for "
                     "a scan that may have started")
            elif not finished:
                _try_cancel(client, scan_id)
            return EXIT_INTERRUPTED
        except RemoteError as exc:
            _err(exc.message)
            return exc.code
        finally:
            if threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGTERM, previous_sigterm)


# ------------------------------------------------------------------ subcommands
def build_remote_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    conn = common.add_argument_group("server connection")
    add_connection_args(conn)
    common.add_argument("--quiet", action="store_true", help="Only print essential output.")

    p = argparse.ArgumentParser(
        prog="dast-scan remote",
        description="Script an existing scan on a NovaScan server without starting one.",
    )
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    s = sub.add_parser("status", parents=[common], help="Print the scan (ScanOut) as JSON.")
    s.add_argument("scan_id")

    w = sub.add_parser(
        "wait", parents=[common],
        help="Wait for a scan to finish; exit like a scan (0/1 gate, 3 failed). Never cancels.",
    )
    w.add_argument("scan_id")
    w.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, metavar="SECONDS",
                   help="Give up after this long and exit 3 (default 3600). The scan is "
                        "left running.")
    w.add_argument("--fail-on", choices=list(_SEV_RANK), default=None,
                   help="Exit 1 if any finding is at or above this severity.")
    w.add_argument("--fail-on-new", choices=list(_SEV_RANK), default=None,
                   help="Exit 1 if a new or regressed finding is at or above this severity.")
    w.add_argument("--include-triaged", action="store_true",
                   help="Count findings triaged false_positive/accepted_risk in the gates.")
    w.add_argument("--allow-partial", action="store_true",
                   help="Gate a scan that did not complete like a complete one, instead "
                        "of exiting 3.")

    r = sub.add_parser("report", parents=[common], help="Download a report file.")
    r.add_argument("scan_id")
    r.add_argument("--format", required=True, choices=list(REPORT_PATHS))
    r.add_argument("-o", "--output", required=True, metavar="PATH")

    c = sub.add_parser("cancel", parents=[common], help="Request cancellation of a scan.")
    c.add_argument("scan_id")
    return p


def remote_main(argv: list[str]) -> int:
    opts = build_remote_parser().parse_args(argv)
    server = (opts.server if opts.server is not None
              else os.environ.get("NOVASCAN_SERVER", "")).strip()
    if not server:
        _err("error: no server given: pass --server URL or set NOVASCAN_SERVER")
        return 2
    try:
        client = connect(opts, server)
    except RemoteError as exc:
        _err(exc.message)
        return exc.code

    with client:
        try:
            if opts.command == "status":
                print(json.dumps(client.get_scan(opts.scan_id), indent=2))
                return 0
            if opts.command == "cancel":
                scan = client.cancel(opts.scan_id)
                print(f"{scan.get('id', opts.scan_id)}: {scan.get('status')}")
                return 0
            if opts.command == "report":
                client.download(opts.scan_id, f"/{REPORT_PATHS[opts.format]}", opts.output)
                if not opts.quiet:
                    _err(f"wrote {opts.output}")
                return 0
            # wait
            if opts.timeout <= 0:
                _err("error: --timeout must be positive")
                return 2
            scan = poll(client, opts.scan_id, timeout=opts.timeout, quiet=opts.quiet)
            return conclude(client, scan, fail_on=opts.fail_on,
                            fail_on_new=opts.fail_on_new, quiet=opts.quiet,
                            include_triaged=opts.include_triaged,
                            allow_partial=opts.allow_partial)
        except _Timeout:
            _err(f"error: scan {opts.scan_id} did not finish within {opts.timeout:g}s "
                 "(left running)")
            return 3
        except KeyboardInterrupt:
            _err("interrupted (the server-side scan was left running)")
            return EXIT_INTERRUPTED
        except RemoteError as exc:
            _err(exc.message)
            return exc.code
