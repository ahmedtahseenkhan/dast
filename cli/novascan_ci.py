#!/usr/bin/env python3
"""novascan-ci — run a NovaScan scan from any CI pipeline and gate the build.

A single file with no dependencies beyond the Python 3.8+ standard library, so a
build agent needs nothing installed: download it from your NovaScan server and run it.

    curl -fsS -H "Authorization: Bearer $NOVASCAN_TOKEN" \\
         "$NOVASCAN_SERVER/downloads/novascan-ci.py" -o novascan-ci.py
    python3 novascan-ci.py --saved-target orders-api --api-definition openapi.yaml \\
         --fail-on-new high --sarif novascan.sarif --junit novascan.xml

The scan runs on the NovaScan server; this script starts it, waits for it, downloads
the reports and exits with a code the pipeline can branch on:

  0    scan finished; no finding at/above the gate (or no gate set)
  1    scan finished; the gate tripped — a finding at/above --fail-on, a check the
       policy marks "fail", or API coverage below the policy's minimum
  2    usage error, bad token/role (401/403), or the server refused the request
  3    connection/TLS error, server error, scan failed/refused/cancelled, or timeout;
       or the scan did not complete (stopped early, lost its login, never reached the
       target) and the gate did not trip: finding nothing in part of the target is not
       a pass. Reports are still written. ``--allow-partial`` gates it as 0/1 instead.
  130  interrupted (the scan this run started is cancelled first)

A ``--policy`` file (JSON) refines the gate per check: "fail" breaks the build,
"warn" prints without breaking it, "ignore" drops it. Run ``--policy-example`` to
print a commented starting point. Exit codes are unchanged by it: a policy decides
*what* fails, not what the codes mean, because pipelines already branch on them.

Configuration comes from flags or the environment: NOVASCAN_SERVER (server URL) and
NOVASCAN_TOKEN (an operator-role API token — keep it in the CI system's secret
store; it is never accepted from the command line, where it would land in job logs).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import signal
import ssl
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlencode, urlsplit

VERSION = "1.1"
SEVERITIES = ("critical", "high", "medium", "low", "info")

#: What a policy may say about a check. "warn" prints prominently and does not fail
#: the build — a team adopting a scanner needs somewhere to put the findings it has
#: not triaged yet, or the only usable setting is "off".
ACTIONS = ("fail", "warn", "ignore")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}
TERMINAL = {"completed", "failed", "refused", "stopped", "cancelled"}
TRIAGED_OUT = {"false_positive", "accepted_risk"}
REPORTS = {
    "json": "report.json", "sarif": "report.sarif", "junit": "report.junit",
    "html": "report.html", "pdf": "report.pdf",
}
POLL_INITIAL_S, POLL_MAX_S, MAX_TRANSIENT_ERRORS = 2.0, 15.0, 5

# Indirection so tests can drive the client without a network or real waiting.
_urlopen = urllib.request.urlopen
_sleep = time.sleep
_clock = time.monotonic


class CiError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _Timeout(Exception):
    pass


def _log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


# ------------------------------------------------------------------ HTTP
class Client:
    def __init__(self, server: str, token: str, context: ssl.SSLContext | None) -> None:
        self.server = server.rstrip("/")
        self._token = token
        self._context = context

    def _request(self, method: str, path: str, body: dict | None = None,
                 params: dict | None = None) -> tuple[int, bytes]:
        url = self.server + path + (("?" + urlencode(params)) if params else "")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self._token}")
        req.add_header("User-Agent", f"novascan-ci/{VERSION}")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with _urlopen(req, timeout=120, context=self._context) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read() or b""
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            hint = ""
            if "CERTIFICATE" in str(reason).upper():
                hint = " (TLS verification failed; for a private CA pass --ca-bundle PATH)"
            raise CiError(3, f"error: cannot reach {self.server}: {reason}{hint}") from exc

    @staticmethod
    def _detail(raw: bytes) -> str:
        try:
            body = json.loads(raw.decode("utf-8"))
        except ValueError:
            return raw.decode("utf-8", "replace").strip()[:500]
        detail = body.get("detail", body) if isinstance(body, dict) else body
        if isinstance(detail, list):
            return "; ".join(
                (".".join(str(x) for x in d.get("loc", [])[1:]) + ": " + str(d.get("msg", "")))
                if isinstance(d, dict) else str(d)
                for d in detail
            )
        return detail if isinstance(detail, str) else json.dumps(detail)

    def _check(self, status: int, raw: bytes, what: str) -> None:
        if status < 400:
            return
        detail = self._detail(raw)
        if status in (401, 403):
            raise CiError(2, f"error: {what}: HTTP {status} ({detail}) — check NOVASCAN_TOKEN "
                             "and that it has the operator role")
        if status in (400, 404, 409, 422):
            raise CiError(2, f"error: {what}: {detail}")
        raise CiError(3, f"error: {what}: HTTP {status} ({detail})")

    def json(self, method: str, path: str, what: str, body: dict | None = None) -> object:
        status, raw = self._request(method, path, body)
        self._check(status, raw, what)
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise CiError(3, f"error: {what}: the server returned non-JSON") from exc

    def download(self, path: str, dest: str, params: dict | None = None) -> None:
        what = f"downloading {path.rsplit('/', 1)[-1]}"
        status, raw = self._request("GET", path, params=params)
        if status in (501, 503):
            raise CiError(2, f"error: {what}: the server cannot render it ({self._detail(raw)})")
        self._check(status, raw, what)
        tmp = dest + ".part"
        with open(tmp, "wb") as fh:
            fh.write(raw)
        os.replace(tmp, dest)


def _scan_path(scan_id: str, suffix: str = "") -> str:
    return f"/scans/{quote(scan_id, safe='')}{suffix}"


# ------------------------------------------------------------------ arguments
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="novascan-ci",
        description="Run a NovaScan scan on the server and gate the pipeline on it.",
    )
    what = p.add_argument_group("what to scan (one of)")
    what.add_argument("--saved-target", metavar="NAME_OR_ID",
                      help="A target saved on the server, with its login and API definition.")
    what.add_argument("--target-url", metavar="URL",
                      help="Scan this URL directly (needs --authorized-by).")
    what.add_argument("--authorized-by", metavar="WHO",
                      help="Who attests you may test --target-url (e.g. $GITLAB_USER_LOGIN).")

    scan = p.add_argument_group("scan options (override a saved target for this run)")
    scan.add_argument("--api-definition", metavar="PATH",
                      help="OpenAPI/Swagger, Postman collection or HAR to test instead of "
                           "crawling — typically the spec from the commit under test.")
    scan.add_argument("--api-definition-url", metavar="URL",
                      help="Fetch the API definition from this URL at the start of every "
                           "run, instead of uploading a file. The pipeline then always "
                           "tests the API as it is described now.")
    scan.add_argument("--site-type", choices=["web", "api"],
                      help="'api' tests only what the definition declares and skips the "
                           "checks that need HTML.")
    scan.add_argument("--endpoint-filter", action="append", default=[],
                      metavar="'METHOD /path'",
                      help="Test only these operations, e.g. --endpoint-filter "
                           "'GET /users/{id}'. Repeatable. Omit to test all of them.")
    scan.add_argument("--api-format",
                      choices=["auto", "openapi", "postman", "har", "graphql",
                               "wsdl", "raml", "wadl"],
                      default="auto")
    scan.add_argument("--postman-env", metavar="PATH", help="Postman environment export.")
    scan.add_argument("--scan-policy", "--profile", dest="profile", metavar="ID",
                      help="Scan policy id: 'deep' runs every check, 'light' is quick and "
                           "non-intrusive; 'xss', 'sqli', 'pci-dss', a custom-… policy "
                           "and the rest are listed by GET /policies.")
    scan.add_argument("--max-depth", type=int)
    scan.add_argument("--max-pages", type=int)
    scan.add_argument("--passive", action="store_true", help="No attack payloads.")
    scan.add_argument("--concurrency", type=int, metavar="N",
                      help="Active-pass tests run at once, 1-8 (speed only, not coverage).")
    scan.add_argument("--browser-concurrency", type=int, metavar="N",
                      help="Pages the browser checks load at once, 1-8.")
    scan.add_argument("--time-limit", type=int, metavar="MINUTES",
                      help="Probing time limit (at least 5, at most the server's).")
    scan.add_argument("--request-budget", type=int, metavar="N",
                      help="Requests the scan may send (at least 100).")
    scan.add_argument("--dynamic", action="store_true", help="Render JavaScript (SPAs).")
    scan.add_argument("--auth-header-env", action="append", default=[], metavar="NAME=VAR",
                      help="With --target-url: send header NAME with the value of environment "
                           "variable VAR (e.g. Authorization=APP_TOKEN). Repeatable.")

    gate = p.add_argument_group("gate")
    gate.add_argument("--fail-on", choices=SEVERITIES,
                      help="Fail if any finding is at or above this severity.")
    gate.add_argument("--fail-on-new", choices=SEVERITIES,
                      help="Fail only on findings that are new or regressed since the "
                           "previous scan of the same target.")
    gate.add_argument("--policy", metavar="PATH",
                      help="A JSON policy file setting fail/warn/ignore per check, path "
                           "globs to ignore, and a minimum API coverage. Applied on top "
                           "of --fail-on. See --policy-example.")
    gate.add_argument("--policy-example", action="store_true",
                      help="Print a commented example policy file and exit.")
    gate.add_argument("--include-triaged", action="store_true",
                      help="Count findings triaged false_positive/accepted_risk too.")
    gate.add_argument("--allow-partial", action="store_true",
                      help="Gate a scan that did not complete (stopped early, lost its "
                           "login) like a complete one, instead of exiting 3.")

    out = p.add_argument_group("reports")
    for fmt in REPORTS:
        out.add_argument(f"--{fmt}", metavar="PATH", dest=f"{fmt}_path")

    conn = p.add_argument_group("connection")
    conn.add_argument("--server", help="NovaScan server URL (default: $NOVASCAN_SERVER).")
    conn.add_argument("--ca-bundle", metavar="PATH", help="PEM CA bundle for a private CA.")
    conn.add_argument("--insecure", action="store_true",
                      help="Skip TLS verification (dangerous: exposes the token).")
    conn.add_argument("--timeout", type=float, default=3600.0, metavar="SECONDS",
                      help="Give up (and cancel the scan) after this long. Default 3600.")
    conn.add_argument("--no-cancel-on-timeout", action="store_true")
    conn.add_argument("--quiet", action="store_true")
    conn.add_argument("--version", action="version", version=f"novascan-ci {VERSION}")
    return p


POLICY_EXAMPLE = """{
  "_comment": "novascan policy. Applied on top of --fail-on.",

  "_default": "What to do with a check this file does not name.",
  "default": "warn",

  "_checks": "Per check: fail (break the build), warn (print, do not break), ignore.",
  "checks": {
    "sql-injection": "fail",
    "api-auth-not-enforced": "fail",
    "idor-bola": "fail",
    "missing-sri": "ignore",
    "server-version-disclosure": "ignore"
  },

  "_ignore_paths": "Glob patterns; a finding whose URL path matches is dropped.",
  "ignore_paths": ["/health", "/metrics", "/docs/*"],

  "_min_api_coverage": "Fail if fewer than this percent of the API's declared \
endpoints could actually be tested. A clean result over poor coverage means the \
endpoints were never reached, not that they are sound.",
  "min_api_coverage": 80
}
"""


def _endpoint_filter(entries: list) -> list:
    """``["GET /users/{id}", ...]`` → the selection the API expects."""
    out = []
    for entry in entries:
        method, sep, path = str(entry).strip().partition(" ")
        if not sep or not path.strip():
            raise CiError(
                2,
                f"error: --endpoint-filter must be 'METHOD /path' (got {entry!r})",
            )
        out.append({"method": method.upper(), "path": path.strip()})
    return out


def _load_policy(path: str) -> dict:
    """Read and validate a policy file.

    JSON, not YAML, and deliberately: this client is standard-library-only so a build
    agent needs nothing installed, and there is no YAML parser in the standard
    library. A policy is written once and committed, so the cost lands in the right
    place.
    """
    raw = _read(path, "--policy")
    try:
        policy = json.loads(raw)
    except ValueError as exc:
        raise CiError(2, f"error: --policy {path} is not valid JSON: {exc}") from exc
    if not isinstance(policy, dict):
        raise CiError(2, f"error: --policy {path} must contain a JSON object")

    default = str(policy.get("default", "warn")).lower()
    if default not in ACTIONS:
        raise CiError(2, f"error: --policy default must be one of {', '.join(ACTIONS)}")
    checks = policy.get("checks") or {}
    if not isinstance(checks, dict):
        raise CiError(2, "error: --policy 'checks' must be an object of check_id -> action")
    for check_id, action in checks.items():
        if str(action).lower() not in ACTIONS:
            raise CiError(
                2,
                f"error: --policy action {action!r} for {check_id!r} must be one of "
                f"{', '.join(ACTIONS)}",
            )
    ignore_paths = policy.get("ignore_paths") or []
    if not isinstance(ignore_paths, list):
        raise CiError(2, "error: --policy 'ignore_paths' must be a list of glob patterns")
    minimum = policy.get("min_api_coverage")
    if minimum is not None and not isinstance(minimum, (int, float)):
        raise CiError(2, "error: --policy 'min_api_coverage' must be a number (percent)")
    return {
        "default": default,
        "checks": {str(k): str(v).lower() for k, v in checks.items()},
        "ignore_paths": [str(p) for p in ignore_paths],
        "min_api_coverage": minimum,
    }


def _path_of(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return url


def apply_policy(findings: list, policy: dict) -> tuple[list, list, list]:
    """Split findings into (failing, warning, ignored) according to ``policy``.

    A path glob wins over the check's own action: "we do not care about anything
    under /docs" is a statement about the endpoint, not about the vulnerability
    class, and a team that has excluded a path should not have to also list every
    check that might fire there.
    """
    failing: list = []
    warning: list = []
    ignored: list = []
    for finding in findings:
        path = _path_of(str(finding.get("target_url") or ""))
        if any(fnmatch.fnmatch(path, pattern) for pattern in policy["ignore_paths"]):
            ignored.append(finding)
            continue
        action = policy["checks"].get(str(finding.get("check_id")), policy["default"])
        if action == "fail":
            failing.append(finding)
        elif action == "warn":
            warning.append(finding)
        else:
            ignored.append(finding)
    return failing, warning, ignored


def coverage_shortfall(scan: dict, minimum: float | None) -> str | None:
    """A message when too few of the API's endpoints could actually be tested.

    The reason a pipeline wants this gate: a scan that reached two endpoints out of
    forty reports no findings for the other thirty-eight, and "no findings" is what a
    green build looks like. Coverage is the denominator that makes the result mean
    something.
    """
    if minimum is None:
        return None
    coverage = ((scan.get("result") or {}).get("api_coverage")) or {}
    total = coverage.get("total") or 0
    if not total:
        return None  # not an API scan, or nothing was declared — nothing to judge
    tested = coverage.get("tested") or 0
    percent = (tested / total) * 100
    if percent >= float(minimum):
        return None
    return (
        f"API coverage {percent:.0f}% ({tested}/{total} endpoints reachable) is below "
        f"the policy minimum of {minimum:.0f}%. The untested endpoints produced no "
        "findings because they were never reached."
    )


def _read(path: str, flag: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        raise CiError(2, f"error: cannot read {flag} {path}: {exc}") from exc


def build_request(opts: argparse.Namespace) -> tuple[str, dict]:
    """(API path, JSON body) that starts the scan. Raises CiError(2) on bad usage."""
    if bool(opts.saved_target) == bool(opts.target_url):
        raise CiError(2, "error: give exactly one of --saved-target or --target-url")
    body: dict = {}
    for key in ("profile", "max_depth", "max_pages"):
        if getattr(opts, key) is not None:
            body[key] = getattr(opts, key)
    if opts.passive:
        body["active"] = False
    if opts.dynamic:
        body["dynamic"] = True
    speed = {field: getattr(opts, dest) for dest, field in (
        ("concurrency", "concurrency"), ("browser_concurrency", "browser_concurrency"),
        ("time_limit", "time_limit_minutes"), ("request_budget", "request_budget"),
    ) if getattr(opts, dest, None) is not None}
    if speed:
        body["speed"] = speed  # the server checks ranges and its own ceilings (422)
    if opts.site_type:
        body["site_type"] = opts.site_type
    if opts.endpoint_filter:
        body["endpoint_filter"] = _endpoint_filter(opts.endpoint_filter)
    if opts.api_definition and opts.api_definition_url:
        raise CiError(2, "error: give either --api-definition or --api-definition-url")
    if opts.api_definition_url:
        body["api_definition"] = {
            "format": opts.api_format, "source_url": opts.api_definition_url,
        }
    if opts.postman_env and not opts.api_definition:
        raise CiError(2, "error: --postman-env needs --api-definition")
    if opts.api_definition:
        definition = {
            "format": opts.api_format,
            "content": _read(opts.api_definition, "--api-definition"),
            "filename": os.path.basename(opts.api_definition),
        }
        if opts.postman_env:
            definition["environment"] = _read(opts.postman_env, "--postman-env")
        body["api_definition"] = definition

    if opts.saved_target:
        if opts.auth_header_env:
            raise CiError(2, "error: --auth-header-env applies to --target-url; a saved "
                             "target uses the credentials stored with it")
        return f"/targets/{quote(opts.saved_target, safe='')}/scan", body

    parts = urlsplit(opts.target_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise CiError(2, "error: --target-url must be an http(s) URL")
    if not (opts.authorized_by or "").strip():
        raise CiError(2, "error: --target-url needs --authorized-by (the authorization "
                         "attestation)")
    headers = {}
    for item in opts.auth_header_env:
        name, sep, var = item.partition("=")
        if not sep or not name.strip() or not var.strip():
            raise CiError(2, f"error: --auth-header-env must be NAME=VAR (got {item!r})")
        value = os.environ.get(var.strip())
        if not value:
            raise CiError(2, f"error: environment variable {var.strip()} is empty or unset")
        headers[name.strip()] = value
    body.update({
        "target_url": opts.target_url, "authorized_by": opts.authorized_by.strip(),
        "confirm": True,
    })
    if headers:
        body["auth_headers"] = headers
    return "/quickscan", body


def _ssl_context(opts: argparse.Namespace) -> ssl.SSLContext | None:
    if opts.insecure and opts.ca_bundle:
        raise CiError(2, "error: --insecure and --ca-bundle are mutually exclusive")
    if opts.insecure:
        _log("WARNING: --insecure disables TLS verification; the API token and reports "
             "can be intercepted. Use --ca-bundle for a private CA instead.")
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if opts.ca_bundle:
        try:
            return ssl.create_default_context(cafile=opts.ca_bundle)
        except (OSError, ssl.SSLError) as exc:
            raise CiError(2, f"error: cannot load --ca-bundle {opts.ca_bundle}: {exc}") from exc
    return None


def connect(opts: argparse.Namespace) -> Client:
    server = (opts.server or os.environ.get("NOVASCAN_SERVER") or "").strip()
    parts = urlsplit(server)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise CiError(2, "error: set NOVASCAN_SERVER (or --server) to the NovaScan URL")
    token = os.environ.get("NOVASCAN_TOKEN", "").strip()
    if not token:
        raise CiError(2, "error: set NOVASCAN_TOKEN to an operator-role API token (store it "
                         "as a masked/secret CI variable)")
    if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
        _log("warning: sending the API token over plain http; use https.")
    return Client(server, token, _ssl_context(opts))


# ------------------------------------------------------------------ run
def poll(client: Client, scan_id: str, timeout: float, quiet: bool) -> dict:
    start, delay, last, transient = _clock(), POLL_INITIAL_S, None, 0
    while True:
        try:
            scan = client.json("GET", _scan_path(scan_id), "polling the scan")
        except CiError as exc:
            if exc.code != 3 or transient >= MAX_TRANSIENT_ERRORS:
                raise
            transient += 1
            if not quiet:
                _log(f"warning: poll failed ({exc.message}); retrying")
        else:
            transient = 0
            assert isinstance(scan, dict)
            result = scan.get("result") or {}
            line = f"[{scan.get('status')}]"
            if isinstance(result, dict) and result.get("phase"):
                line += f" {result['phase']}"
                if result.get("phase_total"):
                    line += f" {result.get('phase_done', 0)}/{result['phase_total']}"
            if not quiet and line != last:
                _log(line)
                last = line
            if scan.get("status") in TERMINAL:
                return scan
        remaining = timeout - (_clock() - start)
        if remaining <= 0:
            raise _Timeout
        _sleep(min(delay, remaining))
        delay = min(delay * 2, POLL_MAX_S)


def _tripped(rows: list, threshold: str | None) -> bool:
    if not threshold:
        return False
    limit = _RANK[threshold]
    return any(_RANK.get(str(r.get("severity")), 99) <= limit for r in rows)


def conclude(
    client: Client, scan: dict, opts: argparse.Namespace, policy: dict | None = None
) -> int:
    scan_id, status = scan["id"], scan.get("status")
    if status not in ("completed", "stopped"):
        _log(f"scan {status}: {scan.get('error')}")
        return 3
    partial = _partial_reason(scan)
    if partial:
        _log(f"warning: {partial} These are PARTIAL results")

    for fmt, name in REPORTS.items():
        dest = getattr(opts, f"{fmt}_path")
        if dest:
            client.download(_scan_path(scan_id, "/" + name), dest)
            if not opts.quiet:
                _log(f"wrote {dest}")

    findings = client.json("GET", _scan_path(scan_id, "/findings"), "fetching findings")
    assert isinstance(findings, list)
    findings.sort(key=lambda f: (_RANK.get(str(f.get("severity")), 99),
                                 -float(f.get("confidence") or 0)))
    counts: dict[str, int] = {}
    for f in findings:
        counts[str(f.get("severity"))] = counts.get(str(f.get("severity")), 0) + 1
        if not opts.quiet:
            param = f" [{f['param']}]" if f.get("param") else ""
            _log(f"  {str(f.get('severity')).upper():9} {f.get('cwe', ''):9} "
                 f"{f.get('title', '')}{param}")
    print("findings: {} ({})".format(
        len(findings), " ".join(f"{s}={counts.get(s, 0)}" for s in SEVERITIES[:4])), flush=True)

    triaged = {f.get("fingerprint") for f in findings if f.get("status") in TRIAGED_OUT}

    def gated(rows: list) -> list:
        if opts.include_triaged:
            return rows
        return [r for r in rows if r.get("fingerprint") not in triaged]

    considered = gated(findings)
    tripped = _tripped(considered, opts.fail_on)

    # A policy narrows or widens the gate per check, and can fail on poor coverage.
    # Applied *after* --fail-on so the two compose: the severity gate is the floor a
    # policy can add to, never something a policy silently removes.
    if policy is not None:
        failing, warning, ignored = apply_policy(considered, policy)
        if not opts.quiet:
            if ignored:
                _log(f"policy: {len(ignored)} finding(s) ignored")
            for f in warning:
                _log(f"  WARN      {f.get('check_id', '')}: {f.get('title', '')}")
        for f in failing:
            _log(f"  POLICY    {f.get('check_id', '')}: {f.get('title', '')}")
        tripped = tripped or bool(failing)
        shortfall = coverage_shortfall(scan, policy["min_api_coverage"])
        if shortfall:
            _log(f"policy: {shortfall}")
            tripped = True

    if opts.fail_on_new:
        diff = client.json("GET", _scan_path(scan_id, "/report/diff"), "fetching the diff")
        assert isinstance(diff, dict)
        changed = [*diff.get("new", []), *diff.get("regressed", [])]
        if not opts.quiet:
            base = diff.get("baseline_scan_id") or "none (every finding counts as new)"
            _log(f"new/regressed findings: {len(changed)} (baseline: {base})")
        tripped = tripped or _tripped(gated(changed), opts.fail_on_new)
    if tripped:
        _log("gate: FAILED")
        return 1
    if partial and not getattr(opts, "allow_partial", False):
        _log("gate: FAILED: the scan did not complete, so finding nothing in the rest of "
             "the target is not a pass (--allow-partial gates partial results anyway)")
        return 3
    return 0


def _partial_reason(scan: dict) -> str:
    """Why the scan did not complete, or "" when it did. The server's completeness
    field covers every case (stopped, lost session, unreachable); an older server
    without it is judged on status alone."""
    done = scan.get("completeness")
    if isinstance(done, dict) and "complete" in done:
        return "" if done["complete"] else str(done.get("reason") or "The scan did not complete.")
    if scan.get("status") == "stopped":
        reason = (scan.get("result") or {}).get("stop_reason") or scan.get("error") or "budget"
        return f"The scan stopped early ({reason})."
    return ""


def _cancel(client: Client, scan_id: str) -> None:
    try:
        client.json("POST", _scan_path(scan_id, "/cancel"), "cancelling the scan")
        _log(f"cancelled scan {scan_id}")
    except (CiError, KeyboardInterrupt) as exc:
        reason = exc.message if isinstance(exc, CiError) else "interrupted"
        _log(f"warning: could not cancel scan {scan_id} ({reason})")


def main(argv: list[str] | None = None) -> int:
    opts = build_parser().parse_args(argv)
    if opts.policy_example:
        print(POLICY_EXAMPLE, end="")
        return 0
    if opts.timeout <= 0:
        _log("error: --timeout must be positive")
        return 2
    try:
        policy = _load_policy(opts.policy) if opts.policy else None
        path, body = build_request(opts)
        client = connect(opts)
    except CiError as exc:
        _log(exc.message)
        return exc.code

    def _on_sigterm(signum: int, frame: object) -> None:
        raise KeyboardInterrupt  # CI runners stop jobs with SIGTERM

    previous = signal.signal(signal.SIGTERM, _on_sigterm)
    scan_id = None
    finished = False
    try:
        scan = client.json("POST", path, "starting the scan", body)
        assert isinstance(scan, dict)
        scan_id = scan["id"]
        if not opts.quiet:
            _log(f"scan {scan_id} started on {client.server} for {scan.get('seed_url')}")
            summary = scan.get("api_definition")
            if summary:
                _log(f"api definition: {summary.get('format')} — {summary.get('endpoints')} "
                     f"endpoints, {summary.get('inputs')} inputs")
        if scan.get("status") not in TERMINAL:
            scan = poll(client, scan_id, opts.timeout, opts.quiet)
        finished = True
        return conclude(client, scan, opts, policy)
    except _Timeout:
        _log(f"error: scan {scan_id} did not finish within {opts.timeout:g}s")
        if not opts.no_cancel_on_timeout and scan_id:
            _cancel(client, scan_id)
        return 3
    except KeyboardInterrupt:
        _log("interrupted")
        if scan_id and not finished:
            _cancel(client, scan_id)
        return 130
    except CiError as exc:
        _log(exc.message)
        return exc.code
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    sys.exit(main())
