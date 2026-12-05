"""``dast-scan`` — run a scan from the command line and gate a build on the result.

Exit codes (chosen so CI can branch on them):
  0  scan ran; no findings at/above --fail-on (or no threshold set)
  1  scan ran; findings at/above --fail-on  (the gate tripped)
  2  usage / authorization error (nothing was scanned)
  3  the scan itself failed (network, auth, crawl error)

Remote mode: with ``--server URL`` (or ``NOVASCAN_SERVER``) the same command drives a
running NovaScan server over its REST API instead of scanning in-process; see
``cli/remote.py``. ``dast-scan remote status|wait|report|cancel SCAN_ID`` scripts an
existing server-side scan without starting one. ``dast-scan infer-openapi FILE.har``
writes an OpenAPI 3 document inferred from a HAR capture (offline; see ``cli/infer.py``).

Safety: a scan refuses to start without an explicit ``--authorized-by`` attestation
and a scope, exactly like the API's authorization gate.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from dataclasses import fields, replace
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from api.state import AppState
from reports import ScanReport, pdf_report, render_html, to_json, to_junit, to_sarif
from reports.compliance import (
    build_compliance_report,
    render_compliance_html,
    render_compliance_pdf,
    to_compliance_json,
    to_csv,
)
from reports.compliance import (
    standard_keys as _compliance_keys,
)
from scanner.http_engine import FormLoginConfig, basic_auth_header, bearer_auth_header
from scanner.personas import MAX_PERSONAS, Persona, level_and_sharing
from scanner.personas import parse_option as parse_persona
from scanner.scope import ScopeConfig, ScopeRule

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="novascan",
        description="Run a NovaScan scan (headless), in-process or on a NovaScan server.",
        epilog="Scripting an existing server-side scan: "
               "dast-scan remote {status,wait,report,cancel} SCAN_ID  (see: dast-scan remote -h). "
               "Describing an undocumented API: dast-scan infer-openapi capture.har -o api.yaml",
    )
    p.add_argument("target", nargs="?", default=None,
                   help="Seed URL to scan, e.g. https://staging.example.com/ (omit with "
                        "--saved-target).")
    p.add_argument(
        "--authorized-by",
        default=None,
        help="Who attests authorization to test this target (required — the gate; a "
             "--saved-target was attested when it was saved).",
    )
    p.add_argument("--fail-on", choices=list(_SEV_RANK), default=None,
                   help="Exit 1 if any finding is at or above this severity.")
    p.add_argument("--allow-partial", action="store_true",
                   help="Gate a scan that did not complete (stopped early, lost its login, "
                        "never reached the target) like a complete one, instead of exiting "
                        "3. Its reports are written either way.")
    # Defaults are filled in after parsing (see _fill_defaults) so a --saved-target
    # scan only overrides the settings the caller actually passed.
    p.add_argument("--max-depth", type=int, default=None, help="Crawl depth (default 2).")
    p.add_argument("--max-pages", type=int, default=None, help="Page budget (default 50).")
    p.add_argument("--passive", action="store_true", help="Passive checks only (no payloads).")
    p.add_argument("--dynamic", action="store_true", help="Use the JS-rendering crawler.")
    p.add_argument("--scan-policy", "--profile", dest="profile", default=None, metavar="ID",
                   help="Scan policy: 'deep' runs every check (default), 'light' recon, "
                        "configuration and passive checks; others focus on one class "
                        "('xss', 'sqli', 'injection', 'access-control', 'auth-session') "
                        "or a compliance framework ('pci-dss', 'owasp-top10', …). "
                        "With --server, custom policies ('custom-…') too.")
    p.add_argument("--concurrency", type=int, default=None, metavar="N",
                   help="Active-pass tests run at once, 1-8 (default: the server's, "
                        "usually 5). Changes speed, not what is tested.")
    p.add_argument("--browser-concurrency", type=int, default=None, metavar="N",
                   help="Pages the browser checks load at once, 1-8.")
    p.add_argument("--time-limit", type=int, default=None, metavar="MINUTES",
                   help="Probing time limit, at least 5 and at most the server's. A scan "
                        "that reaches it stops and reports what it did not test.")
    p.add_argument("--request-budget", type=int, default=None, metavar="N",
                   help="Requests the scan may send (at least 100).")
    p.add_argument("--allow-destructive", action="store_true",
                   help="Enable DESTRUCTIVE checks (default-credential login attempts, "
                        "login-lockout bursting). Off by default; these send real logins "
                        "that can lock accounts. Logged in the audit trail.")
    p.add_argument("--openapi", metavar="PATH",
                   help="Import an OpenAPI/Swagger spec (JSON or YAML) as the attack "
                        "surface instead of crawling. Set the target to the API base URL.")
    p.add_argument("--postman", metavar="PATH",
                   help="Import a Postman v2.1 collection as the attack surface instead "
                        "of crawling. {{variables}} resolve against the collection; the "
                        "target URL overrides its baseUrl.")
    p.add_argument("--postman-env", metavar="PATH",
                   help="Postman environment export whose values override the "
                        "collection's own variables (use with --postman).")
    p.add_argument("--har", metavar="PATH",
                   help="Import a HAR capture (browser devtools export) as the attack "
                        "surface. Static assets and analytics are filtered out and "
                        "repeated requests collapsed. Restricted to the target's host. "
                        "NOTE: a HAR of a logged-in session contains live credentials — "
                        "headers and cookies are deliberately never imported.")
    p.add_argument("--json", dest="json_path", help="Write the JSON report here.")
    p.add_argument("--sarif", dest="sarif_path", help="Write the SARIF report here.")
    p.add_argument("--junit", dest="junit_path", help="Write a JUnit XML report here (CI display).")
    p.add_argument("--html", dest="html_path", help="Write the HTML report here.")
    p.add_argument("--pdf", dest="pdf_path",
                   help="Write a PDF report here (renders the HTML via headless Chromium; "
                        "needs the 'browser' extra + `playwright install chromium`).")
    p.add_argument("--compliance", dest="compliance_path", metavar="PATH",
                   help="Write an HTML compliance report here (control-mapped findings + "
                        "audit attestation). Choose frameworks with --compliance-standards.")
    p.add_argument("--compliance-format", dest="compliance_format",
                   choices=["html", "csv", "pdf"], default="html",
                   help="Format of the --compliance file (default: html; pdf needs Chromium).")
    p.add_argument("--compliance-json", dest="compliance_json_path", metavar="PATH",
                   help="Write the machine-readable compliance JSON here.")
    p.add_argument("--compliance-standards", dest="compliance_standards", metavar="LIST",
                   help="Comma-separated frameworks for --compliance/--compliance-json "
                        f"(default: all). Supported: {','.join(_compliance_keys())}.")
    p.add_argument("--quiet", action="store_true", help="Only print the summary line.")

    static = p.add_argument_group("authenticated scanning (static headers)")
    static.add_argument("--bearer", metavar="TOKEN",
                        help="Send 'Authorization: Bearer TOKEN' on every request.")
    static.add_argument("--basic", metavar="USER:PASS",
                        help="HTTP Basic auth on every request.")
    static.add_argument("--auth-header", action="append", default=[], metavar="NAME: VALUE",
                        help="Arbitrary auth header (repeatable), e.g. 'X-API-Key: abc123'.")

    auth = p.add_argument_group("authenticated scanning (form login)")
    auth.add_argument("--login-url", help="Login form URL. Enables authenticated scanning.")
    auth.add_argument("--username", help="Login username.")
    auth.add_argument("--password", help="Login password.")
    auth.add_argument(
        "--username-field", default="username",
        help="Username field name. Only an override: the login form is read and its own "
             "field names are used unless the form really has a field by this name.")
    auth.add_argument(
        "--password-field", default="password",
        help="Password field name (override; see --username-field).")
    auth.add_argument("--csrf-field", help="Hidden CSRF field on the login page (e.g. user_token).")
    auth.add_argument("--verify-url", help="Protected page fetched to confirm login succeeded.")
    auth.add_argument("--success-contains", help="Text that must appear once logged in.")
    auth.add_argument("--failure-contains", help="Text that must NOT appear once logged in.")
    auth.add_argument("--login-cookie", action="append", default=[], metavar="NAME=VALUE",
                      help="Cookie to set before login (repeatable), e.g. security=low.")
    auth.add_argument("--login-extra", action="append", default=[], metavar="NAME=VALUE",
                      help="Extra login form field (repeatable), e.g. Login=Login. With "
                           "--login-browser, NAME is the field's label as it reads on the "
                           "page, e.g. Organization=acme.")
    auth.add_argument("--login-browser", action="store_true",
                      help="Log in through a real browser: for login pages drawn by "
                           "JavaScript (React, Vue, Angular) and multi-step logins.")
    auth.add_argument("--browser-session", metavar="FILE",
                      help="Reuse a session you logged into by hand, saved with "
                           "`dast-scan record-session URL` — for OTP, SSO and CAPTCHA "
                           "logins. Replaces --login-url / --username / --password.")
    auth.add_argument("--idor-username",
                      help="Second identity's username — enables the IDOR/BOLA check.")
    auth.add_argument("--idor-password", help="Second identity's password.")
    auth.add_argument("--persona", action="append", default=[],
                      metavar="LABEL:LEVEL:USER:PASSWORD",
                      help="Another account for the IDOR/BOLA and privilege-escalation "
                           "checks, signing in on the main login page. LEVEL is lower "
                           "(less privilege), peer (another user at the same level) or "
                           "team (less privilege, may see the main account's data). "
                           "Repeatable, up to 5; sign the scan in as the most privileged "
                           "account.")
    auth.add_argument("--persona-token", action="append", default=[],
                      metavar="LABEL:LEVEL:TOKEN",
                      help="Another account that sends a bearer token instead of logging "
                           "in. Repeatable.")

    oauth = p.add_argument_group("authenticated scanning (OAuth2)")
    oauth.add_argument("--oauth-token-url",
                       help="OAuth2 token endpoint. Enables OAuth2 auth. Its host must be "
                            "in scope and authorized (the identity provider is usually a "
                            "separate host from the target).")
    oauth.add_argument("--oauth-grant", default="client_credentials",
                       choices=["client_credentials", "password", "refresh_token"],
                       help="OAuth2 grant type (default: client_credentials).")
    oauth.add_argument("--oauth-client-id", help="OAuth2 client id.")
    oauth.add_argument("--oauth-client-secret", default="", help="OAuth2 client secret.")
    oauth.add_argument("--oauth-scope", help="Requested OAuth2 scope(s).")
    oauth.add_argument("--oauth-username", help="Resource-owner username (password grant).")
    oauth.add_argument("--oauth-password", help="Resource-owner password (password grant).")
    oauth.add_argument("--oauth-refresh-token", help="Refresh token (refresh_token grant).")
    oauth.add_argument("--oauth-basic-auth", action="store_true",
                       help="Send client credentials as an HTTP Basic header "
                            "(client_secret_basic) instead of in the request body.")

    token = p.add_argument_group("authenticated scanning (API-minted token)")
    token.add_argument(
        "--dynamic-token", metavar="FILE",
        help="JSON file describing a token the API mints for itself: how to request "
             "it, where it is in the response, where to send it, and how often to "
             "re-fetch it. One flag rather than ten because the shape is too wide "
             "for a flag each; see docs/HOW_TO_RUN_A_SCAN.md. Without this, a pasted "
             "token that expires mid-scan leaves the rest of the run unauthenticated.")

    remote = p.add_argument_group(
        "remote server mode",
        "Drive a running NovaScan server instead of scanning in-process. API "
        "definition files (--openapi/--postman/--har) are uploaded with the scan.",
    )
    add_connection_args(remote)
    remote.add_argument("--saved-target", metavar="NAME_OR_ID",
                        help="Scan a target saved on the server (its login, API definition "
                             "and settings). --openapi/--postman/--har, --profile, "
                             "--max-depth/--max-pages, --passive, --dynamic and --rate-limit "
                             "override it for this scan (remote only).")
    remote.add_argument("--workspace", metavar="ID",
                        help="Workspace the server-side scan belongs to (remote only).")
    remote.add_argument("--rate-limit", type=float, metavar="RPS",
                        help="Per-scan request-rate ceiling, 0 < RPS <= 100 (remote only).")
    remote.add_argument("--exclude-path", action="append", default=[], metavar="REGEX",
                        help="Regex path exclusion (repeatable): pages to keep the scan "
                             "away from, such as a sign-out or a reset-the-data button.")
    remote.add_argument("--override-verification", action="store_true",
                        help="Admin only: scan a host the server has not verified "
                             "(audit-logged; remote only).")
    remote.add_argument("--fail-on-new", choices=list(_SEV_RANK), default=None,
                        help="Exit 1 if a finding the server's diff marks new or regressed "
                             "is at or above this severity (remote only).")
    remote.add_argument("--include-triaged", action="store_true",
                        help="Count findings the server triaged false_positive/accepted_risk "
                             "in --fail-on/--fail-on-new (excluded by default; remote only).")
    remote.add_argument("--timeout", type=float, default=None, metavar="SECONDS",
                        help="Give up waiting after this long (default 3600) and exit 3.")
    remote.add_argument("--no-cancel-on-timeout", action="store_true",
                        help="On --timeout, leave the server-side scan running.")
    return p


def add_connection_args(group) -> None:  # type: ignore[no-untyped-def]
    """Server/token/TLS flags, shared by remote scan mode and ``dast-scan remote``."""
    group.add_argument("--server", default=None, metavar="URL",
                       help="NovaScan server base URL (env NOVASCAN_SERVER). Switches to "
                            "remote mode; --server '' forces a local scan.")
    group.add_argument("--token", default=None,
                       help="API token (prefer env NOVASCAN_TOKEN: a flag lands in shell "
                            "history and CI logs).")
    group.add_argument("--ca-bundle", metavar="PATH",
                       help="PEM CA bundle for a server behind a private CA.")
    group.add_argument("--insecure", action="store_true",
                       help="Do NOT verify the server's TLS certificate (dangerous).")


def _kv_pairs(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        key, _, value = item.partition("=")
        out[key.strip()] = value
    return out


def _secondary_login_from_opts(
    opts: argparse.Namespace, primary: FormLoginConfig | None
) -> FormLoginConfig | None:
    if not opts.idor_username:
        return None
    if primary is None:
        raise ValueError("--idor-username requires a primary login (--login-url ...)")
    if not opts.idor_password:
        raise ValueError("--idor-username requires --idor-password")
    return replace(primary, username=opts.idor_username, password=opts.idor_password)


def _personas_from_opts(
    opts: argparse.Namespace, primary: FormLoginConfig | None
) -> list[Persona] | None:
    """--persona / --persona-token as personas (scanner/personas.py)."""
    out: list[Persona] = []
    for raw in getattr(opts, "persona", None) or []:
        if primary is None:
            raise ValueError("--persona signs in on the main login page: it needs "
                             "--login-url ... (or use --persona-token)")
        label, level, user, password = parse_persona(raw, token=False)
        level, shares = level_and_sharing(level)
        out.append(Persona(label, level, login=replace(primary, username=user,
                                                       password=password),
                           shares_data=shares))
    for raw in getattr(opts, "persona_token", None) or []:
        label, level, _, token = parse_persona(raw, token=True)
        level, shares = level_and_sharing(level)
        out.append(Persona(label, level, headers={"Authorization": bearer_auth_header(token)},
                           shares_data=shares))
    labels = [p.label.lower() for p in out]
    if len(set(labels)) != len(labels):
        raise ValueError("each --persona needs its own label")
    if len(out) > MAX_PERSONAS:
        raise ValueError(f"at most {MAX_PERSONAS} personas")
    return out or None


def _auth_headers_from_opts(opts: argparse.Namespace) -> dict[str, str]:
    """Assemble static auth headers from --bearer / --basic / --auth-header."""
    headers: dict[str, str] = {}
    if opts.bearer:
        headers["Authorization"] = bearer_auth_header(opts.bearer)
    if opts.basic:
        user, sep, password = opts.basic.partition(":")
        if not sep:
            raise ValueError("--basic must be USER:PASS")
        headers["Authorization"] = basic_auth_header(user, password)
    for item in opts.auth_header:
        name, sep, value = item.partition(":")
        if not sep:
            raise ValueError(f"--auth-header must be 'Name: Value' (got {item!r})")
        headers[name.strip()] = value.strip()
    return headers


def _login_from_opts(opts: argparse.Namespace) -> FormLoginConfig | None:
    session_file = getattr(opts, "browser_session", None)
    if session_file:
        try:
            state = Path(session_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"cannot read {session_file}: {exc.strerror or exc}") from exc
        return FormLoginConfig(
            login_url="", username_field="username", password_field="password",
            username="", password="",
            verify_url=opts.verify_url or opts.target,
            success_contains=opts.success_contains,
            failure_contains=opts.failure_contains,
            browser_state=state,
        )
    if not opts.login_url:
        if getattr(opts, "login_browser", False):
            raise ValueError("--login-browser requires --login-url")
        return None
    if not opts.username or not opts.password:
        raise ValueError("--login-url requires --username and --password")
    return FormLoginConfig(
        login_url=opts.login_url,
        username_field=opts.username_field,
        password_field=opts.password_field,
        username=opts.username,
        password=opts.password,
        extra_fields=_kv_pairs(opts.login_extra),
        csrf_field=opts.csrf_field,
        cookies=_kv_pairs(opts.login_cookie),
        verify_url=opts.verify_url,
        success_contains=opts.success_contains,
        failure_contains=opts.failure_contains,
        browser=bool(getattr(opts, "login_browser", False)),
    )


def _oauth_from_opts(opts: argparse.Namespace):  # type: ignore[no-untyped-def]
    if not opts.oauth_token_url:
        return None
    if not opts.oauth_client_id:
        raise ValueError("--oauth-token-url requires --oauth-client-id")
    from scanner.http_engine import OAuth2Config

    # OAuth2Config validates the grant-specific requirements (username/password for
    # the password grant, a refresh token for the refresh grant) and raises a clear
    # error, so the CLI does not re-check them here.
    return OAuth2Config(
        token_url=opts.oauth_token_url,
        client_id=opts.oauth_client_id,
        client_secret=opts.oauth_client_secret,
        grant=opts.oauth_grant,
        scope=opts.oauth_scope,
        username=opts.oauth_username,
        password=opts.oauth_password,
        refresh_token=opts.oauth_refresh_token,
        use_basic_auth=opts.oauth_basic_auth,
    )


def _dynamic_token_from_opts(opts: argparse.Namespace):  # type: ignore[no-untyped-def]
    """Read ``--dynamic-token FILE`` into a config.

    A file rather than a flag per field: the shape (request, extraction, application,
    interval) is too wide for a readable command line, and it is the kind of thing a
    team commits next to its pipeline config once and reuses.
    """
    path = getattr(opts, "dynamic_token", None)
    if not path:
        return None
    from scanner.http_engine import DynamicTokenConfig

    try:
        raw = json.loads(Path(path).read_text())
    except OSError as exc:
        raise ValueError(f"could not read --dynamic-token file {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"--dynamic-token file {path} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"--dynamic-token file {path} must contain a JSON object")
    unknown = set(raw) - {f.name for f in fields(DynamicTokenConfig)}
    if unknown:
        raise ValueError(
            f"--dynamic-token file has unknown field(s): {', '.join(sorted(unknown))}"
        )
    # DynamicTokenConfig validates the combinations and says what is wrong.
    return DynamicTokenConfig(**raw)


def _scope_from_target(target: str, exclude_paths: list[str] | tuple[str, ...] = ()) -> ScopeConfig:
    """One rule for the target's origin. ``exclude_paths`` are regexes (``re.search`` on
    the path) the scan never requests — the local equivalent of a server scan's
    exclusions, so a sign-out, a reset-the-database or a change-the-security-level page
    can be kept out of a scan run from the command line."""
    parts = urlsplit(target)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("target must be an http(s) URL")
    for pattern in exclude_paths:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"--exclude-path {pattern!r} is not a valid regex: {exc}") from None
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return ScopeConfig(
        rules=(
            ScopeRule(
                host=parts.hostname,
                schemes=frozenset({parts.scheme}),
                ports=frozenset({port}),
                exclude_paths=tuple(exclude_paths),
            ),
        )
    )


def _build_report(state: AppState, record) -> ScanReport:  # type: ignore[no-untyped-def]
    stats = {
        k: v
        for k, v in (record.result or {}).items()
        if k not in {"findings", "findings_by_severity"}
    }
    stats.setdefault("active", record.active)
    stats.setdefault("dynamic", record.dynamic)
    stats["started_at"] = record.started_at.isoformat() if record.started_at else None
    stats["finished_at"] = record.finished_at.isoformat() if record.finished_at else None
    attestation = state.report_attestation([record])
    return ScanReport(
        scan_id=record.id,
        target=record.target,
        seed_url=record.seed_url,
        status=record.status,
        started_at=record.started_at,
        finished_at=record.finished_at,
        generated_at=datetime.now(UTC),
        findings=record.findings,
        # This scan's own target, as authorized when it started, the same as the
        # API's reports. It listed every rule and every target's grants, as they stood
        # when the report was written.
        scope_rules=attestation[0],
        authorizations=attestation[1],
        attestation_recorded_at=attestation[2],
        stats=stats,
        # Same white-label env vars as the API's reports.
        org_name=os.environ.get("DAST_REPORT_ORG_NAME", "").strip(),
        org_logo_url=os.environ.get("DAST_REPORT_LOGO_URL", "").strip(),
        report_title=os.environ.get("DAST_REPORT_TITLE", "").strip(),
        prepared_for=os.environ.get("DAST_REPORT_PREPARED_FOR", "").strip(),
    )


def _read(path: str, flag: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        print(f"error: cannot read --{flag} file: {exc}", file=sys.stderr)
        return None


def _import_surface(opts, source: str):  # type: ignore[no-untyped-def]
    """Parse the chosen import file into (inputs, endpoints), or None on failure.

    Returning None rather than raising keeps the caller's exit-code handling in one
    place; every failure path here has already printed why.
    """
    from scanner.importers import parse_har, parse_openapi, parse_postman

    text = _read(getattr(opts, source), source)
    if text is None:
        return None

    if source == "openapi":
        result = parse_openapi(text, base_url=opts.target)
        label = "OpenAPI spec"
    elif source == "postman":
        environment = None
        if opts.postman_env:
            environment = _read(opts.postman_env, "postman-env")
            if environment is None:
                return None
        result = parse_postman(text, base_url=opts.target, environment=environment)
        label = "Postman collection"
    else:
        # Restricted to the target's host: a capture of a real session is full of
        # third-party requests we hold no authorization for, and they should not
        # reach the scan configuration even though the scope gate would refuse them.
        result = parse_har(text, base_url=opts.target)
        label = "HAR capture"

    if not result.inputs:
        print(f"error: no injectable inputs found in the {label}", file=sys.stderr)
        return None
    if not opts.quiet:
        print(
            f"imported {len(result.inputs)} inputs, {len(result.endpoints)} endpoints "
            f"from {getattr(opts, source)}",
            file=sys.stderr,
        )
    return result.inputs, result.endpoints


def _gate_tripped(findings, fail_on: str | None) -> bool:  # type: ignore[no-untyped-def]
    if not fail_on:
        return False
    threshold = _SEV_RANK[fail_on]
    return any(_SEV_RANK.get(str(f.severity), 9) <= threshold for f in findings)


#: ``--flag`` -> (speed field, lowest, highest); the server applies its own ceilings.
_SPEED_FLAGS = {
    "concurrency": ("concurrency", 1, 8),
    "browser_concurrency": ("browser_concurrency", 1, 8),
    "time_limit": ("time_limit_minutes", 5, 10080),
    "request_budget": ("request_budget", 100, 2_000_000),
}


def speed_from_opts(opts: argparse.Namespace) -> dict | None:
    """The speed settings the flags set (api/schemas.py ScanSpeedIn), or None.
    Raises ValueError for a value out of range."""
    out: dict[str, int] = {}
    for dest, (field, low, high) in _SPEED_FLAGS.items():
        value = getattr(opts, dest, None)
        if value is None:
            continue
        if not low <= value <= high:
            flag = "--" + dest.replace("_", "-")
            raise ValueError(f"{flag} must be between {low} and {high}")
        out[field] = value
    return out or None


async def _run(opts: argparse.Namespace) -> int:
    if not opts.target:
        print("error: a target URL is required", file=sys.stderr)
        return 2
    try:
        scope = _scope_from_target(opts.target, opts.exclude_path)
        login = _login_from_opts(opts)
        secondary_login = _secondary_login_from_opts(opts, login)
        personas = _personas_from_opts(opts, login)
        auth_headers = _auth_headers_from_opts(opts)
        oauth = _oauth_from_opts(opts)
        dynamic_token = _dynamic_token_from_opts(opts)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not (opts.authorized_by or "").strip():
        print("error: --authorized-by is required (authorization attestation)", file=sys.stderr)
        return 2
    from api.policies import builtin, builtin_policies
    from api.state import speed_problems

    try:
        speed = speed_from_opts(opts)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    problems = speed_problems(speed)
    if problems:
        print("error: " + "; ".join(problems), file=sys.stderr)
        return 2
    if builtin(opts.profile) is None:
        names = ", ".join(p.id for p in builtin_policies())
        print(f"error: unknown scan policy {opts.profile!r}. A local scan can use the "
              f"built-in policies ({names}); custom policies need --server.",
              file=sys.stderr)
        return 2

    imported_inputs = imported_endpoints = None
    chosen = [f for f in ("openapi", "postman", "har") if getattr(opts, f, None)]
    if len(chosen) > 1:
        print(f"error: choose one import source, got --{' --'.join(chosen)}", file=sys.stderr)
        return 2
    if chosen:
        outcome = _import_surface(opts, chosen[0])
        if outcome is None:
            return 2
        imported_inputs, imported_endpoints = outcome

    host = next(iter(scope.rules)).host
    # The OAuth2 token endpoint is a real outbound request through the scope gate, and
    # the identity provider is usually a different host than the target. Add it to
    # scope and authorize it under the same attestation, or the token fetch is refused.
    idp_host = None
    if oauth is not None:
        idp_host = urlsplit(oauth.token_url).hostname
        if idp_host and idp_host != host:
            idp_parts = urlsplit(oauth.token_url)
            scope = ScopeConfig(
                rules=(
                    *scope.rules,
                    ScopeRule(host=idp_host, schemes=frozenset({idp_parts.scheme or "https"})),
                )
            )

    state = AppState(audit_path=None)  # in-memory; CLI run is self-contained
    state.set_scope_config(scope)
    state.authorize(host, authorized_by=opts.authorized_by, method="cli-attestation")
    if idp_host and idp_host != host:
        state.authorize(idp_host, authorized_by=opts.authorized_by,
                        method="cli-attestation (oauth token endpoint)")

    record = state.create_scan(
        opts.target,
        max_depth=opts.max_depth,
        max_pages=opts.max_pages,
        active=not opts.passive,
        dynamic=opts.dynamic,
        allow_destructive=opts.allow_destructive,
        profile=opts.profile,
        speed=speed,
        auth_headers=auth_headers,
        login=login,
        secondary_login=secondary_login,
        personas=personas,
        oauth=oauth,
        dynamic_token=dynamic_token,
        imported_inputs=imported_inputs,
        imported_endpoints=imported_endpoints,
    )
    if not opts.quiet:
        print(f"scanning {opts.target} (scope: {host}) ...", file=sys.stderr)
    await state.run_scan(record)

    # A stopped scan still writes its reports (they say they are partial); one that
    # failed, was refused or cancelled has nothing to report.
    if record.status not in {"completed", "stopped"}:
        print(f"scan {record.status}: {record.error}", file=sys.stderr)
        return 3

    if login is not None and not opts.quiet:
        authed = (record.result or {}).get("authenticated")
        print(f"authenticated session: {authed}", file=sys.stderr)

    report = _build_report(state, record)
    done = report.completeness
    if not done.complete:
        print(f"warning: {done.reason} These are PARTIAL results", file=sys.stderr)
    if opts.json_path:
        _write(opts.json_path, json.dumps(to_json(report), indent=2))
    if opts.sarif_path:
        _write(opts.sarif_path, json.dumps(to_sarif(report), indent=2))
    if opts.junit_path:
        _write(opts.junit_path, to_junit(report))
    if opts.html_path:
        _write(opts.html_path, render_html(report))
    if opts.pdf_path:
        if not pdf_report.available():
            print("error: --pdf needs Playwright/Chromium (pip install '.[browser]' && "
                  "playwright install chromium)", file=sys.stderr)
            return 2
        pdf = await pdf_report.render_pdf(report)
        with open(opts.pdf_path, "wb") as fh:
            fh.write(pdf)
    if opts.compliance_path or opts.compliance_json_path:
        keys = (
            [s.strip() for s in opts.compliance_standards.split(",") if s.strip()]
            if opts.compliance_standards
            else None
        )
        try:
            compliance = build_compliance_report(report, keys)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if opts.compliance_path:
            # Link control evidence to the main HTML report when one was written.
            href = os.path.basename(opts.html_path) if opts.html_path else ""
            fmt = opts.compliance_format
            if fmt == "csv":
                _write(opts.compliance_path, to_csv(compliance))
            elif fmt == "pdf":
                if not pdf_report.available():
                    print("error: --compliance-format pdf needs Playwright/Chromium "
                          "(pip install '.[browser]' && playwright install chromium)",
                          file=sys.stderr)
                    return 2
                pdf = await render_compliance_pdf(compliance, main_report_href=href)
                with open(opts.compliance_path, "wb") as fh:
                    fh.write(pdf)
            else:
                _write(opts.compliance_path,
                       render_compliance_html(compliance, main_report_href=href))
        if opts.compliance_json_path:
            _write(opts.compliance_json_path, json.dumps(to_compliance_json(compliance), indent=2))

    _print_summary(report, quiet=opts.quiet)
    if _gate_tripped(record.findings, opts.fail_on):
        return 1
    # Finding nothing in part of the target is not a pass.
    if not done.complete and not opts.allow_partial:
        print("gate: FAILED: the scan did not complete (--allow-partial gates partial "
              "results anyway)", file=sys.stderr)
        return 3
    return 0


def _write(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def _print_summary(report: ScanReport, *, quiet: bool) -> None:
    _print_findings(report.findings_sorted(), report.summary(), quiet=quiet)


def _print_findings(findings, summary: dict, *, quiet: bool) -> None:  # type: ignore[no-untyped-def]
    """Findings table + summary line; ``findings`` is pre-sorted, most severe first."""
    if not quiet:
        for f in findings:
            param = f" [{f.param}]" if f.param else ""
            print(f"  {str(f.severity).upper():9} {f.cwe:9} {f.title}{param}")
    counts = " ".join(f"{s}={summary.get(s, 0)}" for s in ("critical", "high", "medium", "low"))
    print(f"findings: {summary.get('total', 0)} ({counts})")


# Flags with no in-process meaning; a local scan refuses them rather than ignoring them.
_REMOTE_ONLY = {
    "token": "--token", "ca_bundle": "--ca-bundle", "insecure": "--insecure",
    "workspace": "--workspace", "rate_limit": "--rate-limit",
    "override_verification": "--override-verification", "fail_on_new": "--fail-on-new",
    "include_triaged": "--include-triaged",
    "timeout": "--timeout", "no_cancel_on_timeout": "--no-cancel-on-timeout",
    "saved_target": "--saved-target",
}

# What a scan uses when the flag is not given (a --saved-target keeps its own).
_SCAN_DEFAULTS = {"max_depth": 2, "max_pages": 50, "profile": "deep"}


def _fill_defaults(opts: argparse.Namespace) -> None:
    """Record which scan settings were passed explicitly, then fill the defaults."""
    opts.explicit = {k for k in _SCAN_DEFAULTS if getattr(opts, k) is not None}
    for key, value in _SCAN_DEFAULTS.items():
        if getattr(opts, key) is None:
            setattr(opts, key, value)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # `remote` is dispatched before argparse sees it, so the positional target keeps
    # working unchanged ("remote" is never a valid http(s) target URL anyway).
    if argv and argv[0] == "remote":
        from cli.remote import remote_main

        return remote_main(argv[1:])
    if argv and argv[0] == "infer-openapi":
        from cli.infer import infer_main

        return infer_main(argv[1:])
    if argv and argv[0] == "record-session":
        from cli.record_session import record_session_main

        return record_session_main(argv[1:])
    opts = build_parser().parse_args(argv)
    _fill_defaults(opts)
    server = opts.server if opts.server is not None else os.environ.get("NOVASCAN_SERVER", "")
    if server.strip():
        from cli.remote import run_remote_scan

        return run_remote_scan(opts, server.strip())
    used = [flag for dest, flag in _REMOTE_ONLY.items() if getattr(opts, dest)]
    if used:
        print(f"error: {', '.join(used)} only apply with --server (remote mode)", file=sys.stderr)
        return 2
    return asyncio.run(_run(opts))


if __name__ == "__main__":
    sys.exit(main())
