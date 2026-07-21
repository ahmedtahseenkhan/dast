"""``dast-scan`` — run a scan from the command line and gate a build on the result.

Exit codes (chosen so CI can branch on them):
  0  scan ran; no findings at/above --fail-on (or no threshold set)
  1  scan ran; findings at/above --fail-on  (the gate tripped)
  2  usage / authorization error (nothing was scanned)
  3  the scan itself failed (network, auth, crawl error)

Safety: a scan refuses to start without an explicit ``--authorized-by`` attestation
and a scope, exactly like the API's authorization gate.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import replace
from datetime import UTC, datetime
from urllib.parse import urlsplit

from api.state import AppState
from reports import ScanReport, pdf_report, render_html, to_json, to_junit, to_sarif
from reports.compliance import (
    build_compliance_report,
    render_compliance_html,
    to_compliance_json,
)
from reports.compliance import (
    standard_keys as _compliance_keys,
)
from scanner.http_engine import FormLoginConfig, basic_auth_header, bearer_auth_header
from scanner.scope import ScopeConfig, ScopeRule

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="novascan", description="Run a NovaScan scan (headless).")
    p.add_argument("target", help="Seed URL to scan, e.g. https://staging.example.com/")
    p.add_argument(
        "--authorized-by",
        required=True,
        help="Who attests authorization to test this target (required — the gate).",
    )
    p.add_argument("--fail-on", choices=list(_SEV_RANK), default=None,
                   help="Exit 1 if any finding is at or above this severity.")
    p.add_argument("--max-depth", type=int, default=2)
    p.add_argument("--max-pages", type=int, default=50)
    p.add_argument("--passive", action="store_true", help="Passive checks only (no payloads).")
    p.add_argument("--dynamic", action="store_true", help="Use the JS-rendering crawler.")
    p.add_argument("--allow-destructive", action="store_true",
                   help="Enable DESTRUCTIVE checks (default-credential login attempts, "
                        "login-lockout bursting). Off by default; these send real logins "
                        "that can lock accounts. Logged in the audit trail.")
    p.add_argument("--openapi", metavar="PATH",
                   help="Import an OpenAPI/Swagger spec (JSON or YAML) as the attack "
                        "surface instead of crawling. Set the target to the API base URL.")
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
    auth.add_argument("--username-field", default="username", help="Username field name.")
    auth.add_argument("--password-field", default="password", help="Password field name.")
    auth.add_argument("--csrf-field", help="Hidden CSRF field on the login page (e.g. user_token).")
    auth.add_argument("--verify-url", help="Protected page fetched to confirm login succeeded.")
    auth.add_argument("--success-contains", help="Text that must appear once logged in.")
    auth.add_argument("--failure-contains", help="Text that must NOT appear once logged in.")
    auth.add_argument("--login-cookie", action="append", default=[], metavar="NAME=VALUE",
                      help="Cookie to set before login (repeatable), e.g. security=low.")
    auth.add_argument("--login-extra", action="append", default=[], metavar="NAME=VALUE",
                      help="Extra login form field (repeatable), e.g. Login=Login.")
    auth.add_argument("--idor-username",
                      help="Second identity's username — enables the IDOR/BOLA check.")
    auth.add_argument("--idor-password", help="Second identity's password.")
    return p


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
    if not opts.login_url:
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
    )


def _scope_from_target(target: str) -> ScopeConfig:
    parts = urlsplit(target)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("target must be an http(s) URL")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return ScopeConfig(
        rules=(
            ScopeRule(
                host=parts.hostname,
                schemes=frozenset({parts.scheme}),
                ports=frozenset({port}),
            ),
        )
    )


def _build_report(state: AppState, record) -> ScanReport:  # type: ignore[no-untyped-def]
    stats = {
        k: v
        for k, v in (record.result or {}).items()
        if k not in {"findings", "findings_by_severity"}
    }
    return ScanReport(
        scan_id=record.id,
        target=record.target,
        seed_url=record.seed_url,
        status=record.status,
        started_at=record.started_at,
        finished_at=record.finished_at,
        generated_at=datetime.now(UTC),
        findings=record.findings,
        scope_rules=[f"{'/'.join(sorted(r.schemes))}://{r.host}" for r in state.scope.config.rules],
        authorizations=[
            {
                "target": a.target,
                "authorized_by": a.authorized_by,
                "authorized_at": a.authorized_at.isoformat(),
                "method": a.method,
            }
            for a in state.scope.authorizations()
        ],
        stats=stats,
    )


def _gate_tripped(findings, fail_on: str | None) -> bool:  # type: ignore[no-untyped-def]
    if not fail_on:
        return False
    threshold = _SEV_RANK[fail_on]
    return any(_SEV_RANK.get(str(f.severity), 9) <= threshold for f in findings)


async def _run(opts: argparse.Namespace) -> int:
    try:
        scope = _scope_from_target(opts.target)
        login = _login_from_opts(opts)
        secondary_login = _secondary_login_from_opts(opts, login)
        auth_headers = _auth_headers_from_opts(opts)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not opts.authorized_by.strip():
        print("error: --authorized-by is required (authorization attestation)", file=sys.stderr)
        return 2

    imported_inputs = imported_endpoints = None
    if opts.openapi:
        from scanner.importers import parse_openapi
        try:
            with open(opts.openapi, encoding="utf-8") as fh:
                spec_text = fh.read()
        except OSError as exc:
            print(f"error: cannot read --openapi file: {exc}", file=sys.stderr)
            return 2
        result = parse_openapi(spec_text, base_url=opts.target)
        imported_inputs, imported_endpoints = result.inputs, result.endpoints
        if not imported_inputs:
            print("error: no injectable inputs found in the OpenAPI spec", file=sys.stderr)
            return 2
        if not opts.quiet:
            print(f"imported {len(imported_inputs)} inputs, {len(imported_endpoints)} endpoints "
                  f"from {opts.openapi}", file=sys.stderr)

    host = next(iter(scope.rules)).host
    state = AppState(audit_path=None)  # in-memory; CLI run is self-contained
    state.set_scope_config(scope)
    state.authorize(host, authorized_by=opts.authorized_by, method="cli-attestation")

    record = state.create_scan(
        opts.target,
        max_depth=opts.max_depth,
        max_pages=opts.max_pages,
        active=not opts.passive,
        dynamic=opts.dynamic,
        allow_destructive=opts.allow_destructive,
        auth_headers=auth_headers,
        login=login,
        secondary_login=secondary_login,
        imported_inputs=imported_inputs,
        imported_endpoints=imported_endpoints,
    )
    if not opts.quiet:
        print(f"scanning {opts.target} (scope: {host}) ...", file=sys.stderr)
    await state.run_scan(record)

    if record.status not in {"completed"}:
        print(f"scan {record.status}: {record.error}", file=sys.stderr)
        return 3

    if login is not None and not opts.quiet:
        authed = (record.result or {}).get("authenticated")
        print(f"authenticated session: {authed}", file=sys.stderr)

    report = _build_report(state, record)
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
            _write(opts.compliance_path, render_compliance_html(compliance))
        if opts.compliance_json_path:
            _write(opts.compliance_json_path, json.dumps(to_compliance_json(compliance), indent=2))

    _print_summary(report, quiet=opts.quiet)
    return 1 if _gate_tripped(record.findings, opts.fail_on) else 0


def _write(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def _print_summary(report: ScanReport, *, quiet: bool) -> None:
    summary = report.summary()
    if not quiet:
        for f in report.findings_sorted():
            param = f" [{f.param}]" if f.param else ""
            print(f"  {str(f.severity).upper():9} {f.cwe:9} {f.title}{param}")
    counts = " ".join(f"{s}={summary.get(s, 0)}" for s in ("critical", "high", "medium", "low"))
    print(f"findings: {summary.get('total', 0)} ({counts})")


def main(argv: list[str] | None = None) -> int:
    return asyncio.run(_run(build_parser().parse_args(argv)))


if __name__ == "__main__":
    sys.exit(main())
