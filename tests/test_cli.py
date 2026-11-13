"""The dast-scan CLI: exit-code gate, report output, and the authorization guard.

These are sync tests: ``main()`` runs its own event loop via ``asyncio.run``, so we
must not already be inside one. respx patches httpx globally, so it still applies.
"""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from cli.main import main


@pytest.fixture(autouse=True)
def _local_mode(monkeypatch):  # type: ignore[no-untyped-def]
    """These tests exercise the in-process scanner: a NOVASCAN_SERVER exported in the
    developer's shell must not silently switch them to remote mode."""
    monkeypatch.delenv("NOVASCAN_SERVER", raising=False)
    monkeypatch.delenv("NOVASCAN_TOKEN", raising=False)

HTML = {"content-type": "text/html"}
TARGET = "https://app.example.com/search?q=1"


def _q(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


def _vulnerable(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text=f"<html>results for {_q(request)}</html>", headers=HTML)


SECURE_HEADERS = {
    "content-type": "text/html",
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()",
    "x-xss-protection": "0",
}


def _safe(request: httpx.Request) -> httpx.Response:
    import html

    return httpx.Response(200, text=f"<html>results for {html.escape(_q(request))}</html>",
                          headers=SECURE_HEADERS)


def test_gate_trips_on_high_finding(tmp_path) -> None:  # type: ignore[no-untyped-def]
    out = tmp_path / "report.json"
    sarif = tmp_path / "report.sarif"
    with respx.mock:
        respx.route(host="app.example.com").mock(side_effect=_vulnerable)
        code = main([
            TARGET, "--authorized-by", "tester@corp", "--fail-on", "high",
            "--json", str(out), "--sarif", str(sarif), "--quiet",
        ])
    assert code == 1  # a High XSS finding trips the gate

    report = json.loads(out.read_text())
    assert report["summary"]["total"] >= 1
    assert any(f["cwe"] == "CWE-79" for f in report["findings"])
    assert json.loads(sarif.read_text())["version"] == "2.1.0"


def test_gate_passes_on_clean_target(tmp_path) -> None:  # type: ignore[no-untyped-def]
    with respx.mock:
        respx.route(host="app.example.com").mock(side_effect=_safe)
        code = main([TARGET, "--authorized-by", "tester@corp", "--fail-on", "high", "--quiet"])
    assert code == 0


def test_no_fail_on_returns_zero_even_with_findings() -> None:
    with respx.mock:
        respx.route(host="app.example.com").mock(side_effect=_vulnerable)
        code = main([TARGET, "--authorized-by", "tester@corp", "--quiet"])
    assert code == 0  # findings exist, but no threshold was set


def test_empty_authorization_is_rejected() -> None:
    code = main([TARGET, "--authorized-by", "   ", "--quiet"])
    assert code == 2  # authorization attestation required — nothing scanned


def test_non_http_target_is_rejected() -> None:
    code = main(["ftp://app.example.com/", "--authorized-by", "t", "--quiet"])
    assert code == 2


# ----------------------------------------------------------- login flag wiring
from cli.main import _kv_pairs, _login_from_opts, build_parser  # noqa: E402


def test_kv_pairs_parses_repeatable_flags() -> None:
    assert _kv_pairs(["security=low", "Login=Login", "empty="]) == {
        "security": "low",
        "Login": "Login",
        "empty": "",
    }


def test_login_from_opts_builds_config() -> None:
    opts = build_parser().parse_args(
        [
            "https://app.example.com/",
            "--authorized-by", "t",
            "--login-url", "https://app.example.com/login.php",
            "--username", "admin",
            "--password", "password",
            "--csrf-field", "user_token",
            "--login-cookie", "security=low",
            "--login-extra", "Login=Login",
            "--verify-url", "https://app.example.com/index.php",
        ]
    )
    cfg = _login_from_opts(opts)
    assert cfg is not None
    assert cfg.login_url == "https://app.example.com/login.php"
    assert cfg.csrf_field == "user_token"
    assert cfg.cookies == {"security": "low"}
    assert cfg.extra_fields == {"Login": "Login"}


def test_login_absent_returns_none() -> None:
    opts = build_parser().parse_args(["https://app.example.com/", "--authorized-by", "t"])
    assert _login_from_opts(opts) is None


def test_login_url_requires_credentials() -> None:
    opts = build_parser().parse_args(
        ["https://app.example.com/", "--authorized-by", "t",
         "--login-url", "https://app.example.com/login.php"]
    )
    try:
        _login_from_opts(opts)
        raise AssertionError("expected ValueError")
    except ValueError:
        pass


def test_secondary_login_derives_from_primary() -> None:
    from cli.main import _login_from_opts, _secondary_login_from_opts
    opts = build_parser().parse_args(
        ["https://app.example.com/", "--authorized-by", "t",
         "--login-url", "https://app.example.com/login", "--username", "alice",
         "--password", "pw1", "--idor-username", "bob", "--idor-password", "pw2"]
    )
    primary = _login_from_opts(opts)
    secondary = _secondary_login_from_opts(opts, primary)
    assert secondary is not None
    assert secondary.username == "bob" and secondary.password == "pw2"
    assert secondary.login_url == primary.login_url  # same form, different creds


def test_secondary_login_requires_primary() -> None:
    from cli.main import _secondary_login_from_opts
    opts = build_parser().parse_args(
        ["https://app.example.com/", "--authorized-by", "t", "--idor-username", "bob"]
    )
    try:
        _secondary_login_from_opts(opts, None)
        raise AssertionError("expected ValueError")
    except ValueError:
        pass


def test_oauth_from_opts_builds_config() -> None:
    from cli.main import _oauth_from_opts

    opts = build_parser().parse_args(
        [
            "https://api.example.com/",
            "--authorized-by", "t",
            "--oauth-token-url", "https://idp.example.com/token",
            "--oauth-client-id", "svc",
            "--oauth-client-secret", "s3cret",
            "--oauth-scope", "read write",
        ]
    )
    cfg = _oauth_from_opts(opts)
    assert cfg is not None
    assert cfg.token_url == "https://idp.example.com/token"
    assert cfg.client_id == "svc"
    assert cfg.grant == "client_credentials"
    assert cfg.scope == "read write"


def test_oauth_absent_returns_none() -> None:
    from cli.main import _oauth_from_opts

    opts = build_parser().parse_args(["https://api.example.com/", "--authorized-by", "t"])
    assert _oauth_from_opts(opts) is None


def test_oauth_token_url_requires_client_id() -> None:
    import pytest as _pytest

    from cli.main import _oauth_from_opts

    opts = build_parser().parse_args(
        ["https://api.example.com/", "--authorized-by", "t",
         "--oauth-token-url", "https://idp.example.com/token"]
    )
    with _pytest.raises(ValueError, match="oauth-client-id"):
        _oauth_from_opts(opts)


def test_oauth_password_grant_requires_credentials() -> None:
    import pytest as _pytest

    from cli.main import _oauth_from_opts

    opts = build_parser().parse_args(
        ["https://api.example.com/", "--authorized-by", "t",
         "--oauth-token-url", "https://idp.example.com/token",
         "--oauth-client-id", "svc", "--oauth-grant", "password"]
    )
    with _pytest.raises(ValueError, match="username and password"):
        _oauth_from_opts(opts)


def test_compliance_csv_format(tmp_path) -> None:  # type: ignore[no-untyped-def]
    out = tmp_path / "compliance.csv"
    with respx.mock:
        respx.route(host="app.example.com").mock(side_effect=_vulnerable)
        code = main([
            TARGET, "--authorized-by", "tester@corp", "--quiet",
            "--compliance", str(out), "--compliance-format", "csv",
            "--compliance-standards", "owasp-top10",
        ])
    assert code == 0
    text = out.read_text()
    assert "," in text.splitlines()[0] and not text.lstrip().startswith("<")


def test_compliance_pdf_format_needs_chromium(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from reports import pdf_report

    monkeypatch.setattr(pdf_report, "available", lambda: False)
    with respx.mock:
        respx.route(host="app.example.com").mock(side_effect=_safe)
        code = main([
            TARGET, "--authorized-by", "tester@corp", "--quiet", "--passive",
            "--compliance", str(tmp_path / "c.pdf"), "--compliance-format", "pdf",
        ])
    assert code == 2


def test_empty_server_flag_forces_local_mode(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("NOVASCAN_SERVER", "https://novascan.example.com")
    with respx.mock:  # only the target is routed: a call to the server would fail
        respx.route(host="app.example.com").mock(side_effect=_safe)
        code = main(["--server", "", TARGET, "--authorized-by", "t", "--quiet", "--passive"])
    assert code == 0


# -------------------------------------------------- a scan that did not complete
def _ended(status: str, result: dict):  # type: ignore[no-untyped-def]
    async def run_scan(self, record):  # type: ignore[no-untyped-def]
        record.status, record.result, record.findings = status, dict(result), []
    return run_scan


@pytest.mark.parametrize("status, result", [
    ("stopped", {"stop_reason": "deadline reached"}),
    ("completed", {"session_lost": True}),
])
def test_an_incomplete_scan_exits_3_but_writes_its_reports(  # type: ignore[no-untyped-def]
        status, result, tmp_path, monkeypatch, capsys) -> None:
    from api.state import AppState

    monkeypatch.setattr(AppState, "run_scan", _ended(status, result))
    out = tmp_path / "report.json"
    code = main([TARGET, "--authorized-by", "tester@corp", "--fail-on", "high",
                 "--json", str(out), "--quiet"])
    assert code == 3  # finding nothing in part of the target is not a pass
    assert json.loads(out.read_text())["scan"]["completeness"]["complete"] is False
    assert "PARTIAL results" in capsys.readouterr().err


def test_allow_partial_gates_an_incomplete_scan_like_a_complete_one(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from api.state import AppState

    monkeypatch.setattr(AppState, "run_scan", _ended("stopped", {"stop_reason": "deadline"}))
    assert main([TARGET, "--authorized-by", "tester@corp", "--fail-on", "high", "--quiet",
                 "--allow-partial"]) == 0
