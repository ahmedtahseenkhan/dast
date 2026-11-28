"""dast-scan remote mode: drive a NovaScan server over REST (respx-mocked server)."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

import cli.remote as remote
from cli.main import main

SERVER = "https://novascan.example.com"
TARGET = "https://app.example.com/"
SID = "scan-123"
BASE = ["--server", SERVER, TARGET, "--authorized-by", "ci@corp"]
VERIFY_MSG = (
    "target app.example.com has not been verified as yours "
    "(DAST_REQUIRE_TARGET_VERIFICATION is on). To verify: POST /verifications ..."
)


def _scan(status: str, result: dict | None = None, error: str | None = None) -> dict:
    return {"id": SID, "target": "app.example.com", "seed_url": TARGET, "status": status,
            "result": result, "error": error}


def _finding(sev: str, title: str = "XSS", cwe: str = "CWE-79", status: str = "new") -> dict:
    return {"check_id": "x", "title": title, "severity": sev, "confidence": 0.9, "cwe": cwe,
            "param": "q", "fingerprint": f"fp-{sev}-{title}", "status": status}


@pytest.fixture(autouse=True)
def _env(monkeypatch):  # type: ignore[no-untyped-def]
    monkeypatch.delenv("NOVASCAN_SERVER", raising=False)
    monkeypatch.setenv("NOVASCAN_TOKEN", "env-token")


@pytest.fixture
def clock(monkeypatch):  # type: ignore[no-untyped-def]
    """Fake time: _sleep advances the clock and records the requested delays."""
    state = {"now": 0.0, "sleeps": []}

    def sleep(s: float) -> None:
        state["sleeps"].append(s)
        state["now"] += s

    monkeypatch.setattr(remote, "_sleep", sleep)
    monkeypatch.setattr(remote, "_clock", lambda: state["now"])
    return state


def _server(mock, statuses, findings=(), diff=None):  # type: ignore[no-untyped-def]
    mock.get(f"{SERVER}/healthz").respond(200, json={"status": "ok"})
    qs = mock.post(f"{SERVER}/quickscan").respond(201, json=_scan("queued"))
    mock.get(f"{SERVER}/scans/{SID}").mock(
        side_effect=[httpx.Response(200, json=s) for s in statuses]
    )
    mock.get(f"{SERVER}/scans/{SID}/findings").respond(200, json=list(findings))
    if diff is not None:
        mock.get(f"{SERVER}/scans/{SID}/report/diff").respond(200, json=diff)
    cancel = mock.post(f"{SERVER}/scans/{SID}/cancel").respond(200, json=_scan("cancelled"))
    return qs, cancel


# ------------------------------------------------------------------ flag mapping
def test_flags_map_onto_quickscan_payload(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        qs, _ = _server(mock, [_scan("running"), _scan("completed")])
        code = main([
            *BASE, "--max-depth", "3", "--max-pages", "120", "--passive", "--dynamic",
            "--profile", "light", "--allow-destructive",
            "--bearer", "apptoken", "--auth-header", "X-API-Key: abc",
            "--login-url", "https://app.example.com/login", "--username", "u",
            "--password", "p", "--csrf-field", "tok", "--login-cookie", "security=low",
            "--login-extra", "Login=Login", "--verify-url", "https://app.example.com/me",
            "--workspace", "ws1", "--rate-limit", "5", "--exclude-path", "^/logout",
            "--exclude-path", "^/admin", "--override-verification", "--quiet",
        ])
    assert code == 0
    req = qs.calls.last.request
    assert req.headers["authorization"] == "Bearer env-token"
    body = json.loads(req.content)
    assert body["target_url"] == TARGET and body["authorized_by"] == "ci@corp"
    assert body["confirm"] is True
    assert (body["max_depth"], body["max_pages"]) == (3, 120)
    assert body["active"] is False and body["dynamic"] is True
    assert body["profile"] == "light" and body["allow_destructive"] is True
    assert body["auth_headers"] == {"Authorization": "Bearer apptoken", "X-API-Key": "abc"}
    login = body["login"]
    assert login["login_url"] == "https://app.example.com/login"
    assert (login["username"], login["password"], login["csrf_field"]) == ("u", "p", "tok")
    assert login["cookies"] == {"security": "low"}
    assert login["extra_fields"] == {"Login": "Login"}
    assert login["verify_url"] == "https://app.example.com/me"
    assert body["workspace_id"] == "ws1" and body["rate_limit_rps"] == 5.0
    assert body["exclude_paths"] == ["^/logout", "^/admin"]
    assert body["override_verification"] is True


def test_defaults_payload_is_minimal(clock) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        qs, _ = _server(mock, [_scan("completed")])
        assert main([*BASE, "--quiet"]) == 0
    body = json.loads(qs.calls.last.request.content)
    assert body["active"] is True and body["profile"] == "deep"
    for key in ("auth_headers", "login", "workspace_id", "rate_limit_rps", "exclude_paths",
                "override_verification"):
        assert key not in body


def test_definition_oauth_and_second_identity_ride_in_the_payload(clock, tmp_path) -> None:  # type: ignore[no-untyped-def]
    spec = tmp_path / "orders.yaml"
    spec.write_text("openapi: 3.0.0\npaths: {}\n")
    with respx.mock(assert_all_called=False) as mock:
        qs, _ = _server(mock, [_scan("completed")])
        code = main([
            *BASE, "--openapi", str(spec),
            "--oauth-token-url", "https://idp.example.org/token", "--oauth-client-id", "svc",
            "--oauth-client-secret", "shh", "--oauth-scope", "read",
            "--login-url", "https://app.example.com/login", "--username", "alice",
            "--password", "pa", "--idor-username", "bob", "--idor-password", "pb", "--quiet",
        ])
    assert code == 0
    body = json.loads(qs.calls.last.request.content)
    assert body["api_definition"] == {
        "format": "openapi", "content": "openapi: 3.0.0\npaths: {}\n", "filename": "orders.yaml",
    }
    assert body["oauth"]["token_url"] == "https://idp.example.org/token"
    assert body["oauth"]["client_secret"] == "shh" and body["oauth"]["scope"] == "read"
    assert body["oauth"]["grant"] == "client_credentials"
    assert body["secondary_login"]["username"] == "bob"
    assert body["secondary_login"]["login_url"] == "https://app.example.com/login"


def test_postman_environment_is_uploaded_with_the_collection(clock, tmp_path) -> None:  # type: ignore[no-untyped-def]
    col, env = tmp_path / "c.json", tmp_path / "e.json"
    col.write_text("{}")
    env.write_text('{"values": []}')
    with respx.mock(assert_all_called=False) as mock:
        qs, _ = _server(mock, [_scan("completed")])
        assert main([*BASE, "--postman", str(col), "--postman-env", str(env), "--quiet"]) == 0
    body = json.loads(qs.calls.last.request.content)
    assert body["api_definition"]["format"] == "postman"
    assert body["api_definition"]["environment"] == '{"values": []}'


@pytest.mark.parametrize("flags, message", [
    (["--openapi", "missing.json"], "cannot read --openapi"),
    (["--openapi", "a", "--har", "b"], "choose one import source"),
    (["--idor-username", "bob"], "requires a primary login"),
    (["--oauth-token-url", "https://idp/token"], "requires --oauth-client-id"),
])
def test_bad_remote_flag_combinations_exit_2(flags, message, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock:  # any HTTP call would fail the test (unmatched route)
        code = main([*BASE, *flags])
    assert code == 2
    assert message in capsys.readouterr().err


def test_saved_target_scan_sends_only_explicit_overrides(clock, tmp_path) -> None:  # type: ignore[no-untyped-def]
    spec = tmp_path / "api.json"
    spec.write_text('{"openapi": "3.0.0", "paths": {}}')
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")])
        route = mock.post(f"{SERVER}/targets/orders%20api/scan").respond(
            201, json=_scan("queued")
        )
        code = main(["--server", SERVER, "--saved-target", "orders api", "--authorized-by",
                     "ci", "--profile", "light", "--openapi", str(spec), "--quiet"])
    assert code == 0
    body = json.loads(route.calls.last.request.content)
    assert body == {"profile": "light", "api_definition": {
        "format": "openapi", "content": '{"openapi": "3.0.0", "paths": {}}',
        "filename": "api.json",
    }}


def test_saved_target_refuses_flags_the_target_owns(capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock:
        code = main(["--server", SERVER, "--saved-target", "t", "--bearer", "x"])
    assert code == 2
    assert "--bearer cannot be combined with --saved-target" in capsys.readouterr().err
    with respx.mock:
        code = main(["--server", SERVER, "--saved-target", "t", TARGET])
    assert code == 2


def test_saved_target_is_remote_only(capsys) -> None:  # type: ignore[no-untyped-def]
    assert main(["--saved-target", "t", "--authorized-by", "x"]) == 2
    assert "--saved-target" in capsys.readouterr().err


def test_remote_only_flags_refused_in_local_mode(capsys) -> None:  # type: ignore[no-untyped-def]
    code = main([TARGET, "--authorized-by", "t", "--workspace", "ws1", "--quiet"])
    assert code == 2
    assert "--workspace" in capsys.readouterr().err


def test_env_server_switches_to_remote_mode(clock, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("NOVASCAN_SERVER", SERVER)
    with respx.mock(assert_all_called=False) as mock:
        qs, _ = _server(mock, [_scan("completed")])
        assert main([TARGET, "--authorized-by", "ci", "--quiet"]) == 0
    assert qs.called


def test_token_flag_warns_and_is_used(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        qs, _ = _server(mock, [_scan("completed")])
        assert main([*BASE, "--token", "cli-token", "--quiet"]) == 0
    assert qs.calls.last.request.headers["authorization"] == "Bearer cli-token"
    assert "shell history" in capsys.readouterr().err


# ------------------------------------------------------------------ gates
def test_fail_on_uses_server_findings(clock) -> None:  # type: ignore[no-untyped-def]
    findings = [_finding("medium"), _finding("high")]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], findings)
        assert main([*BASE, "--fail-on", "high", "--quiet"]) == 1
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], findings)
        assert main([*BASE, "--fail-on", "critical", "--quiet"]) == 0


def test_summary_line_matches_local_format(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], [_finding("low"), _finding("high")])
        main([*BASE])
    out = capsys.readouterr().out
    assert "findings: 2 (critical=0 high=1 medium=0 low=1)" in out
    assert out.index("HIGH") < out.index("LOW")  # most severe first


def test_fail_on_new_gates_only_on_new_or_regressed(clock) -> None:  # type: ignore[no-untyped-def]
    old_high = [_finding("high", "old")]
    no_change = {"baseline_scan_id": "s0", "new": [], "regressed": []}
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], old_high, no_change)
        assert main([*BASE, "--fail-on-new", "high", "--quiet"]) == 0
    regressed = {"baseline_scan_id": "s0", "new": [],
                 "regressed": [_finding("critical", "back")]}
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], old_high, regressed)
        assert main([*BASE, "--fail-on-new", "high", "--quiet"]) == 1
    new_low = {"baseline_scan_id": "s0", "new": [_finding("low")], "regressed": []}
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], old_high, new_low)
        assert main([*BASE, "--fail-on-new", "high", "--quiet"]) == 0


TRIAGED = [_finding("high", "fp", status="false_positive"),
           _finding("critical", "risk", status="accepted_risk"),
           _finding("low", "real", status="confirmed")]
EXCLUDED_MSG = ("2 findings excluded from the gate by triage (false_positive/accepted_risk); "
                "use --include-triaged to count them")


def test_fail_on_ignores_triaged_findings(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], TRIAGED)
        assert main([*BASE, "--fail-on", "high", "--quiet"]) == 0
    assert EXCLUDED_MSG in capsys.readouterr().err


def test_fail_on_include_triaged_counts_them(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], TRIAGED)
        assert main([*BASE, "--fail-on", "high", "--quiet", "--include-triaged"]) == 1
    assert "excluded from the gate" not in capsys.readouterr().err


def test_fail_on_new_ignores_triaged_diff_rows(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    # Diff rows carry no status: the verdict is looked up by fingerprint in the findings.
    diff = {"baseline_scan_id": "s0", "new": [_finding("high", "fp")],
            "regressed": [_finding("critical", "risk")]}
    for rows in diff.values():
        if isinstance(rows, list):
            for r in rows:
                r.pop("status")
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], TRIAGED, diff)
        assert main([*BASE, "--fail-on-new", "high", "--quiet"]) == 0
    assert EXCLUDED_MSG in capsys.readouterr().err
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], TRIAGED, diff)
        assert main([*BASE, "--fail-on-new", "high", "--quiet", "--include-triaged"]) == 1
    assert "excluded from the gate" not in capsys.readouterr().err


def test_triage_exclusion_line_is_silent_without_a_gate(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], TRIAGED)
        assert main([*BASE, "--quiet"]) == 0
    assert "excluded" not in capsys.readouterr().err


def test_remote_wait_respects_triage(clock) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], TRIAGED)
        assert main([*_sub("wait", SID), "--fail-on", "high", "--quiet"]) == 0
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")], TRIAGED)
        assert main([*_sub("wait", SID), "--fail-on", "high", "--quiet",
                     "--include-triaged"]) == 1


def test_include_triaged_is_remote_only(capsys) -> None:  # type: ignore[no-untyped-def]
    assert main([TARGET, "--authorized-by", "t", "--include-triaged", "--quiet"]) == 2
    assert "--include-triaged" in capsys.readouterr().err


# ------------------------------------------------------------------ outputs
def test_reports_are_downloaded(clock, tmp_path) -> None:  # type: ignore[no-untyped-def]
    files = {n: tmp_path / n for n in ("r.json", "r.sarif", "r.xml", "r.html", "r.pdf",
                                       "c.csv", "c.json")}
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")])
        for suffix, body in (("report.json", b'{"a":1}'), ("report.sarif", b'{"version":"2.1.0"}'),
                             ("report.junit", b"<testsuites/>"), ("report.html", b"<html>"),
                             ("report.pdf", b"%PDF-1.7"), ("report/compliance.json", b"{}")):
            mock.get(f"{SERVER}/scans/{SID}/{suffix}").respond(200, content=body)
        csv = mock.get(f"{SERVER}/scans/{SID}/report/compliance.csv").respond(
            200, content=b"control,status\n")
        code = main([
            *BASE, "--quiet", "--json", str(files["r.json"]), "--sarif", str(files["r.sarif"]),
            "--junit", str(files["r.xml"]), "--html", str(files["r.html"]),
            "--pdf", str(files["r.pdf"]), "--compliance", str(files["c.csv"]),
            "--compliance-format", "csv", "--compliance-standards", "owasp-top10",
            "--compliance-json", str(files["c.json"]),
        ])
    assert code == 0
    assert files["r.json"].read_text() == '{"a":1}'
    assert files["r.pdf"].read_bytes() == b"%PDF-1.7"
    assert files["c.csv"].read_text().startswith("control,")
    assert csv.calls.last.request.url.params["standards"] == "owasp-top10"
    assert not list(tmp_path.glob("*.part"))


def test_pdf_unavailable_on_server_is_usage_error(clock, tmp_path, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")])
        mock.get(f"{SERVER}/scans/{SID}/report.pdf").respond(
            501, json={"detail": "PDF export requires Chromium in the server image"})
        code = main([*BASE, "--quiet", "--pdf", str(tmp_path / "r.pdf")])
    assert code == 2
    assert "requires Chromium" in capsys.readouterr().err
    assert not (tmp_path / "r.pdf").exists() and not (tmp_path / "r.pdf.part").exists()


# ------------------------------------------------------------------ error mapping
@pytest.mark.parametrize("status", [401, 403])
def test_auth_errors_exit_2_with_token_hint(status, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"{SERVER}/healthz").respond(200, json={"status": "ok"})
        mock.post(f"{SERVER}/quickscan").respond(status, json={"detail": "nope"})
        assert main([*BASE, "--quiet"]) == 2
    assert "check NOVASCAN_TOKEN and its role" in capsys.readouterr().err


def test_unverified_target_422_detail_is_printed_verbatim(capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"{SERVER}/healthz").respond(200, json={"status": "ok"})
        mock.post(f"{SERVER}/quickscan").respond(422, json={"detail": VERIFY_MSG})
        assert main([*BASE, "--quiet"]) == 2
    assert VERIFY_MSG in capsys.readouterr().err


def test_validation_422_list_detail_is_readable(capsys) -> None:  # type: ignore[no-untyped-def]
    detail = [{"loc": ["body", "rate_limit_rps"], "msg": "Input should be <= 100"}]
    with respx.mock(assert_all_called=False) as mock:
        mock.get(f"{SERVER}/healthz").respond(200, json={"status": "ok"})
        mock.post(f"{SERVER}/quickscan").respond(422, json={"detail": detail})
        assert main([*BASE, "--rate-limit", "500", "--quiet"]) == 2
    assert "rate_limit_rps: Input should be <= 100" in capsys.readouterr().err


def test_connection_error_exits_3(capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock as mock:
        mock.get(f"{SERVER}/healthz").mock(side_effect=httpx.ConnectError("refused"))
        assert main([*BASE, "--quiet"]) == 3
    assert "cannot reach" in capsys.readouterr().err


@pytest.mark.parametrize("status", ["failed", "refused", "cancelled"])
def test_unsuccessful_status_exits_3(status, clock, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan(status, error="boom")])
        assert main([*BASE, "--quiet", "--fail-on", "high"]) == 3
    assert f"scan {status}: boom" in capsys.readouterr().err


def test_stopped_scan_fails_unless_partial_results_are_allowed(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    stopped = _scan("stopped", result={"stop_reason": "request budget exhausted"})
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [stopped], [_finding("high")])
        assert main([*BASE, "--quiet", "--fail-on", "high"]) == 1  # the gate still wins
    assert "PARTIAL results" in capsys.readouterr().err
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [stopped], [_finding("low")])
        # Finding nothing at the gate in part of the target is not a pass.
        assert main([*BASE, "--quiet", "--fail-on", "high"]) == 3
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [stopped], [_finding("low")])
        assert main([*BASE, "--quiet", "--fail-on", "high", "--allow-partial"]) == 0


def test_completed_scan_that_was_not_complete_warns(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    # "completed" with the session lost: the server's completeness field says partial.
    lost = {**_scan("completed", result={"session_lost": True}),
            "completeness": {"complete": False, "state": "partial",
                             "reason": "The authenticated session was lost."}}
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [lost], [_finding("low")])
        assert main([*BASE, "--quiet", "--fail-on", "high"]) == 3
    err = capsys.readouterr().err
    assert "session was lost" in err and "PARTIAL results" in err


# ------------------------------------------------------------------ polling
def test_backoff_rises_from_1s_to_10s_and_prints_progress(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    running = [_scan("running", {"phase": "crawling", "phase_done": i, "phase_total": 9})
               for i in (1, 1, 2, 3, 4, 5, 6)]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [*running, _scan("completed")])
        assert main(BASE) == 0
    assert clock["sleeps"] == [1, 2, 4, 8, 10, 10, 10]
    err = capsys.readouterr().err
    assert err.count("[running] crawling 1/9") == 1  # unchanged progress not repeated
    assert "[running] crawling 6/9" in err and "[completed]" in err


def test_quiet_suppresses_progress(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("running", {"phase": "testing"}), _scan("completed")])
        assert main([*BASE, "--quiet"]) == 0
    assert "[running]" not in capsys.readouterr().err


def test_transient_poll_error_is_retried(clock) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [])
        mock.get(f"{SERVER}/scans/{SID}").mock(side_effect=[
            httpx.Response(502, text="bad gateway"), httpx.ConnectError("reset"),
            httpx.Response(200, json=_scan("completed")),
        ])
        assert main([*BASE, "--quiet"]) == 0


def test_timeout_cancels_remote_scan_and_exits_3(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _, cancel = _server(mock, [_scan("running")] * 50)
        assert main([*BASE, "--quiet", "--timeout", "15"]) == 3
    assert cancel.called
    assert sum(clock["sleeps"]) == 15  # never sleeps past the deadline
    assert "did not finish within 15s" in capsys.readouterr().err


def test_no_cancel_on_timeout_leaves_scan_running(clock) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _, cancel = _server(mock, [_scan("running")] * 50)
        assert main([*BASE, "--quiet", "--timeout", "5", "--no-cancel-on-timeout"]) == 3
    assert not cancel.called


def test_ctrl_c_cancels_remote_scan_and_exits_130(monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    def interrupt(_s: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(remote, "_sleep", interrupt)
    with respx.mock(assert_all_called=False) as mock:
        _, cancel = _server(mock, [_scan("running")])
        assert main([*BASE, "--quiet"]) == 130
    assert cancel.called
    assert f"cancelled remote scan {SID}" in capsys.readouterr().err


def test_sigterm_also_cancels_remote_scan(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import os
    import signal

    before = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(remote, "_sleep", lambda _s: os.kill(os.getpid(), signal.SIGTERM))
    with respx.mock(assert_all_called=False) as mock:
        _, cancel = _server(mock, [_scan("running")])
        assert main([*BASE, "--quiet"]) == 130
    assert cancel.called
    assert signal.getsignal(signal.SIGTERM) is before  # handler restored


# ------------------------------------------------------------------ TLS
def test_insecure_warns_loudly(clock, capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _server(mock, [_scan("completed")])
        assert main([*BASE, "--quiet", "--insecure"]) == 0
    assert "WARNING: --insecure disables TLS certificate verification" in capsys.readouterr().err


def test_tls_verification_options(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import ssl

    import certifi

    from cli.main import build_parser

    def opts(*extra: str):  # type: ignore[no-untyped-def]
        return build_parser().parse_args([*BASE, *extra])

    assert remote._verify_from_opts(opts()) is True
    assert isinstance(remote._verify_from_opts(opts("--ca-bundle", certifi.where())),
                      ssl.SSLContext)
    with pytest.raises(remote.RemoteError) as exc:
        remote._verify_from_opts(opts("--ca-bundle", str(tmp_path / "missing.pem")))
    assert exc.value.code == 2
    with pytest.raises(remote.RemoteError):
        remote._verify_from_opts(opts("--ca-bundle", certifi.where(), "--insecure"))


def test_bad_ca_bundle_exits_2() -> None:
    assert main([*BASE, "--quiet", "--ca-bundle", "/nonexistent/ca.pem"]) == 2


# ------------------------------------------------------------------ subcommands
def _sub(*args: str) -> list[str]:
    return ["remote", *args, "--server", SERVER]


def test_remote_status_prints_scan_json(capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock as mock:
        mock.get(f"{SERVER}/scans/{SID}").respond(200, json=_scan("running"))
        assert main(_sub("status", SID)) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "running"


def test_remote_status_unknown_scan_exits_2(capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock as mock:
        mock.get(f"{SERVER}/scans/nope").respond(404, json={"detail": "scan not found"})
        assert main(_sub("status", "nope")) == 2
    assert "scan not found" in capsys.readouterr().err


def test_remote_wait_gates_and_never_cancels(clock) -> None:  # type: ignore[no-untyped-def]
    with respx.mock(assert_all_called=False) as mock:
        _, cancel = _server(mock, [_scan("running"), _scan("completed")], [_finding("high")])
        assert main([*_sub("wait", SID), "--fail-on", "high", "--quiet"]) == 1
    with respx.mock(assert_all_called=False) as mock:
        _, cancel = _server(mock, [_scan("running")] * 10)
        assert main([*_sub("wait", SID), "--timeout", "3", "--quiet"]) == 3
    assert not cancel.called


def test_remote_report_downloads(tmp_path) -> None:  # type: ignore[no-untyped-def]
    out = tmp_path / "out.sarif"
    with respx.mock as mock:
        mock.get(f"{SERVER}/scans/{SID}/report.sarif").respond(200, content=b'{"v":1}')
        assert main([*_sub("report", SID), "--format", "sarif", "-o", str(out), "--quiet"]) == 0
    assert out.read_bytes() == b'{"v":1}'


def test_remote_cancel(capsys) -> None:  # type: ignore[no-untyped-def]
    with respx.mock as mock:
        route = mock.post(f"{SERVER}/scans/{SID}/cancel").respond(200, json=_scan("running"))
        assert main(_sub("cancel", SID)) == 0
    assert route.calls.last.request.headers["authorization"] == "Bearer env-token"
    assert SID in capsys.readouterr().out


def test_remote_subcommand_requires_server(capsys) -> None:  # type: ignore[no-untyped-def]
    assert main(["remote", "status", SID]) == 2
    assert "NOVASCAN_SERVER" in capsys.readouterr().err


def test_exclude_path_applies_to_a_local_scan() -> None:
    # A local scan keeps away from the paths it is told to (DVWA's setup.php resets
    # the database; security.php changes the level under test).
    from cli.main import _scope_from_target

    scope = _scope_from_target("http://127.0.0.1:27313/", ["^/setup\\.php", "^/logout"])
    assert scope.rules[0].exclude_paths == ("^/setup\\.php", "^/logout")


def test_bad_exclude_path_is_a_clean_error(capsys) -> None:  # type: ignore[no-untyped-def]
    code = main([TARGET, "--authorized-by", "t", "--exclude-path", "([", "--quiet"])
    assert code == 2
    assert "not a valid regex" in capsys.readouterr().err
