"""novascan-ci: the dependency-free CI client, driven end to end against the real API.

The client's ``_urlopen`` is pointed at FastAPI's in-process TestClient, so every
request goes through the real routes, auth-free test config and state — only the
socket is skipped. Scans "finish" instantly via a patched ``launch``.
"""

from __future__ import annotations

import ast
import io
import json
import sys
import urllib.error

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
import cli.novascan_ci as ci
from api.state import AppState
from detection import Finding
from detection.engine import Severity

OPENAPI = json.dumps({
    "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
    "paths": {"/items": {"get": {"parameters": [{"name": "q", "in": "query"}]}}},
})
SERVER = "http://novascan.test"


class _Resp:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _Resp:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


@pytest.fixture
def server(monkeypatch):  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)
    findings: list[Finding] = []
    seen: list[dict] = []

    def launch(record):  # type: ignore[no-untyped-def]
        record.findings = list(findings)
        apimain.state.repo.save_findings(record.id, record.findings)
        apimain.state.repo.update_scan(
            record.id, status="completed",
            result={"findings": len(findings), "findings_by_severity": {}},
        )

    monkeypatch.setattr(apimain.state, "launch", launch)
    http = TestClient(apimain.app)

    def urlopen(req, timeout=None, context=None):  # type: ignore[no-untyped-def]
        path = req.full_url[len(SERVER):]
        body = req.data
        seen.append({"method": req.get_method(), "path": path,
                     "json": json.loads(body) if body else None,
                     "auth": req.get_header("Authorization")})
        r = http.request(req.get_method(), path, content=body,
                         headers={"Content-Type": "application/json"} if body else {})
        if r.status_code >= 400:
            raise urllib.error.HTTPError(req.full_url, r.status_code, "err", {},
                                         io.BytesIO(r.content))
        return _Resp(r.status_code, r.content)

    monkeypatch.setattr(ci, "_urlopen", urlopen)
    monkeypatch.setattr(ci, "_sleep", lambda s: None)
    monkeypatch.setenv("NOVASCAN_SERVER", SERVER)
    monkeypatch.setenv("NOVASCAN_TOKEN", "ci-token")
    return {"http": http, "findings": findings, "seen": seen}


def _save_target(http) -> dict:  # type: ignore[no-untyped-def]
    r = http.post("/targets", json={
        "name": "orders-api", "seed_url": "https://api.example.com/v1",
        "authorized_by": "sec@example.com", "confirm": True,
        "auth_headers": {"X-API-Key": "k"},
    })
    assert r.status_code == 201, r.text
    return r.json()


def test_client_is_standard_library_only() -> None:
    """The client is downloaded onto a build agent and run — so it must need nothing
    installed.

    Checked against the standard library itself rather than a hand-listed allowlist:
    the rule is "no third-party dependency", and a list of module names drifts into
    being a puzzle to edit rather than a rule to satisfy. A stdlib import that is
    genuinely needed should pass without anyone touching this test; a `requests` or a
    `yaml` must never pass, whatever the reason.
    """
    tree = ast.parse(open(ci.__file__, encoding="utf-8").read())
    roots = {
        (n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
    } | {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)
         for a in n.names}
    third_party = roots - sys.stdlib_module_names - {"__future__"}
    assert not third_party, (
        f"novascan-ci imports non-stdlib module(s): {sorted(third_party)}. It runs on a "
        "bare build agent with nothing installed."
    )


def test_server_hands_out_the_client(server) -> None:  # type: ignore[no-untyped-def]
    r = server["http"].get("/downloads/novascan-ci.py")
    assert r.status_code == 200 and b"novascan-ci" in r.content
    assert "attachment" in r.headers["content-disposition"]


def test_saved_target_scan_uploads_the_spec_and_writes_reports(server, tmp_path, capsys) -> None:  # type: ignore[no-untyped-def]
    target = _save_target(server["http"])
    spec = tmp_path / "openapi.json"
    spec.write_text(OPENAPI)
    sarif, junit = tmp_path / "r.sarif", tmp_path / "r.xml"
    code = ci.main(["--saved-target", "orders-api", "--api-definition", str(spec),
                    "--profile", "light", "--sarif", str(sarif), "--junit", str(junit)])
    assert code == 0, capsys.readouterr().err
    start = server["seen"][0]
    assert start["path"] == "/targets/orders-api/scan"
    assert start["auth"] == "Bearer ci-token"
    assert start["json"]["profile"] == "light"
    assert start["json"]["api_definition"]["filename"] == "openapi.json"
    assert json.loads(sarif.read_text())["version"] == "2.1.0"
    assert junit.read_text().startswith("<?xml")
    scans = server["http"].get(f"/targets/{target['id']}/scans").json()
    assert scans[0]["api_definition"]["format"] == "openapi"
    assert "findings: 0" in capsys.readouterr().out


def test_gate_trips_on_severity_and_skips_triaged(server, capsys) -> None:  # type: ignore[no-untyped-def]
    _save_target(server["http"])
    server["findings"].append(Finding(
        check_id="sqli", title="SQL injection", severity=Severity.HIGH, confidence=0.9,
        cwe="CWE-89", target_url="https://api.example.com/v1/items", param="q",
    ))
    assert ci.main(["--saved-target", "orders-api", "--fail-on", "high", "--quiet"]) == 1
    assert ci.main(["--saved-target", "orders-api", "--fail-on", "critical", "--quiet"]) == 0
    fp = server["findings"][0].fingerprint
    server["http"].post(f"/findings/{fp}/triage",
                        json={"status": "accepted_risk", "note": "compensating control"})
    assert ci.main(["--saved-target", "orders-api", "--fail-on", "high", "--quiet"]) == 0
    assert ci.main(["--saved-target", "orders-api", "--fail-on", "high", "--quiet",
                    "--include-triaged"]) == 1


def test_fail_on_new_ignores_findings_the_baseline_already_had(server) -> None:  # type: ignore[no-untyped-def]
    _save_target(server["http"])
    server["findings"].append(Finding(
        check_id="sqli", title="SQL injection", severity=Severity.HIGH, confidence=0.9,
        cwe="CWE-89", target_url="https://api.example.com/v1/items", param="q",
    ))
    assert ci.main(["--saved-target", "orders-api", "--fail-on-new", "high", "--quiet"]) == 1
    # Same finding on the next build: not new, so the gate passes.
    assert ci.main(["--saved-target", "orders-api", "--fail-on-new", "high", "--quiet"]) == 0


def test_target_url_mode_reads_auth_headers_from_the_environment(server, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("APP_TOKEN", "Bearer abc")
    code = ci.main(["--target-url", "https://app.example.com/", "--authorized-by", "ci-bot",
                    "--auth-header-env", "Authorization=APP_TOKEN", "--quiet"])
    assert code == 0
    body = server["seen"][0]["json"]
    assert server["seen"][0]["path"] == "/quickscan"
    assert body["auth_headers"] == {"Authorization": "Bearer abc"} and body["confirm"] is True


@pytest.mark.parametrize("argv, message", [
    ([], "exactly one of"),
    (["--saved-target", "a", "--target-url", "https://x/"], "exactly one of"),
    (["--target-url", "https://app.example.com/"], "--authorized-by"),
    (["--target-url", "ftp://x/", "--authorized-by", "a"], "http(s) URL"),
    (["--saved-target", "a", "--api-definition", "/nope.json"], "cannot read"),
    (["--saved-target", "a", "--auth-header-env", "A=B"], "applies to --target-url"),
])
def test_usage_errors_exit_2_without_calling_the_server(server, argv, message, capsys) -> None:  # type: ignore[no-untyped-def]
    assert ci.main(argv) == 2
    assert message in capsys.readouterr().err
    assert server["seen"] == []


def test_missing_token_or_server_exit_2(server, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("NOVASCAN_TOKEN")
    assert ci.main(["--saved-target", "a"]) == 2
    assert "NOVASCAN_TOKEN" in capsys.readouterr().err
    monkeypatch.setenv("NOVASCAN_TOKEN", "t")
    monkeypatch.delenv("NOVASCAN_SERVER")
    assert ci.main(["--saved-target", "a"]) == 2


def test_unknown_target_is_a_clear_usage_error(server, capsys) -> None:  # type: ignore[no-untyped-def]
    assert ci.main(["--saved-target", "does-not-exist"]) == 2
    assert "target not found" in capsys.readouterr().err


def test_failed_scan_exits_3(server, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    _save_target(server["http"])

    def fail(record):  # type: ignore[no-untyped-def]
        apimain.state.repo.update_scan(record.id, status="failed", error="authentication_failed")

    monkeypatch.setattr(apimain.state, "launch", fail)
    assert ci.main(["--saved-target", "orders-api"]) == 3
    assert "authentication_failed" in capsys.readouterr().err


def test_completed_scan_that_lost_its_session_warns_partial(server, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    # End to end: the server's ScanOut.completeness reaches the client.
    _save_target(server["http"])

    def lost(record):  # type: ignore[no-untyped-def]
        apimain.state.repo.update_scan(record.id, status="completed",
                                       result={"findings": 0, "session_lost": True})

    monkeypatch.setattr(apimain.state, "launch", lost)
    assert ci.main(["--saved-target", "orders-api"]) == 3
    err = capsys.readouterr().err
    assert "session was lost" in err and "PARTIAL results" in err
    assert ci.main(["--saved-target", "orders-api", "--allow-partial"]) == 0


def test_stopped_scan_fails_the_build(server, monkeypatch, capsys) -> None:  # type: ignore[no-untyped-def]
    _save_target(server["http"])

    def stopped(record):  # type: ignore[no-untyped-def]
        apimain.state.repo.update_scan(record.id, status="stopped",
                                       result={"findings": 0, "stop_reason": "deadline"})

    monkeypatch.setattr(apimain.state, "launch", stopped)
    assert ci.main(["--saved-target", "orders-api", "--fail-on", "high"]) == 3
    assert "(deadline)" in capsys.readouterr().err


def test_timeout_cancels_the_scan(server, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _save_target(server["http"])
    monkeypatch.setattr(apimain.state, "launch", lambda record: None)  # stays queued
    clock = {"t": 0.0}
    monkeypatch.setattr(ci, "_clock", lambda: clock["t"])
    monkeypatch.setattr(ci, "_sleep", lambda s: clock.__setitem__("t", clock["t"] + s))
    assert ci.main(["--saved-target", "orders-api", "--timeout", "30", "--quiet"]) == 3
    assert server["seen"][-1]["path"].endswith("/cancel")


def test_a_policy_gates_the_build_end_to_end(server, tmp_path, capsys) -> None:  # type: ignore[no-untyped-def]
    """The whole point of the policy: a check the team has chosen to fail on breaks
    the build, one they are still triaging prints without breaking it, and one they
    have decided against is silent."""
    target = _save_target(server["http"])
    server["findings"].extend([
        Finding(check_id="sql-injection", title="SQLi in id", severity=Severity.HIGH,
                confidence=0.9, cwe="CWE-89", target_url="https://api.example.com/v1/x"),
        Finding(check_id="security-headers", title="No HSTS", severity=Severity.LOW,
                confidence=0.9, cwe="CWE-693", target_url="https://api.example.com/v1/x"),
        Finding(check_id="missing-sri", title="No SRI", severity=Severity.LOW,
                confidence=0.9, cwe="CWE-353", target_url="https://api.example.com/v1/x"),
    ])
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({
        "default": "warn",
        "checks": {"sql-injection": "fail", "missing-sri": "ignore"},
    }))

    code = ci.main(["--saved-target", target["name"], "--policy", str(policy)])
    out = capsys.readouterr()
    combined = out.out + out.err

    assert code == 1, "a check marked 'fail' must break the build"
    assert "POLICY" in combined and "sql-injection" in combined
    assert "WARN" in combined and "security-headers" in combined
    assert "1 finding(s) ignored" in combined


def test_a_policy_of_warnings_alone_does_not_break_the_build(server, tmp_path, capsys) -> None:  # type: ignore[no-untyped-def]
    """Exit codes are unchanged by the policy: 1 still means "the gate tripped", and
    a team adopting the scanner needs somewhere to put findings it has not triaged
    without the build going red."""
    target = _save_target(server["http"])
    server["findings"].append(
        Finding(check_id="security-headers", title="No HSTS", severity=Severity.LOW,
                confidence=0.9, cwe="CWE-693", target_url="https://api.example.com/v1/x")
    )
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"default": "warn"}))
    assert ci.main(["--saved-target", target["name"], "--policy", str(policy)]) == 0


def test_a_bad_policy_is_a_usage_error_not_a_scan(server, tmp_path, capsys) -> None:  # type: ignore[no-untyped-def]
    """It must fail before the scan starts — spending ten minutes scanning and then
    refusing to read the gate is the wrong order."""
    target = _save_target(server["http"])
    policy = tmp_path / "policy.json"
    policy.write_text('{"default": "explode"}')
    assert ci.main(["--saved-target", target["name"], "--policy", str(policy)]) == 2
    assert not any(s["method"] == "POST" for s in server["seen"]), "a scan was started"
