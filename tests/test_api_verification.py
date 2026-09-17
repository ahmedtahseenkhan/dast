"""Target ownership verification routes and the DAST_REQUIRE_TARGET_VERIFICATION gate."""

from __future__ import annotations

import sys

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from scanner.scope import ownership
from scanner.scope.ownership import TOKEN_PREFIX, VerificationResult


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    apimain.state.launch = lambda record: None  # type: ignore[method-assign]
    return TestClient(apimain.app)


def _qs(host: str, **extra) -> dict:  # type: ignore[no-untyped-def]
    return {"target_url": f"https://{host}/", "authorized_by": "t@corp", "confirm": True,
            **extra}


def test_issue_dns_txt_returns_exact_record(client: TestClient) -> None:
    r = client.post("/verifications", json={"host": "https://App.Example.com/x",
                                            "method": "dns-txt"})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["host"] == "app.example.com" and body["token"].startswith(TOKEN_PREFIX)
    assert body["dns_record"] == f'_novascan.app.example.com TXT "{body["token"]}"'
    assert body["verified"] is False


def test_issue_http_file_returns_url_and_content(client: TestClient) -> None:
    body = client.post("/verifications", json={"host": "app.example.com",
                                               "method": "http-file"}).json()
    assert body["http_url"] == "https://app.example.com/.well-known/novascan-verify.txt"
    assert body["http_content"] == body["token"]
    assert client.post("/verifications", json={"host": "x", "method": "manual"}).status_code == 422


def test_check_maps_methods_and_marks_verified(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    calls: list[tuple] = []

    async def fake_verify(host, token, method, *, fetch=None, resolve_txt=None):  # type: ignore[no-untyped-def]
        calls.append((host, token, method))
        return VerificationResult(ok=method == "http", method=method, detail="stub")

    monkeypatch.setattr(ownership, "verify", fake_verify)
    issued = client.post("/verifications", json={"host": "app.example.com",
                                                 "method": "dns-txt"}).json()
    failed = client.post("/verifications/app.example.com/check").json()
    assert failed == {"host": "app.example.com", "method": "dns-txt", "ok": False,
                      "detail": "stub", "verified": False}
    assert calls[-1] == ("app.example.com", issued["token"], "dns")

    client.post("/verifications", json={"host": "app.example.com", "method": "http-file"})
    ok = client.post("/verifications/app.example.com/check").json()
    assert ok["ok"] and ok["verified"] and calls[-1][2] == "http"
    listed = client.get("/verifications").json()
    assert listed[0]["verified"] is True and listed[0]["verified_by"] == "anonymous"
    assert client.delete("/verifications/app.example.com").status_code == 204
    assert client.get("/verifications").json() == []


def test_check_unknown_host_is_404(client: TestClient) -> None:
    assert client.post("/verifications/nope.example.com/check").status_code == 404


def test_check_503_when_ownership_module_missing(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    client.post("/verifications", json={"host": "app.example.com", "method": "dns-txt"})
    monkeypatch.setitem(sys.modules, "scanner.scope.ownership", None)
    r = client.post("/verifications/app.example.com/check")
    assert r.status_code == 503 and "ownership module unavailable" in r.json()["detail"]


def test_verification_not_required_by_default(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("DAST_REQUIRE_TARGET_VERIFICATION", raising=False)
    assert client.post("/quickscan", json=_qs("app.example.com")).status_code == 201


def test_required_verification_refuses_unverified_hosts(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_TARGET_VERIFICATION", "1")
    r = client.post("/quickscan", json=_qs("app.example.com"))
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert "POST /verifications" in detail and "_novascan.app.example.com" in detail
    # Nothing was recorded for the refused host.
    assert client.get("/authorizations").json() == []
    # Same gate on /scans, /campaigns and /schedules.
    client.put("/scope", json={"rules": [{"host": "app.example.com"}]})
    client.post("/authorizations", json={"target": "app.example.com", "authorized_by": "t",
                                         "confirm": True})
    assert client.post("/scans", json={"seed_url": "https://app.example.com/"}).status_code == 422
    assert client.post("/campaigns", json={"name": "c", "targets": ["https://b.example.com/"],
                                           "authorized_by": "t", "confirm": True}
                       ).status_code == 422
    assert client.post("/schedules", json={**_qs("c.example.com"), "cron": "0 3 * * *"}
                       ).status_code == 422


def test_pending_instructions_include_token(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_TARGET_VERIFICATION", "1")
    token = client.post("/verifications", json={"host": "app.example.com",
                                                "method": "dns-txt"}).json()["token"]
    detail = client.post("/quickscan", json=_qs("app.example.com")).json()["detail"]
    assert token in detail


def test_verified_apex_covers_subdomains(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_TARGET_VERIFICATION", "1")
    st = apimain.state
    st.repo.issue_verification("example.com", "novascan-verify=x", "dns-txt")
    st.repo.mark_verified("example.com", by="t")
    assert client.post("/quickscan", json=_qs("app.example.com")).status_code == 201
    assert client.post("/quickscan", json=_qs("example.com")).status_code == 201
    assert client.post("/quickscan", json=_qs("example.org")).status_code == 422


def test_admin_override_is_allowed_and_audited(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_TARGET_VERIFICATION", "1")
    r = client.post("/quickscan", json=_qs("app.example.com", override_verification=True))
    assert r.status_code == 201  # auth off → anonymous admin
    events = client.get("/audit").json()
    assert any(e["event"] == "verification.overridden" and e["target"] == "app.example.com"
               for e in events)


def test_non_admin_cannot_override(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_TARGET_VERIFICATION", "1")
    apimain.state = AppState(audit_path=None, auth_enabled=True)
    apimain.state.launch = lambda record: None  # type: ignore[method-assign]
    _, op, _ = apimain.state.create_token("op", role="operator")
    client = TestClient(apimain.app)
    r = client.post("/quickscan", json=_qs("app.example.com", override_verification=True),
                    headers={"Authorization": f"Bearer {op}"})
    assert r.status_code == 403
    # Deleting a verification is admin-only.
    assert client.delete("/verifications/app.example.com",
                         headers={"Authorization": f"Bearer {op}"}).status_code == 403
