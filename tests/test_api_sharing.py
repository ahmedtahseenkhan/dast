"""Read-only report share links: hashed tokens, visibility, revocation, expiry, the
public route's strict headers and rate limit, the kill switch, and cascade on scan
deletion."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from reports.share import SHARE_CSP, hash_share_token
from storage.models import ReportShareRow


def _finding() -> Finding:
    return Finding(check_id="reflected-xss", title="XSS in q", severity=Severity.HIGH,
                   confidence=0.9, cwe="CWE-79", target_url="https://app.example.com/s",
                   param="q", location="query", method="GET", evidence={"x": 1},
                   remediation="encode")


class Env:
    def __init__(self) -> None:
        apimain.state = AppState(audit_path=None, auth_enabled=True)
        self.state = apimain.state
        self.client = TestClient(apimain.app)
        _, admin, _ = self.state.create_token("admin", role="admin")
        op_id, op, _ = self.state.create_token("op", role="operator")
        _, op2, _ = self.state.create_token("op2", role="operator")
        _, viewer, _ = self.state.create_token("viewer", role="viewer")
        self.op_id = op_id
        self.admin = {"Authorization": f"Bearer {admin}"}
        self.op = {"Authorization": f"Bearer {op}"}
        self.op2 = {"Authorization": f"Bearer {op2}"}
        self.viewer = {"Authorization": f"Bearer {viewer}"}
        self.state.repo.create_scan({
            "id": "s1", "seed_url": "https://app.example.com/", "target": "app.example.com",
            "status": "completed", "created_at": datetime.now(UTC), "owner": op_id,
            "finished_at": datetime.now(UTC),
        })
        self.state.repo.save_findings("s1", [_finding()])

    def share(self, headers: dict | None = None, **body) -> dict:  # type: ignore[no-untyped-def]
        r = self.client.post("/scans/s1/shares", json={"format": "html", **body},
                             headers=headers or self.op)
        assert r.status_code == 201, r.text
        return r.json()


@pytest.fixture
def env(monkeypatch) -> Env:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_PUBLIC_URL", "https://novascan.example.com/")
    monkeypatch.delenv("DAST_API_PUBLIC_URL", raising=False)
    monkeypatch.delenv("DAST_SHARE_LINKS_ENABLED", raising=False)
    monkeypatch.delenv("DAST_SHARE_RATE_LIMIT_PER_MINUTE", raising=False)
    return Env()


def _token(url: str) -> str:
    return url.rsplit("/share/", 1)[1]


def test_create_list_open_and_token_never_stored(env: Env) -> None:
    out = env.share(expires_in_hours=24, note="for the client")
    assert out["url"].startswith("https://novascan.example.com/share/")
    token = _token(out["url"])
    row = env.state.repo.get_share(out["id"])
    assert row["token_hash"] == hash_share_token(token)
    with env.state.repo._db.Session() as s:  # noqa: SLF001
        assert token not in repr(vars(s.get(ReportShareRow, out["id"])))
    listed = env.client.get("/scans/s1/shares", headers=env.op)
    assert listed.status_code == 200 and token not in listed.text
    assert listed.json()[0]["active"] is True and listed.json()[0]["note"] == "for the client"
    assert "token_hash" not in listed.json()[0]

    # Public: no Authorization header at all.
    r = TestClient(apimain.app).get(f"/share/{token}")
    assert r.status_code == 200, r.text
    assert "XSS in q" in r.text and r.headers["content-type"].startswith("text/html")
    assert r.headers["content-security-policy"] == SHARE_CSP
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert env.state.repo.get_share(out["id"])["access_count"] == 1
    accessed = [e for e in env.state.audit.events() if e.event == "share.accessed"]
    assert accessed and accessed[0].detail["share_id"] == out["id"]
    assert all(token not in str(e.detail) for e in env.state.audit.events())
    assert [e.event for e in env.state.audit.events()].count("share.created") == 1


def test_api_public_url_wins_and_json_format(env: Env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_API_PUBLIC_URL", "https://api.example.com")
    out = env.share(format="json")
    assert out["url"].startswith("https://api.example.com/share/")
    r = env.client.get(f"/share/{_token(out['url'])}")
    assert r.status_code == 200 and r.json()["scan"]["id"] == "s1"
    disp = r.headers["content-disposition"]  # novascan-<target>-report-<started>.json
    assert disp.startswith('attachment; filename="novascan-') and disp.endswith('.json"')
    assert "-report-" in disp and "dast" not in disp


def test_pdf_share_503_without_chromium(env: Env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from reports import pdf_report

    monkeypatch.setattr(pdf_report, "available", lambda: False)
    out = env.share(format="pdf")
    r = env.client.get(f"/share/{_token(out['url'])}")
    assert r.status_code == 503 and "PDF" in r.json()["detail"]


def test_roles_and_visibility(env: Env) -> None:
    assert env.client.post("/scans/s1/shares", json={}, headers=env.viewer).status_code == 403
    assert env.client.get("/scans/s1/shares", headers=env.viewer).status_code == 404
    env.state.repo.update_scan("s1", owner=None)  # pre-tenancy scan: visible to all
    assert env.client.get("/scans/s1/shares", headers=env.viewer).status_code == 200
    env.state.repo.update_scan("s1", owner=env.op_id)
    # op2 cannot see op's scan: 404 for creating and listing.
    assert env.client.post("/scans/s1/shares", json={}, headers=env.op2).status_code == 404
    assert env.client.get("/scans/s1/shares", headers=env.op2).status_code == 404
    assert env.client.get("/scans/s1/shares").status_code == 401


def test_revoke_by_creator_or_admin_only(env: Env) -> None:
    out = env.share()
    token = _token(out["url"])
    # Workspace-less, owner-less scans are visible to all; make op2 able to see it.
    env.state.repo.update_scan("s1", owner=None)
    assert env.client.delete(f"/shares/{out['id']}", headers=env.op2).status_code == 403
    assert env.client.delete(f"/shares/{out['id']}", headers=env.op).status_code == 204
    assert env.client.get(f"/share/{token}").status_code == 404
    assert env.client.get("/scans/s1/shares", headers=env.op).json()[0]["active"] is False
    other = env.share()
    assert env.client.delete(f"/shares/{other['id']}", headers=env.admin).status_code == 204
    assert env.client.delete("/shares/nope", headers=env.admin).status_code == 404
    assert any(e.event == "share.revoked" for e in env.state.audit.events())


def test_unknown_expired_revoked_share_the_same_404(env: Env) -> None:
    expired = env.share(expires_in_hours=1)
    with env.state.repo._db.Session() as s, s.begin():  # noqa: SLF001
        s.get(ReportShareRow, expired["id"]).expires_at = datetime.now(UTC) - timedelta(1)
    bodies = {
        env.client.get(f"/share/{_token(expired['url'])}").text,
        env.client.get("/share/not-a-real-token").text,
    }
    assert len(bodies) == 1
    assert env.client.get("/share/not-a-real-token").status_code == 404


def test_expiry_is_clamped(env: Env) -> None:
    out = env.share(expires_in_hours=100_000)
    expires = datetime.fromisoformat(out["expires_at"])
    assert expires - datetime.now(UTC) <= timedelta(hours=720, minutes=1)


def test_rate_limit_per_client(env: Env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_SHARE_RATE_LIMIT_PER_MINUTE", "3")
    for _ in range(3):
        assert env.client.get("/share/guess").status_code == 404
    r = env.client.get("/share/guess")
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0


def test_kill_switch(env: Env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    out = env.share()
    monkeypatch.setenv("DAST_SHARE_LINKS_ENABLED", "0")
    assert env.client.post("/scans/s1/shares", json={}, headers=env.op).status_code == 403
    assert env.client.get(f"/share/{_token(out['url'])}").status_code == 404
    monkeypatch.setenv("DAST_SHARE_LINKS_ENABLED", "1")
    assert env.client.get(f"/share/{_token(out['url'])}").status_code == 200


def test_deleting_the_scan_deletes_its_shares(env: Env) -> None:
    out = env.share()
    assert env.client.delete("/scans/s1", headers=env.op).status_code == 204
    assert env.state.repo.get_share(out["id"]) is None
    assert env.client.get(f"/share/{_token(out['url'])}").status_code == 404


def test_clearing_failed_scans_deletes_their_shares(env: Env) -> None:
    out = env.share()
    env.state.repo.update_scan("s1", status="failed")
    assert env.client.post("/scans/clear-failed", headers=env.admin).json()["deleted"] == 1
    assert env.state.repo.get_share(out["id"]) is None


def test_shares_path_is_not_public(env: Env) -> None:
    out = env.share()
    assert TestClient(apimain.app).delete(f"/shares/{out['id']}").status_code == 401
