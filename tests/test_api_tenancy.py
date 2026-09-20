"""Caller identity, object-level authorization, workspaces and assets over the API.

Auth is ENABLED here so each request has a distinct caller. Scans are created
through the API with ``launch`` stubbed out, so nothing touches the network.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity


class Env:
    def __init__(self) -> None:
        apimain.state = AppState(audit_path=None, auth_enabled=True)
        self.state = apimain.state
        self.state.launch = lambda record: None  # type: ignore[method-assign]
        self.client = TestClient(apimain.app)
        self.admin_id, admin, _ = self.state.create_token("admin", role="admin")
        self.a_id, a, _ = self.state.create_token("alice", role="operator")
        self.b_id, b, _ = self.state.create_token("bob", role="operator")
        self.admin = {"Authorization": f"Bearer {admin}"}
        self.a = {"Authorization": f"Bearer {a}"}
        self.b = {"Authorization": f"Bearer {b}"}

    def quickscan(self, headers: dict, host: str = "app.example.com", **extra) -> dict:  # type: ignore[no-untyped-def]
        body = {"target_url": f"https://{host}/", "authorized_by": "t@corp", "confirm": True}
        body.update(extra)
        r = self.client.post("/quickscan", json=body, headers=headers)
        assert r.status_code == 201, r.text
        return r.json()


@pytest.fixture
def env() -> Env:
    return Env()


def test_scan_owner_is_the_calling_token(env: Env) -> None:
    scan = env.quickscan(env.a)
    assert scan["owner"] == env.a_id


def test_login_session_owner_is_the_stable_user_id(env: Env) -> None:
    user_id = env.state.create_user("carol", "Operator-Pass-77", role="operator")
    first = env.client.post(
        "/login", json={"username": "carol", "password": "Operator-Pass-77"}
    ).json()
    scan = env.quickscan({"Authorization": f"Bearer {first['token']}"})
    assert scan["owner"] == user_id
    # A new session (a different token) still sees the scan: ownership is per user.
    second = env.client.post(
        "/login", json={"username": "carol", "password": "Operator-Pass-77"}
    ).json()
    h2 = {"Authorization": f"Bearer {second['token']}"}
    assert env.client.get(f"/scans/{scan['id']}", headers=h2).status_code == 200


def test_anonymous_admin_when_auth_disabled() -> None:
    apimain.state = AppState(audit_path=None, auth_enabled=False)
    apimain.state.launch = lambda record: None  # type: ignore[method-assign]
    client = TestClient(apimain.app)
    r = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
    })
    assert r.status_code == 201 and r.json()["owner"] == "anonymous"
    assert client.get("/audit").status_code == 200  # anonymous is admin


def test_other_callers_scans_are_404_and_unlisted(env: Env) -> None:
    scan = env.quickscan(env.a)
    sid = scan["id"]
    # Bob cannot see, fetch, report on, cancel or delete Alice's scan — and gets a
    # 404 (not 403) so the id's existence does not leak.
    for path in (f"/scans/{sid}", f"/scans/{sid}/findings", f"/scans/{sid}/report.json",
                 f"/scans/{sid}/report.html", f"/scans/{sid}/inputs"):
        assert env.client.get(path, headers=env.b).status_code == 404, path
    assert env.client.post(f"/scans/{sid}/cancel", headers=env.b).status_code == 404
    assert env.client.delete(f"/scans/{sid}", headers=env.b).status_code == 404
    assert env.client.get("/scans", headers=env.b).json() == []
    # Owner and admin see it.
    assert env.client.get(f"/scans/{sid}", headers=env.a).status_code == 200
    assert [s["id"] for s in env.client.get("/scans", headers=env.admin).json()] == [sid]


def test_workspace_membership_grants_visibility(env: Env) -> None:
    ws = env.client.post("/workspaces", json={"name": "ACME"}, headers=env.admin).json()
    for uid in (env.a_id, env.b_id):
        r = env.client.put(f"/workspaces/{ws['id']}/members/{uid}", json={"role": "operator"},
                           headers=env.admin)
        assert r.status_code == 200
    scan = env.quickscan(env.a, workspace_id=ws["id"])
    assert scan["workspace_id"] == ws["id"]
    assert env.client.get(f"/scans/{scan['id']}", headers=env.b).status_code == 200
    # Membership removed → gone again.
    assert env.client.delete(f"/workspaces/{ws['id']}/members/{env.b_id}",
                             headers=env.admin).status_code == 204
    assert env.client.get(f"/scans/{scan['id']}", headers=env.b).status_code == 404


def test_creating_in_a_workspace_requires_membership(env: Env) -> None:
    ws = env.client.post("/workspaces", json={"name": "ACME"}, headers=env.admin).json()
    body = {"target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
            "workspace_id": ws["id"]}
    assert env.client.post("/quickscan", json=body, headers=env.b).status_code == 403
    body["workspace_id"] = "nope"
    assert env.client.post("/quickscan", json=body, headers=env.admin).status_code == 422


def test_workspace_management_is_admin_only(env: Env) -> None:
    assert env.client.post("/workspaces", json={"name": "x"}, headers=env.a).status_code == 403
    ws = env.client.post("/workspaces", json={"name": "x"}, headers=env.admin).json()
    wid = ws["id"]
    r = env.client.patch(f"/workspaces/{wid}", json={"name": "y"}, headers=env.admin)
    assert r.status_code == 200 and r.json()["name"] == "y"
    assert env.client.patch(f"/workspaces/{wid}", json={"name": "z"},
                            headers=env.a).status_code == 403
    assert env.client.put(f"/workspaces/{wid}/members/{env.a_id}", json={"role": "viewer"},
                          headers=env.a).status_code == 403
    # Members may list members; non-members cannot even see the workspace.
    env.client.put(f"/workspaces/{wid}/members/{env.a_id}", json={"role": "viewer"},
                   headers=env.admin)
    members = env.client.get(f"/workspaces/{wid}/members", headers=env.a)
    assert members.status_code == 200 and members.json()[0]["user_id"] == env.a_id
    assert env.client.get(f"/workspaces/{wid}/members", headers=env.b).status_code == 404
    assert [w["id"] for w in env.client.get("/workspaces", headers=env.a).json()] == [wid]
    assert env.client.get("/workspaces", headers=env.b).json() == []
    assert env.client.delete(f"/workspaces/{wid}", headers=env.admin).status_code == 204
    assert env.client.get(f"/workspaces/{wid}", headers=env.admin).status_code == 404


def test_clear_failed_only_touches_visible_scans(env: Env) -> None:
    mine = env.quickscan(env.a)
    theirs = env.quickscan(env.b)
    for sid in (mine["id"], theirs["id"]):
        env.state.repo.update_scan(sid, status="failed")
    assert env.client.post("/scans/clear-failed", headers=env.a).json() == {"deleted": 1}
    assert env.state.repo.get_scan(mine["id"]) is None
    assert env.state.repo.get_scan(theirs["id"]) is not None
    assert env.client.post("/scans/clear-failed", headers=env.admin).json() == {"deleted": 1}


def test_findings_list_is_scoped_to_visible_scans(env: Env) -> None:
    scan = env.quickscan(env.a)
    f = Finding(check_id="reflected-xss", title="XSS", severity=Severity.HIGH, confidence=0.9,
                cwe="CWE-79", target_url="https://app.example.com/s", param="q",
                location="query", method="GET", evidence={}, remediation="x")
    env.state.repo.save_findings(scan["id"], [f])
    assert len(env.client.get("/findings", headers=env.a).json()) == 1
    assert env.client.get("/findings", headers=env.b).json() == []
    # Nor can Bob triage or read the history of a finding he cannot see.
    r = env.client.post(f"/findings/{f.fingerprint}/triage", json={"status": "confirmed"},
                        headers=env.b)
    assert r.status_code == 404
    assert env.client.get(f"/findings/{f.fingerprint}/history", headers=env.b).status_code == 404


def test_campaigns_and_schedules_are_owner_scoped(env: Env) -> None:
    camp = env.client.post("/campaigns", json={
        "name": "c", "targets": ["https://a.example.com/"], "authorized_by": "t",
        "confirm": True, "active": False,
    }, headers=env.a)
    assert camp.status_code == 201 and camp.json()["owner"] == env.a_id
    cid = camp.json()["id"]
    assert env.client.get("/campaigns", headers=env.b).json() == []
    assert env.client.get(f"/campaigns/{cid}", headers=env.b).status_code == 404
    assert env.client.get(f"/campaigns/{cid}/report.json", headers=env.b).status_code == 404
    assert env.client.delete(f"/campaigns/{cid}", headers=env.b).status_code == 404

    sched = env.client.post("/schedules", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "interval_seconds": 3600,
    }, headers=env.a)
    assert sched.status_code == 201 and sched.json()["owner"] == env.a_id
    sid = sched.json()["id"]
    assert env.client.get("/schedules", headers=env.b).json() == []
    assert env.client.patch(f"/schedules/{sid}", json={"enabled": False},
                            headers=env.b).status_code == 404
    assert env.client.delete(f"/schedules/{sid}", headers=env.b).status_code == 404
    assert len(env.client.get("/schedules", headers=env.admin).json()) == 1


# ---------------------------------------------------------------------- assets
def test_asset_crud_and_validation(env: Env) -> None:
    r = env.client.post("/assets", json={
        "host": "https://App.Example.com/login", "environment": "prod", "owner": "payments",
        "criticality": "high", "tags": ["pci"],
    }, headers=env.a)
    assert r.status_code == 201, r.text
    asset = r.json()
    assert asset["host"] == "app.example.com" and asset["tags"] == ["pci"]
    dup = env.client.post("/assets", json={"host": "app.example.com"}, headers=env.a)
    assert dup.status_code == 409
    bad = env.client.post("/assets", json={"host": "x.example.com", "environment": "moon"},
                          headers=env.a)
    assert bad.status_code == 422
    patched = env.client.patch(f"/assets/{asset['id']}", json={"criticality": "critical"},
                               headers=env.a)
    assert patched.status_code == 200 and patched.json()["criticality"] == "critical"
    assert [a["id"] for a in env.client.get("/assets", headers=env.b).json()] == [asset["id"]]
    assert env.client.delete(f"/assets/{asset['id']}", headers=env.a).status_code == 204
    assert env.client.get(f"/assets/{asset['id']}", headers=env.a).status_code == 404


def test_scan_auto_links_to_asset_and_asset_lists_its_scans(env: Env) -> None:
    ws = env.client.post("/workspaces", json={"name": "ACME"}, headers=env.admin).json()
    env.client.put(f"/workspaces/{ws['id']}/members/{env.a_id}", json={"role": "operator"},
                   headers=env.admin)
    global_asset = env.client.post("/assets", json={"host": "app.example.com"},
                                   headers=env.a).json()
    ws_asset = env.client.post("/assets", json={"host": "app.example.com",
                                                "workspace_id": ws["id"]},
                               headers=env.a).json()
    plain = env.quickscan(env.a)
    in_ws = env.quickscan(env.a, workspace_id=ws["id"])
    unmatched = env.quickscan(env.a, host="other.example.com")
    assert plain["asset_id"] == global_asset["id"]
    assert in_ws["asset_id"] == ws_asset["id"]
    assert unmatched["asset_id"] is None
    history = env.client.get(f"/assets/{global_asset['id']}/scans", headers=env.a).json()
    assert [s["id"] for s in history] == [plain["id"]]
    # Workspace assets are invisible to non-members.
    assert env.client.get(f"/assets/{ws_asset['id']}", headers=env.b).status_code == 404


def test_scan_record_fields_roundtrip_from_db(env: Env) -> None:
    scan = env.quickscan(env.a, rate_limit_rps=2.5)
    assert scan["rate_limit_rps"] == 2.5
    fresh = env.state.repo.get_scan(scan["id"])
    assert fresh["owner"] == env.a_id and fresh["rate_limit_rps"] == 2.5


def test_legacy_records_without_owner_or_workspace_are_visible_to_everyone(env: Env) -> None:
    # Pre-tenancy rows (no owner AND no workspace) stay visible to every
    # authenticated caller after an upgrade, in reads and in listings.
    env.state.repo.create_scan({"id": "legacy", "seed_url": "https://app.example.com/",
                                "target": "app.example.com", "status": "completed",
                                "created_at": datetime.now(UTC)})
    env.state.repo.save_findings("legacy", [Finding(
        check_id="x", title="t", severity=Severity.LOW, confidence=0.9, cwe="CWE-1",
        target_url="https://app.example.com/", evidence={}, remediation="r",
    )])
    for headers in (env.a, env.b, env.admin):
        assert env.client.get("/scans/legacy", headers=headers).status_code == 200
        assert "legacy" in {s["id"] for s in env.client.get("/scans", headers=headers).json()}
        assert len(env.client.get("/findings", headers=headers).json()) == 1
    # A row with a workspace but no owner is NOT legacy: members only.
    env.state.repo.create_workspace("w9", "W9")
    env.state.repo.create_scan({"id": "ws-only", "seed_url": "https://app.example.com/",
                                "target": "app.example.com", "status": "completed",
                                "created_at": datetime.now(UTC), "workspace_id": "w9"})
    assert env.client.get("/scans/ws-only", headers=env.a).status_code == 404
    assert env.client.get("/scans/ws-only", headers=env.admin).status_code == 200
    # Unauthenticated callers still get nothing.
    assert env.client.get("/scans/legacy").status_code == 401
