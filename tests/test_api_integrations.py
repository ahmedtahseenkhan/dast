"""Integration settings API (admin, secrets redacted), channel tests, the composite
notifier rebuild, tracker tickets for findings and the tracker status sync."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity

GH_TOKEN = "ghp_supersecrettoken1234"
SLACK_URL = "https://hooks.slack.com/services/T000/B000/abcdefghWXYZ"


def _gh(**over) -> dict:  # type: ignore[no-untyped-def]
    body = {"kind": "github", "name": "gh", "config": {"token": GH_TOKEN, "repo": "acme/app"}}
    body.update(over)
    return body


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
        _, op, _ = self.state.create_token("op", role="operator")
        self.admin = {"Authorization": f"Bearer {admin}"}
        self.op = {"Authorization": f"Bearer {op}"}

    def scan_with_finding(self) -> Finding:
        f = _finding()
        self.state.repo.create_scan({"id": "s1", "seed_url": "https://app.example.com/",
                                     "target": "app.example.com", "status": "completed",
                                     "created_at": datetime.now(UTC)})
        self.state.repo.save_findings("s1", [f])
        return f


@pytest.fixture
def env() -> Env:
    return Env()


# ------------------------------------------------------------------ CRUD + roles
def test_crud_is_admin_only_and_never_returns_secrets(env: Env) -> None:
    assert env.client.post("/integrations", json=_gh(), headers=env.op).status_code == 403
    assert env.client.get("/integrations", headers=env.op).status_code == 403
    r = env.client.post("/integrations", json=_gh(), headers=env.admin)
    assert r.status_code == 201, r.text
    out = r.json()
    assert GH_TOKEN not in r.text
    assert out["config"]["token"] == "****1234" and out["config"]["repo"] == "acme/app"
    iid = out["id"]
    # Stored in full (encrypted), redacted on every read path.
    assert env.state.repo.get_integration(iid)["config"]["token"] == GH_TOKEN
    for path in ("/integrations", f"/integrations/{iid}"):
        resp = env.client.get(path, headers=env.admin)
        assert resp.status_code == 200 and GH_TOKEN not in resp.text

    # PATCH echoing the redacted token keeps the real one; a new value replaces it.
    r = env.client.patch(f"/integrations/{iid}", headers=env.admin, json={
        "name": "renamed", "config": {"token": "****1234", "repo": "acme/other"},
    })
    assert r.status_code == 200, r.text
    stored = env.state.repo.get_integration(iid)
    assert stored["config"]["token"] == GH_TOKEN and stored["config"]["repo"] == "acme/other"
    assert stored["name"] == "renamed"
    env.client.patch(f"/integrations/{iid}", headers=env.admin,
                     json={"config": {"token": "ghp_rotated_token_9999"}})
    assert env.state.repo.get_integration(iid)["config"]["token"] == "ghp_rotated_token_9999"

    assert env.client.delete(f"/integrations/{iid}", headers=env.admin).status_code == 204
    assert env.client.get(f"/integrations/{iid}", headers=env.admin).status_code == 404
    assert env.client.delete(f"/integrations/{iid}", headers=env.admin).status_code == 404


def test_redaction_covers_key_password_secret_urls_and_headers(env: Env) -> None:
    r = env.client.post("/integrations", headers=env.admin, json={
        "kind": "webhook", "name": "hook",
        "config": {"url": "https://hooks.example.com/in/tok_abcdef123456",
                   "secret": "whsec_0123456789", "headers": {"Authorization": "Bearer zzzz9876"}},
        "rules": {"events": ["scan.completed"]},
    })
    assert r.status_code == 201, r.text
    cfg = r.json()["config"]
    assert "tok_abcdef" not in r.text and "whsec_0123" not in r.text and "zzzz" not in r.text
    assert cfg["url"].startswith("https://hooks.example.com/") and cfg["secret"] == "****6789"
    r = env.client.post("/integrations", headers=env.admin, json={
        "kind": "slack", "name": "s", "config": {"url": SLACK_URL},
    })
    assert r.status_code == 201 and "abcdefgh" not in r.text
    r = env.client.post("/integrations", headers=env.admin, json={
        "kind": "jira", "name": "j", "config": {
            "base_url": "https://acme.atlassian.net", "email": "bot@acme.com",
            "api_token": "atlassian-token-5555", "project_key": "SECURITY"},
    })
    assert r.status_code == 201 and "atlassian-token" not in r.text
    r = env.client.post("/integrations", headers=env.admin, json={
        "kind": "email", "name": "e", "config": {
            "host": "smtp.example.com", "from_addr": "a@x", "to": ["b@x"],
            "password": "smtp-password-4242"},
    })
    assert r.status_code == 201 and "smtp-password" not in r.text


def test_validation_is_422(env: Env) -> None:
    bad = [
        {"kind": "github", "config": {"repo": "acme/app"}},  # token missing
        {"kind": "linear", "config": {"api_key": "k"}},  # team_id missing
        {"kind": "slack", "config": {}},  # url missing
        {"kind": "webhook", "config": {"url": "https://h/x"}, "rules": {"events": ["nope"]}},
        {"kind": "teams", "config": {"url": "https://h/x"}, "rules": {"min_severity": "huge"}},
        {"kind": "carrier-pigeon", "config": {}},
    ]
    for body in bad:
        r = env.client.post("/integrations", json=body, headers=env.admin)
        assert r.status_code == 422, (body, r.text)
    iid = env.client.post("/integrations", json=_gh(), headers=env.admin).json()["id"]
    r = env.client.patch(f"/integrations/{iid}", json={"config": {"repo": None, "token": None}},
                         headers=env.admin)
    assert r.status_code == 422


# ------------------------------------------------------------------ test route
def test_channel_test_sends_scan_completed_and_tracker_test_accepts(env: Env) -> None:
    r = env.client.post("/integrations", headers=env.admin, json={
        "kind": "webhook", "name": "hook", "config": {"url": "https://hooks.example.com/h"},
        # Filters that would block a real event must not block the test.
        "rules": {"events": ["scan.failed"], "min_severity": "critical", "workspace_id": "w"},
    })
    iid = r.json()["id"]
    with respx.mock:
        route = respx.post("https://hooks.example.com/h").mock(return_value=httpx.Response(204))
        out = env.client.post(f"/integrations/{iid}/test", headers=env.admin).json()
    assert out["ok"] is True and out["sent"] == 1 and route.call_count == 1
    assert route.calls[0].request.headers["X-NovaScan-Event"] == "scan.completed"
    with respx.mock:
        respx.post("https://hooks.example.com/h").mock(return_value=httpx.Response(403))
        out = env.client.post(f"/integrations/{iid}/test", headers=env.admin).json()
    assert out["ok"] is False and out["errors"]

    gid = env.client.post("/integrations", json=_gh(), headers=env.admin).json()["id"]
    out = env.client.post(f"/integrations/{gid}/test", headers=env.admin).json()
    assert out == {"ok": True, "detail": "configuration accepted", "sent": None, "errors": []}


def test_notifier_is_rebuilt_from_env_plus_enabled_channels(env: Env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_NOTIFY_WEBHOOK", "https://env.example.com/hook")
    iid = env.client.post("/integrations", headers=env.admin, json={
        "kind": "slack", "name": "team", "config": {"url": SLACK_URL},
        "rules": {"events": ["finding.new_high"]},
    }).json()["id"]
    urls = {r.config["url"] for r in env.state.notifier.rules}
    assert urls == {"https://env.example.com/hook", SLACK_URL}
    env.client.patch(f"/integrations/{iid}", json={"enabled": False}, headers=env.admin)
    assert {r.config["url"] for r in env.state.notifier.rules} == {"https://env.example.com/hook"}
    env.client.patch(f"/integrations/{iid}", json={"enabled": True}, headers=env.admin)
    env.client.delete(f"/integrations/{iid}", headers=env.admin)
    assert {r.config["url"] for r in env.state.notifier.rules} == {"https://env.example.com/hook"}
    # Trackers are not notification channels.
    env.client.post("/integrations", json=_gh(), headers=env.admin)
    assert len(env.state.notifier.rules) == 1
    # A change made by another process is picked up on the next use.
    env.state.repo.create_integration("x", "teams", "t", {"url": "https://teams/x"},
                                      rules={"events": ["scan.failed"]})
    assert len(env.state.current_notifier().rules) == 2


# ------------------------------------------------------------------ tickets
def test_ticket_creation_stores_ticket_and_409s_unless_forced(env: Env) -> None:
    f = env.scan_with_finding()
    iid = env.client.post("/integrations", json=_gh(), headers=env.admin).json()["id"]
    with respx.mock:
        route = respx.post("https://api.github.com/repos/acme/app/issues").mock(
            side_effect=[
                httpx.Response(201, json={"number": 7,
                                          "html_url": "https://github.com/acme/app/issues/7"}),
                httpx.Response(201, json={"number": 8,
                                          "html_url": "https://github.com/acme/app/issues/8"}),
            ])
        r = env.client.post(f"/findings/{f.fingerprint}/ticket",
                            json={"integration_id": iid}, headers=env.op)
        assert r.status_code == 200, r.text
        assert r.json() == {"url": "https://github.com/acme/app/issues/7", "key": "7"}
        sent = route.calls[0].request
        assert sent.headers["Authorization"] == f"Bearer {GH_TOKEN}"
        assert b"XSS in q" in sent.content

        again = env.client.post(f"/findings/{f.fingerprint}/ticket",
                                json={"integration_id": iid}, headers=env.op)
        assert again.status_code == 409 and "7" in again.json()["detail"]
        forced = env.client.post(f"/findings/{f.fingerprint}/ticket",
                                 json={"integration_id": iid, "force": True}, headers=env.op)
        assert forced.status_code == 200 and forced.json()["key"] == "8"

    issue = env.client.get("/findings", headers=env.op).json()[0]
    assert issue["ticket_key"] == "8"
    assert issue["ticket_url"] == "https://github.com/acme/app/issues/8"
    history = env.client.get(f"/findings/{f.fingerprint}/history", headers=env.op).json()
    assert any("ticket 7 opened in github" in h["note"] for h in history)
    assert env.state.repo.get_triage_map([f.fingerprint])[f.fingerprint][
        "ticket_integration_id"] == iid


def test_ticket_errors(env: Env) -> None:
    f = env.scan_with_finding()
    iid = env.client.post("/integrations", json=_gh(), headers=env.admin).json()["id"]
    hook = env.client.post("/integrations", headers=env.admin, json={
        "kind": "webhook", "config": {"url": "https://h/x"}}).json()["id"]
    url = f"/findings/{f.fingerprint}/ticket"
    assert env.client.post(url, json={"integration_id": "nope"}, headers=env.op).status_code == 404
    assert env.client.post(url, json={"integration_id": hook}, headers=env.op).status_code == 422
    assert env.client.post("/findings/unknown/ticket", json={"integration_id": iid},
                           headers=env.op).status_code == 404
    with respx.mock:
        respx.post("https://api.github.com/repos/acme/app/issues").mock(
            return_value=httpx.Response(401, json={"message": "Bad credentials"}))
        r = env.client.post(url, json={"integration_id": iid}, headers=env.op)
    assert r.status_code == 502 and GH_TOKEN not in r.text
    assert env.state.repo.get_triage_map([f.fingerprint])[f.fingerprint]["ticket_key"] is None


def test_sync_tickets_marks_closed_fixed_and_retests(env: Env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    f = env.scan_with_finding()
    iid = env.client.post("/integrations", json=_gh(), headers=env.admin).json()["id"]
    env.state.repo.set_triage_ticket(f.fingerprint, "https://github.com/acme/app/issues/7",
                                     "7", iid)
    retested: list[str] = []

    async def fake_retest(fingerprint, actor=""):  # type: ignore[no-untyped-def]
        retested.append(fingerprint)
        return {"fingerprint": fingerprint, "retested": True}

    monkeypatch.setattr(env.state, "retest_finding", fake_retest)
    with respx.mock:
        respx.get("https://api.github.com/repos/acme/app/issues/7").mock(
            side_effect=[httpx.Response(200, json={"state": "open"}),
                         httpx.Response(200, json={"state": "closed"}),
                         httpx.Response(200, json={"state": "closed"})])
        first = env.client.post("/integrations/sync-tickets", headers=env.op)
        assert first.status_code == 200 and first.json() == {
            "checked": 1, "closed": [], "errors": []}
        assert retested == []
        second = env.client.post("/integrations/sync-tickets", headers=env.op).json()
        assert second["closed"] == [f.fingerprint] and retested == [f.fingerprint]
        t = env.state.triage_for([f.fingerprint])[f.fingerprint]
        assert t["status"] == "fixed" and t["note"] == "closed in tracker 7"
        # Already fixed: not re-marked, not retested again.
        third = env.client.post("/integrations/sync-tickets", headers=env.op).json()
        assert third["closed"] == [] and retested == [f.fingerprint]


def test_sync_tickets_reports_unavailable_integration(env: Env) -> None:
    f = env.scan_with_finding()
    env.state.repo.set_triage_ticket(f.fingerprint, "u", "7", "gone")
    out = env.client.post("/integrations/sync-tickets", headers=env.op).json()
    assert out["checked"] == 0 and "unavailable" in out["errors"][0]
