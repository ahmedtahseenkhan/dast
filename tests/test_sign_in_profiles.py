"""Sign-in profiles: one login for several targets, never sent anywhere else.

A profile names the hosts it is for; a quick scan, a group scan or a saved target that
picks it signs in with it, and one whose host it is not for is refused before anything
is recorded. Secrets go in and never come out. A saved target follows the profile, so
changing the profile's password changes every target that uses it.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from scanner.scope import ScopeConfig, ScopeRule

LOGIN = {"login_url": "https://sso.example.com/login", "username": "qa", "password": "s3cret!"}


@pytest.fixture
def client(monkeypatch) -> TestClient:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)

    async def no_dispatch(record, login=None):  # type: ignore[no-untyped-def]
        return None

    monkeypatch.setattr(apimain, "_dispatch", no_dispatch)
    # The profile's login is on the organisation's SSO host, authorized once.
    apimain.state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="sso.example.com", schemes=frozenset({"https"})),)))
    apimain.state.authorize("sso.example.com", authorized_by="t")
    return TestClient(apimain.app)


def _profile(client: TestClient, **extra) -> dict:  # type: ignore[no-untyped-def]
    resp = client.post("/sign-in-profiles", json={
        "name": "Staff SSO", "hosts": ["*.example.com"], "login": LOGIN, **extra})
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_a_profile_keeps_its_secret(client: TestClient) -> None:
    made = _profile(client)
    assert made["auth_kinds"] == ["login"] and made["summary"]["username"] == "qa"
    assert "s3cret" not in str(made) and "s3cret" not in str(client.get("/sign-in-profiles").json())
    creds = apimain.state.repo.get_sign_in_profile_credentials(made["id"])
    assert creds["login"]["password"] == "s3cret!"  # stored, encrypted at rest


def test_a_profile_needs_hosts_and_one_credential(client: TestClient) -> None:
    for body in ({"name": "a", "hosts": ["*"], "login": LOGIN},
                 {"name": "a", "hosts": [" "], "login": LOGIN},
                 {"name": "a", "hosts": ["app.example.com"]},
                 {"name": "a", "hosts": ["app.example.com"], "login": LOGIN,
                  "auth_headers": {"Authorization": "Bearer x"}}):
        assert client.post("/sign-in-profiles", json=body).status_code == 422, body


def test_a_quick_scan_signs_in_with_the_profile_only_on_its_hosts(client: TestClient) -> None:
    pid = _profile(client)["id"]
    ok = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "sign_in_profile": pid})
    assert ok.status_code == 201, ok.text
    record = apimain.state.load_scan_for_run(ok.json()["id"])
    assert record.login is not None and record.login.username == "qa"
    elsewhere = client.post("/quickscan", json={
        "target_url": "https://other.test/", "authorized_by": "t", "confirm": True,
        "sign_in_profile": pid})
    assert elsewhere.status_code == 422 and "may not be used for other.test" in elsewhere.text
    assert not apimain.state.scope.is_authorized("other.test")
    both = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "sign_in_profile": pid, "auth_headers": {"X-Key": "1"}})
    assert both.status_code == 422


def test_a_group_scan_checks_every_address_first(client: TestClient) -> None:
    pid = _profile(client)["id"]
    refused = client.post("/campaigns", json={
        "name": "estate", "authorized_by": "t", "confirm": True, "sign_in_profile": pid,
        "targets": ["https://a.example.com/", "https://b.other.test/"]})
    assert refused.status_code == 422 and apimain.state.repo.list_scans() == []
    ok = client.post("/campaigns", json={
        "name": "estate", "authorized_by": "t", "confirm": True, "sign_in_profile": pid,
        "targets": ["https://a.example.com/", "https://b.example.com/"]})
    assert ok.status_code == 201, ok.text
    for scan_id in ok.json()["scan_ids"]:
        assert apimain.state.load_scan_for_run(scan_id).login.username == "qa"


def test_a_saved_target_follows_its_profile(client: TestClient) -> None:
    pid = _profile(client)["id"]
    target = client.post("/targets", json={
        "name": "app", "seed_url": "https://app.example.com/", "authorized_by": "t",
        "confirm": True, "sign_in_profile": pid})
    assert target.status_code == 201, target.text
    assert target.json()["sign_in_profile_name"] == "Staff SSO"
    client.patch(f"/sign-in-profiles/{pid}", json={"login": {**LOGIN, "password": "rotated"}})
    scan = client.post(f"/targets/{target.json()['id']}/scan")
    assert scan.status_code == 201, scan.text
    assert apimain.state.load_scan_for_run(scan.json()["id"]).login.password == "rotated"
    # In use: not deletable; detached, it is.
    assert client.delete(f"/sign-in-profiles/{pid}").status_code == 409
    detached = client.patch(f"/targets/{target.json()['id']}", json={"sign_in_profile": None})
    assert detached.json()["sign_in_profile_id"] is None
    assert client.delete(f"/sign-in-profiles/{pid}").status_code == 204


def test_a_profile_whose_login_host_is_not_authorized_is_refused_at_use(
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)

    async def no_dispatch(record, login=None):  # type: ignore[no-untyped-def]
        return None

    monkeypatch.setattr(apimain, "_dispatch", no_dispatch)
    client = TestClient(apimain.app)
    pid = _profile(client)["id"]  # saving it authorizes nothing and checks nothing
    resp = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "sign_in_profile": pid})
    assert resp.status_code == 403 and "sso.example.com" in resp.json()["detail"]


def test_the_sign_in_check_signs_in_with_the_profile(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    pid = _profile(client)["id"]
    seen = []

    async def fake_check(record):  # type: ignore[no-untyped-def]
        seen.append(record)
        return {"signed_in": True, "distinguishable": True, "page": record.seed_url,
                "verdict": "ok"}

    monkeypatch.setattr(apimain.state, "check_sign_in", fake_check)
    body = {"target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
            "sign_in_profile": pid}
    resp = client.post("/sign-in-check", json=body)
    assert resp.status_code == 200, resp.text
    assert seen[0].login is not None and seen[0].login.password == "s3cret!"
    wrong = client.post("/sign-in-check", json={**body, "target_url": "https://other.test/"})
    assert wrong.status_code == 422 and not apimain.state.scope.is_authorized("other.test")


def test_a_second_account_rides_along_with_a_profile(client: TestClient) -> None:
    pid = _profile(client)["id"]
    second = {"login_url": "https://sso.example.com/login", "username": "low",
              "password": "p", "username_field": "username", "password_field": "password"}
    quick = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "sign_in_profile": pid, "secondary_login": second})
    assert quick.status_code == 201, quick.text
    record = apimain.state.load_scan_for_run(quick.json()["id"])
    assert record.login.username == "qa" and record.secondary_login.username == "low"
    target = client.post("/targets", json={
        "name": "app", "seed_url": "https://app.example.com/", "authorized_by": "t",
        "confirm": True, "sign_in_profile": pid, "secondary_login": second})
    assert target.status_code == 201, target.text
    scan = client.post(f"/targets/{target.json()['id']}/scan")
    record = apimain.state.load_scan_for_run(scan.json()["id"])
    assert record.login.username == "qa" and record.secondary_login.username == "low"


def test_a_token_profile_saves_without_authorizing_and_authorizes_at_use(
    client: TestClient,
) -> None:
    resp = client.post("/sign-in-profiles", json={
        "name": "Service account", "hosts": ["*.example.com"],
        "oauth": {"token_url": "https://idp.example.org/oauth2/token", "client_id": "svc",
                  "client_secret": "shh"}})
    assert resp.status_code == 201, resp.text
    assert not apimain.state.scope.is_authorized("idp.example.org")  # saving grants nothing
    scan = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "sign_in_profile": resp.json()["id"]})
    assert scan.status_code == 201, scan.text
    scope = apimain.state.scope
    assert scope.evaluate("https://idp.example.org/oauth2/token").allowed
    assert not scope.evaluate("https://idp.example.org/admin").allowed  # the endpoint only
    assert apimain.state.load_scan_for_run(scan.json()["id"]).oauth.client_secret == "shh"
