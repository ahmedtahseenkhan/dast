"""SCIM 2.0 provisioning: token isolation, Users (filter, paging, PUT, PATCH,
DELETE), Groups mapped to workspaces, and the SCIM error schema."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState

ADMIN_PW = "Admin-Secret-2026"
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


@pytest.fixture
def env():  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None, auth_enabled=True)
    apimain.state.create_user("root", ADMIN_PW, role="admin")
    client = TestClient(apimain.app)
    admin = client.post("/login", json={"username": "root", "password": ADMIN_PW}).json()["token"]
    ah = {"Authorization": f"Bearer {admin}"}
    minted = client.post("/auth/scim/token", json={"name": "okta"}, headers=ah)
    assert minted.status_code == 201
    sh = {"Authorization": f"Bearer {minted.json()['token']}"}
    return client, ah, sh, minted.json()


def _user(client: TestClient, sh: dict, name: str = "alice@corp.example", **extra) -> dict:  # type: ignore[no-untyped-def]
    body = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": name,
            "active": True, "emails": [{"value": name, "primary": True}], **extra}
    r = client.post("/scim/v2/Users", json=body, headers=sh)
    assert r.status_code == 201, r.text
    return r.json()


# ---------------------------------------------------------------- token rules
def test_scim_token_only_works_on_scim_and_vice_versa(env) -> None:  # type: ignore[no-untyped-def]
    client, ah, sh, minted = env
    assert client.get("/scim/v2/Users", headers=sh).status_code == 200
    assert client.get("/scope", headers=sh).status_code == 401  # not a control-plane token
    denied = client.get("/scim/v2/Users", headers=ah)  # admin session is not a SCIM token
    assert denied.status_code == 401 and denied.json()["schemas"] == [ERROR]
    _, api, _ = apimain.state.create_token("ci", role="admin")
    assert client.get("/scim/v2/Users",
                      headers={"Authorization": f"Bearer {api}"}).status_code == 401
    assert client.get("/scim/v2/Users").status_code == 401
    # Listed (never with its secret) and revocable via /tokens.
    listing = client.get("/tokens", headers=ah).json()
    row = next(t for t in listing if t["id"] == minted["id"])
    assert row["kind"] == "scim" and "token" not in row
    assert client.delete(f"/tokens/{minted['id']}", headers=ah).status_code == 204
    assert client.get("/scim/v2/Users", headers=sh).status_code == 401


def test_scim_token_minting_is_admin_only(env) -> None:  # type: ignore[no-untyped-def]
    client, _, _, _ = env
    apimain.state.create_user("op", "Operator-Pass-77", role="operator")
    op = client.post("/login", json={"username": "op", "password": "Operator-Pass-77"}).json()
    r = client.post("/auth/scim/token", json={}, headers={"Authorization": f"Bearer {op['token']}"})
    assert r.status_code == 403


def test_discovery_endpoints(env) -> None:  # type: ignore[no-untyped-def]
    client, _, sh, _ = env
    spc = client.get("/scim/v2/ServiceProviderConfig", headers=sh)
    assert spc.headers["content-type"].startswith("application/scim+json")
    assert spc.json()["patch"]["supported"] is True
    assert {r["id"] for r in client.get("/scim/v2/ResourceTypes", headers=sh).json()[
        "Resources"]} == {"User", "Group"}
    assert client.get("/scim/v2/Schemas", headers=sh).json()["totalResults"] == 2


# ---------------------------------------------------------------------- Users
def test_create_filter_and_page_users(env) -> None:  # type: ignore[no-untyped-def]
    client, _, sh, _ = env
    alice = _user(client, sh, externalId="okta-1", roles=[{"value": "operator"}])
    assert alice["active"] is True and alice["roles"][0]["value"] == "operator"
    for i in range(3):
        _user(client, sh, f"user{i}@corp.example")
    found = client.get('/scim/v2/Users?filter=userName eq "ALICE@corp.example"',
                       headers=sh).json()
    assert found["totalResults"] == 1 and found["Resources"][0]["id"] == alice["id"]
    by_ext = client.get('/scim/v2/Users?filter=externalId eq "okta-1"', headers=sh).json()
    assert by_ext["totalResults"] == 1
    page = client.get("/scim/v2/Users?startIndex=2&count=2", headers=sh).json()
    # root is a local non-break-glass account and is visible too: 5 users total.
    assert page["totalResults"] == 5 and page["itemsPerPage"] == 2 and page["startIndex"] == 2
    bad = client.get('/scim/v2/Users?filter=title co "x"', headers=sh)
    assert bad.status_code == 400 and bad.json()["scimType"] == "invalidFilter"
    user = apimain.state.repo.get_user(alice["id"])
    assert user["auth_source"] == "scim" and user["password_hash"] == ""
    # No password: cannot sign in locally.
    assert client.post("/login", json={"username": "alice@corp.example",
                                       "password": ""}).status_code == 401


def test_duplicate_username_conflict_uses_scim_error(env) -> None:  # type: ignore[no-untyped-def]
    client, _, sh, _ = env
    _user(client, sh)
    r = client.post("/scim/v2/Users", json={"userName": "alice@corp.example"}, headers=sh)
    assert r.status_code == 409
    body = r.json()
    assert body["schemas"] == [ERROR] and body["scimType"] == "uniqueness"
    assert body["status"] == "409"
    missing = client.get("/scim/v2/Users/nope", headers=sh)
    assert missing.status_code == 404 and missing.json()["schemas"] == [ERROR]


def test_patch_active_false_disables_and_revokes_sessions(env) -> None:  # type: ignore[no-untyped-def]
    client, _, sh, _ = env
    alice = _user(client, sh)
    session = apimain.state.create_session(apimain.state.repo.get_user(alice["id"]),
                                           method="oidc")
    assert client.get("/scope",
                      headers={"Authorization": f"Bearer {session['token']}"}).status_code == 200
    r = client.patch(f"/scim/v2/Users/{alice['id']}", headers=sh, json={
        "schemas": [PATCH], "Operations": [{"op": "Replace", "path": "active", "value": "False"}],
    })
    assert r.status_code == 200 and r.json()["active"] is False
    assert client.get("/scope",
                      headers={"Authorization": f"Bearer {session['token']}"}).status_code == 401
    assert [e for e in apimain.state.audit.events() if e.event == "session.revoked_all"]


def test_patch_attributes(env) -> None:  # type: ignore[no-untyped-def]
    client, _, sh, _ = env
    alice = _user(client, sh)
    r = client.patch(f"/scim/v2/Users/{alice['id']}", headers=sh, json={
        "schemas": [PATCH], "Operations": [
            {"op": "replace", "value": {"userName": "alice2@corp.example",
                                        "name": {"givenName": "Alice", "familyName": "Liddell"}}},
            {"op": "replace", "path": 'emails[type eq "work"].value',
             "value": "alice2@corp.example"},
            {"op": "add", "path": "roles", "value": [{"value": "admin"}]},
        ],
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["userName"] == "alice2@corp.example"
    assert body["name"]["familyName"] == "Liddell"
    assert body["emails"][0]["value"] == "alice2@corp.example"
    assert body["roles"][0]["value"] == "admin"
    r = client.patch(f"/scim/v2/Users/{alice['id']}", headers=sh, json={
        "schemas": [PATCH], "Operations": [{"op": "remove", "path": "roles"},
                                           {"op": "remove", "path": "emails"}],
    })
    assert r.json()["roles"][0]["value"] == "viewer" and "emails" not in r.json()
    bad = client.patch(f"/scim/v2/Users/{alice['id']}", headers=sh, json={
        "schemas": [PATCH], "Operations": [{"op": "replace", "path": "roles",
                                            "value": [{"value": "superuser"}]}],
    })
    assert bad.status_code == 400 and bad.json()["scimType"] == "invalidValue"


def test_put_replaces_and_delete_removes(env) -> None:  # type: ignore[no-untyped-def]
    client, _, sh, _ = env
    alice = _user(client, sh, roles=[{"value": "operator"}])
    r = client.put(f"/scim/v2/Users/{alice['id']}", headers=sh, json={
        "userName": "alice@corp.example", "active": False, "displayName": "Alice L",
    })
    assert r.status_code == 200
    assert r.json()["active"] is False and r.json()["roles"][0]["value"] == "viewer"
    assert r.json()["displayName"] == "Alice L"
    assert client.delete(f"/scim/v2/Users/{alice['id']}", headers=sh).status_code == 204
    assert apimain.state.repo.get_user(alice["id"]) is None
    assert client.get(f"/scim/v2/Users/{alice['id']}", headers=sh).status_code == 404


def test_break_glass_accounts_invisible_to_scim(env) -> None:  # type: ignore[no-untyped-def]
    client, _, sh, _ = env
    root = apimain.state.repo.get_user_by_username("root")
    apimain.state.repo.update_user(root["id"], break_glass=True)
    listing = client.get("/scim/v2/Users", headers=sh).json()
    assert all(u["id"] != root["id"] for u in listing["Resources"])
    assert client.delete(f"/scim/v2/Users/{root['id']}", headers=sh).status_code == 404
    patch = client.patch(f"/scim/v2/Users/{root['id']}", headers=sh, json={
        "schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": False}]})
    assert patch.status_code == 404
    assert apimain.state.repo.get_user(root["id"])["disabled"] is False


# --------------------------------------------------------------------- Groups
def test_groups_map_to_workspaces(env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_SCIM_DEFAULT_ROLE", "operator")
    client, ah, sh, _ = env
    alice = _user(client, sh)
    bob = _user(client, sh, "bob@corp.example")
    created = client.post("/scim/v2/Groups", headers=sh, json={
        "displayName": "Red Team", "members": [{"value": alice["id"]}],
    })
    assert created.status_code == 201, created.text
    group = created.json()
    ws = client.get(f"/workspaces/{group['id']}", headers=ah).json()
    assert ws["name"] == "Red Team"
    members = client.get(f"/workspaces/{group['id']}/members", headers=ah).json()
    assert members == [{"workspace_id": group["id"], "user_id": alice["id"], "role": "operator"}]
    assert client.post("/scim/v2/Groups", headers=sh,
                       json={"displayName": "Red Team"}).status_code == 409

    r = client.patch(f"/scim/v2/Groups/{group['id']}", headers=sh, json={
        "schemas": [PATCH], "Operations": [
            {"op": "add", "path": "members", "value": [{"value": bob["id"]}]},
            {"op": "remove", "path": f'members[value eq "{alice["id"]}"]'},
            {"op": "replace", "path": "displayName", "value": "Blue Team"},
        ],
    })
    assert r.status_code == 200, r.text
    assert r.json()["displayName"] == "Blue Team"
    assert [m["value"] for m in r.json()["members"]] == [bob["id"]]
    found = client.get('/scim/v2/Groups?filter=displayName eq "Blue Team"', headers=sh).json()
    assert found["totalResults"] == 1
    user_view = client.get(f"/scim/v2/Users/{bob['id']}", headers=sh).json()
    assert user_view["groups"][0]["display"] == "Blue Team"

    bad = client.patch(f"/scim/v2/Groups/{group['id']}", headers=sh, json={
        "schemas": [PATCH], "Operations": [{"op": "add", "path": "members",
                                            "value": [{"value": "ghost"}]}]})
    assert bad.status_code == 400
    assert client.delete(f"/scim/v2/Groups/{group['id']}", headers=sh).status_code == 204
    assert client.get(f"/workspaces/{group['id']}", headers=ah).status_code == 404


def test_scim_events_are_audited_without_secrets(env) -> None:  # type: ignore[no-untyped-def]
    client, _, sh, minted = env
    _user(client, sh)
    events = {e.event for e in apimain.state.audit.events()}
    assert {"scim.token_created", "scim.user_created"} <= events
    secret = minted["token"]
    assert not any(secret in str(e.detail) for e in apimain.state.audit.events())
