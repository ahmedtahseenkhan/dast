"""Human login: username/password → session token, and admin-gated user management."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState

BOB_PW = "Viewer-Pass-2026"


@pytest.fixture
def client_admin() -> tuple[TestClient, str]:
    apimain.state = AppState(audit_path=None, auth_enabled=True)
    apimain.state.create_user("alice", "Correct-Horse-42", role="admin")
    return TestClient(apimain.app), "Correct-Horse-42"


def test_login_is_public_and_returns_a_working_token(client_admin) -> None:  # type: ignore[no-untyped-def]
    client, pw = client_admin
    # /login needs no token itself
    r = client.post("/login", json={"username": "alice", "password": pw})
    assert r.status_code == 200
    body = r.json()
    assert body["role"] == "admin" and body["username"] == "alice"
    token = body["token"]
    # the minted token authenticates protected endpoints
    assert client.get("/scope", headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_wrong_password_and_unknown_user_are_rejected(client_admin) -> None:  # type: ignore[no-untyped-def]
    client, _ = client_admin
    assert client.post("/login", json={"username": "alice", "password": "nope"}).status_code == 401
    assert client.post("/login", json={"username": "ghost", "password": "x"}).status_code == 401


def test_username_is_case_insensitive(client_admin) -> None:  # type: ignore[no-untyped-def]
    client, pw = client_admin
    assert client.post("/login", json={"username": "ALICE", "password": pw}).status_code == 200


def test_user_management_is_admin_only(client_admin) -> None:  # type: ignore[no-untyped-def]
    client, pw = client_admin
    admin_tok = client.post("/login", json={"username": "alice", "password": pw}).json()["token"]
    ah = {"Authorization": f"Bearer {admin_tok}"}

    # admin creates a viewer account
    created = client.post("/users", json={"username": "bob", "password": BOB_PW,
                                          "role": "viewer"}, headers=ah)
    assert created.status_code == 201

    bob_tok = client.post("/login", json={"username": "bob", "password": BOB_PW}).json()["token"]
    bh = {"Authorization": f"Bearer {bob_tok}"}
    # viewer can read but not manage users
    assert client.get("/scope", headers=bh).status_code == 200
    assert client.get("/users", headers=bh).status_code == 403
    assert client.get("/users", headers=ah).status_code == 200


def test_seed_user_created_when_none_exist() -> None:
    state = AppState(audit_path=None, auth_enabled=True)
    seeded = state.ensure_seed_user()  # no users yet → generates admin
    assert seeded is not None
    username, password = seeded
    assert state.login(username, password)["role"] == "admin"
    # idempotent: a second call does nothing
    assert state.ensure_seed_user() is None
