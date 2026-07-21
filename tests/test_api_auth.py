"""Control-plane authentication: Bearer API tokens, exemptions, and token CRUD.

These tests run with auth explicitly ENABLED (the general suite disables it).
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState


@pytest.fixture
def auth_client() -> tuple[TestClient, str]:
    apimain.state = AppState(audit_path=None, auth_enabled=True)
    _, secret, _ = apimain.state.create_token("test", role="admin")
    return TestClient(apimain.app), secret


def test_protected_endpoints_require_a_token(auth_client) -> None:  # type: ignore[no-untyped-def]
    client, _ = auth_client
    assert client.get("/scope").status_code == 401
    assert client.get("/scans").status_code == 401
    assert client.post("/scans", json={"seed_url": "https://x/"}).status_code == 401


def test_valid_token_grants_access(auth_client) -> None:  # type: ignore[no-untyped-def]
    client, secret = auth_client
    assert client.get("/scope", headers={"Authorization": f"Bearer {secret}"}).status_code == 200


def test_wrong_token_is_rejected(auth_client) -> None:  # type: ignore[no-untyped-def]
    client, _ = auth_client
    assert client.get("/scope", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_healthz_and_oast_callback_are_exempt(auth_client) -> None:  # type: ignore[no-untyped-def]
    client, _ = auth_client
    assert client.get("/healthz").status_code == 200
    # Targets call /oast/{token} and have no API token — must stay open.
    assert client.get("/oast/some-callback-token").status_code == 200


def test_token_lifecycle(auth_client) -> None:  # type: ignore[no-untyped-def]
    client, secret = auth_client
    h = {"Authorization": f"Bearer {secret}"}

    created = client.post("/tokens", json={"name": "ci"}, headers=h)
    assert created.status_code == 201
    new_secret = created.json()["token"]
    new_id = created.json()["id"]
    assert new_secret.startswith("dast_")

    new_h = {"Authorization": f"Bearer {new_secret}"}
    assert client.get("/scope", headers=new_h).status_code == 200  # the new token works

    # listing shows it but never the secret
    listing = client.get("/tokens", headers=h).json()
    assert any(t["id"] == new_id for t in listing)
    assert all("token" not in t for t in listing)

    # revoke it → it stops working
    assert client.delete(f"/tokens/{new_id}", headers=h).status_code == 204
    assert client.get("/scope", headers=new_h).status_code == 401


def test_auth_disabled_allows_open_access() -> None:
    apimain.state = AppState(audit_path=None, auth_enabled=False)
    client = TestClient(apimain.app)
    assert client.get("/scope").status_code == 200


# ------------------------------------------------------------------------ RBAC
def test_viewer_is_read_only(auth_client) -> None:  # type: ignore[no-untyped-def]
    client, _ = auth_client
    _, viewer, _ = apimain.state.create_token("v", role="viewer")
    h = {"Authorization": f"Bearer {viewer}"}
    assert client.get("/scope", headers=h).status_code == 200  # reads allowed
    assert client.put("/scope", json={"rules": []}, headers=h).status_code == 403
    assert client.post("/scans", json={"seed_url": "https://x/"}, headers=h).status_code == 403
    assert client.post("/tokens", json={"name": "x"}, headers=h).status_code == 403


def test_operator_can_scan_but_not_manage_tokens(auth_client) -> None:  # type: ignore[no-untyped-def]
    client, _ = auth_client
    _, op, _ = apimain.state.create_token("o", role="operator")
    h = {"Authorization": f"Bearer {op}"}
    assert client.put("/scope", json={"rules": []}, headers=h).status_code == 200  # writes allowed
    assert client.get("/tokens", headers=h).status_code == 403  # token mgmt is admin-only
    assert client.post("/tokens", json={"name": "x"}, headers=h).status_code == 403


def test_admin_can_manage_tokens(auth_client) -> None:  # type: ignore[no-untyped-def]
    client, admin = auth_client  # the fixture token is admin
    h = {"Authorization": f"Bearer {admin}"}
    created = client.post("/tokens", json={"name": "x", "role": "operator"}, headers=h)
    assert created.status_code == 201 and created.json()["role"] == "operator"
