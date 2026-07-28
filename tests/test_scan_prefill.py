"""'Edit & re-run' pre-fill: carry the whole scan config forward — except secrets.

Two things are asserted together on purpose: the config must survive the round trip
(or editing a scan silently loses the login and re-runs it unauthenticated), and the
password must never reach the browser.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState

_PASSWORD = "SuperSecret-do-not-leak"


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def _authenticated_scan(client: TestClient) -> dict:
    resp = client.post("/quickscan", json={
        "target_url": "https://app.example.com/",
        "authorized_by": "tester@acme.example",
        "confirm": True,
        "max_depth": 0, "max_pages": 1, "active": False,
        "login": {
            "login_url": "https://app.example.com/login",
            "username": "alice", "password": _PASSWORD,
            "username_field": "user", "password_field": "pass",
            "csrf_field": "user_token",
            "verify_url": "https://app.example.com/account",
            "success_contains": "Logout",
        },
    })
    assert resp.status_code == 201
    return resp.json()


def test_scan_carries_authorized_by_for_prefill(client: TestClient) -> None:
    scan = _authenticated_scan(client)
    assert scan["authorized_by"] == "tester@acme.example"


def test_scan_carries_non_secret_login_settings(client: TestClient) -> None:
    scan_id = _authenticated_scan(client)["id"]
    login = client.get(f"/scans/{scan_id}").json()["login"]
    assert login is not None
    assert login["mode"] == "form"
    assert login["login_url"] == "https://app.example.com/login"
    assert login["username"] == "alice"
    assert login["username_field"] == "user"
    assert login["password_field"] == "pass"
    assert login["csrf_field"] == "user_token"
    assert login["verify_url"] == "https://app.example.com/account"
    assert login["success_contains"] == "Logout"


def test_password_is_never_returned_to_the_browser(client: TestClient) -> None:
    scan_id = _authenticated_scan(client)["id"]
    for path in (f"/scans/{scan_id}", "/scans"):
        body = client.get(path).text
        assert _PASSWORD not in body
        # No 'password' *value* key. ("password_field" is the form field's NAME —
        # not a secret, and needed to rebuild the login form.)
        assert '"password":' not in body


def test_session_cookie_mode_is_reported_without_the_cookie(client: TestClient) -> None:
    cookie = "sess=super-secret-session-value"
    created = client.post("/quickscan", json={
        "target_url": "https://app.example.com/",
        "authorized_by": "tester@acme.example", "confirm": True,
        "max_depth": 0, "max_pages": 1, "active": False,
        "login": {
            "session_cookie": cookie,
            "verify_url": "https://app.example.com/account",
            "success_contains": "Logout",
        },
    })
    assert created.status_code == 201
    resp = client.get(f"/scans/{created.json()['id']}")
    assert resp.json()["login"]["mode"] == "cookie"  # UI knows which field to ask for
    assert "super-secret-session-value" not in resp.text


def test_unauthenticated_scan_has_no_login_summary(client: TestClient) -> None:
    created = client.post("/quickscan", json={
        "target_url": "https://app.example.com/",
        "authorized_by": "tester@acme.example", "confirm": True,
        "max_depth": 0, "max_pages": 1, "active": False,
    })
    assert client.get(f"/scans/{created.json()['id']}").json()["login"] is None
