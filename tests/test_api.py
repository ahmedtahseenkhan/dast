"""The control plane must enforce the authorization gate server-side.

A scan against an out-of-scope or unauthorized target must be refused with 403 and
the refusal must be audited — regardless of what any UI does.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState


@pytest.fixture
def client() -> TestClient:
    # Fresh, file-less state per test.
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def _set_scope(client: TestClient) -> None:
    resp = client.put(
        "/scope",
        json={
            "rules": [
                {"host": "app.example.com", "schemes": ["https"], "exclude_paths": ["/logout"]},
                {"host": "localhost", "schemes": ["http"], "ports": [3000]},
            ]
        },
    )
    assert resp.status_code == 200


def test_healthz(client: TestClient) -> None:
    body = client.get("/healthz").json()
    assert body["status"] == "ok"
    # Tells the dashboard whether JS/SPA rendering can run on this deployment.
    assert isinstance(body["browser_available"], bool)


def test_cors_exposes_retry_after_and_content_disposition() -> None:
    from fastapi.testclient import TestClient

    r = TestClient(apimain.app).get(
        "/healthz", headers={"Origin": "http://localhost:27310"}
    )
    exposed = {h.strip().lower() for h in r.headers["access-control-expose-headers"].split(",")}
    assert {"retry-after", "content-disposition"} <= exposed


def test_cors_default_is_not_permissive() -> None:
    # An install that never set DAST_CORS_ORIGINS must not let any web page drive the
    # control plane cross-origin; only the local dashboard is allowed.
    assert "*" not in apimain._cors_origins(None)
    assert "*" not in apimain._cors_origins("  ")
    assert apimain._cors_origins(None) == ["http://localhost:27310", "http://127.0.0.1:27310"]
    # Explicit configuration wins, including an explicit wildcard.
    assert apimain._cors_origins("https://scan.example.com/, http://10.0.0.5:45173") == [
        "https://scan.example.com", "http://10.0.0.5:45173",
    ]
    assert apimain._cors_origins("*") == ["*"]


def test_scan_refused_when_target_not_authorized(client: TestClient) -> None:
    _set_scope(client)
    resp = client.post("/scans", json={"seed_url": "https://app.example.com/search"})
    assert resp.status_code == 403
    assert "not authorized" in resp.json()["detail"]

    audit = client.get("/audit").json()
    reasons = [e["detail"].get("reason") for e in audit if e["event"] == "scan.refused"]
    assert "target_not_authorized" in reasons


def test_scan_refused_when_out_of_scope(client: TestClient) -> None:
    _set_scope(client)
    # Authorize the evil host, but it's still not in scope → must be refused.
    client.post(
        "/authorizations",
        json={"target": "evil.com", "authorized_by": "t@corp", "confirm": True},
    )
    resp = client.post("/scans", json={"seed_url": "https://evil.com/"})
    assert resp.status_code == 403
    assert "out of scope" in resp.json()["detail"]


def test_authorization_requires_confirmation(client: TestClient) -> None:
    resp = client.post(
        "/authorizations",
        json={"target": "app.example.com", "authorized_by": "t@corp", "confirm": False},
    )
    assert resp.status_code == 400


def test_authorized_in_scope_scan_is_accepted(client: TestClient) -> None:
    _set_scope(client)
    auth = client.post(
        "/authorizations",
        json={"target": "app.example.com", "authorized_by": "t@corp", "confirm": True},
    )
    assert auth.status_code == 201

    resp = client.post("/scans", json={"seed_url": "https://app.example.com/search"})
    assert resp.status_code == 201
    body = resp.json()
    assert body["target"] == "app.example.com"
    assert body["status"] in {"queued", "running", "completed", "failed", "refused"}

    # The scan is retrievable and the authorization was audited.
    assert client.get(f"/scans/{body['id']}").status_code == 200
    events = [e["event"] for e in client.get("/audit").json()]
    assert "authorization.granted" in events


def test_authorization_is_visible_in_listing(client: TestClient) -> None:
    client.post(
        "/authorizations",
        json={"target": "app.example.com", "authorized_by": "t@corp", "confirm": True},
    )
    listing = client.get("/authorizations").json()
    assert any(a["target"] == "app.example.com" for a in listing)


def test_scan_with_oauth_rejects_unauthorized_token_endpoint(client: TestClient) -> None:
    """The OAuth token endpoint (the IdP) is usually a different host than the target.
    If it is not authorized, the API must refuse with a clear message up front."""
    _set_scope(client)
    client.post(
        "/authorizations",
        json={"target": "app.example.com", "authorized_by": "t@corp", "confirm": True},
    )
    resp = client.post(
        "/scans",
        json={
            "seed_url": "https://app.example.com/search",
            "oauth": {
                "token_url": "https://idp.example.com/token",
                "client_id": "svc",
                "client_secret": "s3cret",
            },
        },
    )
    assert resp.status_code == 403
    assert "token endpoint" in resp.json()["detail"].lower()


def test_scan_with_oauth_bad_grant_is_422(client: TestClient) -> None:
    _set_scope(client)
    client.post(
        "/authorizations",
        json={"target": "app.example.com", "authorized_by": "t@corp", "confirm": True},
    )
    resp = client.post(
        "/scans",
        json={
            "seed_url": "https://app.example.com/search",
            "oauth": {
                "token_url": "https://app.example.com/token",  # in scope + authorized
                "client_id": "svc",
                "grant": "password",  # but missing username/password
            },
        },
    )
    assert resp.status_code == 422
