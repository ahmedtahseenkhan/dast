"""HTTP Digest login wiring: the scan login schema accepts ``mode: "digest"``, the
config is persisted (encrypted, password never returned) and rehydrated, and a scan
runs the Digest handshake before probing.

The Digest handshake itself is covered by tests/test_auth_digest.py; here we prove the
API → state → run_scan wiring end to end."""

from __future__ import annotations

import asyncio

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from scanner.http_engine.auth import DigestLoginConfig

_CHALLENGE = 'Digest realm="app", qop="auth", nonce="abc123", opaque="xyz"'


def _digest_server():  # type: ignore[no-untyped-def]
    def handler(request: httpx.Request) -> httpx.Response:
        if "authorization" in request.headers:
            return httpx.Response(
                200, text="<html>Welcome to the dashboard</html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(
            401, headers={"WWW-Authenticate": _CHALLENGE, "content-type": "text/html"}
        )

    return handler


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    c = TestClient(apimain.app)
    c.put("/scope", json={"rules": [{"host": "app.example.com", "schemes": ["https"]}]})
    c.post(
        "/authorizations",
        json={"target": "app.example.com", "authorized_by": "t", "confirm": True},
    )
    return c


def _create_digest_scan(client: TestClient) -> str:
    r = client.post(
        "/scans",
        json={
            "seed_url": "https://app.example.com/",
            "active": False,
            "login": {
                "mode": "digest",
                "login_url": "https://app.example.com/",
                "username": "admin",
                "password": "s3cr3t",
                "success_contains": "Welcome",
            },
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["id"], r


def test_digest_login_persisted_without_leaking_secret(client) -> None:  # type: ignore[no-untyped-def]
    scan_id, resp = _create_digest_scan(client)
    # The password is never returned; the summary reports the digest mode.
    assert "s3cr3t" not in resp.text
    summary = resp.json()["login"]
    assert summary["mode"] == "digest"
    assert summary["username"] == "admin" and "password" not in summary.get("mode", "")

    # Rehydrated from the encrypted store as a DigestLoginConfig (form login stays None).
    loaded = apimain.state.load_scan_for_run(scan_id)
    assert isinstance(loaded.digest, DigestLoginConfig)
    assert loaded.digest.username == "admin" and loaded.digest.password == "s3cr3t"
    assert loaded.login is None


def test_digest_scan_runs_handshake_and_authenticates(client) -> None:  # type: ignore[no-untyped-def]
    scan_id, _ = _create_digest_scan(client)
    record = apimain.state.load_scan_for_run(scan_id)

    async def go() -> None:
        with respx.mock:
            respx.route(host="app.example.com").mock(side_effect=_digest_server())
            await apimain.state.run_scan(record)

    asyncio.run(go())
    assert record.status == "completed", record.error
    assert (record.result or {}).get("authenticated") is True


def test_digest_scan_fails_loud_on_bad_credentials(client) -> None:  # type: ignore[no-untyped-def]
    scan_id, _ = _create_digest_scan(client)
    record = apimain.state.load_scan_for_run(scan_id)

    def always_401(request: httpx.Request) -> httpx.Response:
        # Never accepts the credentialed request → success_contains never matches.
        return httpx.Response(
            401, headers={"WWW-Authenticate": _CHALLENGE, "content-type": "text/html"},
            text="nope",
        )

    async def go() -> None:
        with respx.mock:
            respx.route(host="app.example.com").mock(side_effect=always_401)
            await apimain.state.run_scan(record)

    asyncio.run(go())
    assert record.status == "failed"
    assert "authentication_failed" in (record.error or "")
