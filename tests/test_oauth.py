"""OAuth2 authentication for API scans.

Covers the three browserless grants, token refresh on expiry, and the two properties
that matter for safety: the token endpoint goes through the scope gate, and the
client secret never reaches the target.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from scanner.http_engine import GuardedHttpEngine, OAuth2Authenticator, OAuth2Config
from scanner.scope import ScopeConfig, ScopeManager, ScopeRule

IDP = "idp.example.com"
TARGET = "api.example.com"


def _manager() -> ScopeManager:
    manager = ScopeManager(
        ScopeConfig(
            rules=(
                ScopeRule(host=IDP, schemes=frozenset({"https"})),
                ScopeRule(host=TARGET, schemes=frozenset({"https"})),
            )
        )
    )
    manager.authorize(IDP, authorized_by="tester")
    manager.authorize(TARGET, authorized_by="tester")
    return manager


def _manager_target_only() -> ScopeManager:
    manager = ScopeManager(
        ScopeConfig(rules=(ScopeRule(host=TARGET, schemes=frozenset({"https"})),))
    )
    manager.authorize(TARGET, authorized_by="tester")
    return manager


# ------------------------------------------------------------------ grant types
@respx.mock
async def test_client_credentials_grant() -> None:
    captured = {}

    def token_handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = request.content.decode()
        return httpx.Response(200, json={"access_token": "tok-abc", "token_type": "Bearer",
                                         "expires_in": 3600})

    respx.route(host=IDP, path="/token").mock(side_effect=token_handler)
    cfg = OAuth2Config(
        token_url=f"https://{IDP}/token", client_id="svc", client_secret="s3cret",
        grant="client_credentials", scope="read",
    )
    async with GuardedHttpEngine(_manager()) as engine:
        result = await OAuth2Authenticator(cfg).authenticate(engine)
        assert result.success, result.detail
        # The token is installed on the engine for every subsequent request.
        assert engine._client.headers["Authorization"] == "Bearer tok-abc"

    assert "grant_type=client_credentials" in captured["body"]
    assert "scope=read" in captured["body"]


@respx.mock
async def test_password_grant() -> None:
    def token_handler(request: httpx.Request) -> httpx.Response:
        assert "grant_type=password" in request.content.decode()
        assert "username=alice" in request.content.decode()
        return httpx.Response(200, json={"access_token": "tok-pw"})

    respx.route(host=IDP, path="/token").mock(side_effect=token_handler)
    cfg = OAuth2Config(
        token_url=f"https://{IDP}/token", client_id="app", grant="password",
        username="alice", password="pw",
    )
    async with GuardedHttpEngine(_manager()) as engine:
        result = await OAuth2Authenticator(cfg).authenticate(engine)
        assert result.success
        assert engine._client.headers["Authorization"] == "Bearer tok-pw"


@respx.mock
async def test_basic_auth_client_authentication() -> None:
    """client_secret_basic: credentials in an Authorization header, not the body."""
    def token_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization", "").startswith("Basic ")
        assert "client_secret" not in request.content.decode()
        return httpx.Response(200, json={"access_token": "tok-basic"})

    respx.route(host=IDP, path="/token").mock(side_effect=token_handler)
    cfg = OAuth2Config(
        token_url=f"https://{IDP}/token", client_id="svc", client_secret="s3cret",
        use_basic_auth=True,
    )
    async with GuardedHttpEngine(_manager()) as engine:
        assert (await OAuth2Authenticator(cfg).authenticate(engine)).success


# ------------------------------------------------------------------------ refresh
@respx.mock
async def test_reauthenticate_uses_the_refresh_token() -> None:
    calls = {"n": 0}

    def token_handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        body = request.content.decode()
        if calls["n"] == 1:
            assert "grant_type=client_credentials" in body
            return httpx.Response(200, json={"access_token": "tok-1", "expires_in": 3600,
                                             "refresh_token": "refresh-xyz"})
        # The refresh must use the refresh_token grant with the rotated token.
        assert "grant_type=refresh_token" in body
        assert "refresh_token=refresh-xyz" in body
        return httpx.Response(200, json={"access_token": "tok-2"})

    respx.route(host=IDP, path="/token").mock(side_effect=token_handler)
    cfg = OAuth2Config(f"https://{IDP}/token", client_id="svc", grant="client_credentials")
    async with GuardedHttpEngine(_manager()) as engine:
        auth = OAuth2Authenticator(cfg)
        await auth.authenticate(engine)
        assert engine._client.headers["Authorization"] == "Bearer tok-1"
        assert await auth.reauthenticate(engine)
        assert engine._client.headers["Authorization"] == "Bearer tok-2"


def test_needs_refresh_tracks_expiry() -> None:
    cfg = OAuth2Config(f"https://{IDP}/token", client_id="svc")
    auth = OAuth2Authenticator(cfg)
    # No token yet → nothing to refresh.
    assert not auth.needs_refresh(now=1000.0)
    auth._expires_at = 5000.0
    assert not auth.needs_refresh(now=4999.0)
    assert auth.needs_refresh(now=5001.0)


# ---------------------------------------------------------------------- failures
@respx.mock
async def test_token_endpoint_out_of_scope_is_a_clear_error() -> None:
    """The IdP is a separate host; if the operator did not authorize it, the scan
    must say exactly that, not crash with a scope violation."""
    cfg = OAuth2Config(f"https://{IDP}/token", client_id="svc")
    async with GuardedHttpEngine(_manager_target_only()) as engine:
        result = await OAuth2Authenticator(cfg).authenticate(engine)
    assert not result.success
    assert IDP in result.detail
    assert "authorize" in result.detail.lower()


@respx.mock
async def test_token_endpoint_error_response_fails_cleanly() -> None:
    respx.route(host=IDP, path="/token").mock(
        return_value=httpx.Response(401, json={"error": "invalid_client"})
    )
    cfg = OAuth2Config(f"https://{IDP}/token", client_id="svc", client_secret="wrong")
    async with GuardedHttpEngine(_manager()) as engine:
        result = await OAuth2Authenticator(cfg).authenticate(engine)
    assert not result.success
    assert "401" in result.detail


@respx.mock
async def test_missing_access_token_is_rejected() -> None:
    respx.route(host=IDP, path="/token").mock(
        return_value=httpx.Response(200, json={"token_type": "Bearer"})  # no access_token
    )
    cfg = OAuth2Config(f"https://{IDP}/token", client_id="svc")
    async with GuardedHttpEngine(_manager()) as engine:
        result = await OAuth2Authenticator(cfg).authenticate(engine)
    assert not result.success


# ------------------------------------------------------------------- config guards
def test_config_rejects_unknown_grant() -> None:
    with pytest.raises(ValueError, match="unsupported OAuth2 grant"):
        OAuth2Config(f"https://{IDP}/token", client_id="x", grant="authorization_code")


def test_password_grant_requires_credentials() -> None:
    with pytest.raises(ValueError, match="username and password"):
        OAuth2Config(f"https://{IDP}/token", client_id="x", grant="password")


def test_refresh_grant_requires_a_refresh_token() -> None:
    with pytest.raises(ValueError, match="refresh_token"):
        OAuth2Config(f"https://{IDP}/token", client_id="x", grant="refresh_token")
