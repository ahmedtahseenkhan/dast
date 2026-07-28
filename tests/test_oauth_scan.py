"""OAuth2 driving a real scan through AppState, end to end.

Proves the wiring the unit tests can't: that an OAuth-configured scan fetches a token
from the IdP, applies it to the target's requests, and — the safety property that
matters most — never sends the client secret to the target host.
"""

from __future__ import annotations

import httpx
import respx

from api.state import AppState
from scanner.http_engine import OAuth2Config
from scanner.scope import ScopeConfig, ScopeRule

IDP = "idp.example.com"
TARGET = "api.example.com"


def _state_with_scope() -> AppState:
    state = AppState(audit_path=None)
    state.set_scope_config(
        ScopeConfig(
            rules=(
                ScopeRule(host=IDP, schemes=frozenset({"https"})),
                ScopeRule(host=TARGET, schemes=frozenset({"https"})),
            )
        )
    )
    state.authorize(IDP, authorized_by="tester")
    state.authorize(TARGET, authorized_by="tester")
    return state


@respx.mock
async def test_oauth_scan_applies_the_token_and_never_leaks_the_secret() -> None:
    target_auth_seen: list[str] = []
    idp_bodies: list[str] = []

    def token_handler(request: httpx.Request) -> httpx.Response:
        idp_bodies.append(request.content.decode())
        return httpx.Response(200, json={"access_token": "scan-token", "token_type": "Bearer"})

    def target_handler(request: httpx.Request) -> httpx.Response:
        target_auth_seen.append(request.headers.get("authorization", ""))
        return httpx.Response(200, text="<html>ok</html>", headers={"content-type": "text/html"})

    respx.route(host=IDP, path="/token").mock(side_effect=token_handler)
    respx.route(host=TARGET).mock(side_effect=target_handler)

    state = _state_with_scope()
    record = state.create_scan(
        f"https://{TARGET}/",
        active=True,
        oauth=OAuth2Config(
            token_url=f"https://{IDP}/token",
            client_id="svc",
            client_secret="TOP-SECRET-VALUE",
            grant="client_credentials",
        ),
    )
    await state.run_scan(record)

    assert record.status == "completed", record.error
    # The token reached the target on its requests.
    assert any("Bearer scan-token" in a for a in target_auth_seen), target_auth_seen
    # The client secret went to the IdP token endpoint only — never the target.
    assert any("TOP-SECRET-VALUE" in b for b in idp_bodies)
    assert not any("TOP-SECRET-VALUE" in a for a in target_auth_seen)


@respx.mock
async def test_oauth_scan_fails_clearly_when_idp_unauthorized() -> None:
    """The IdP host is in scope-less state: the scan must fail with an actionable
    message, not silently run unauthenticated."""
    respx.route(host=IDP, path="/token").mock(
        return_value=httpx.Response(200, json={"access_token": "x"})
    )
    state = AppState(audit_path=None)
    state.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host=TARGET, schemes=frozenset({"https"})),))
    )
    state.authorize(TARGET, authorized_by="tester")

    record = state.create_scan(
        f"https://{TARGET}/",
        active=True,
        oauth=OAuth2Config(token_url=f"https://{IDP}/token", client_id="svc"),
    )
    await state.run_scan(record)

    assert record.status == "failed"
    assert "authentication_failed" in (record.error or "")
    assert IDP in (record.error or "")
