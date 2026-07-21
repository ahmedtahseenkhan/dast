"""The guarded HTTP engine must never put an out-of-scope request on the wire.

These tests assert not just that an exception is raised, but that the mocked
transport was *never called* for a blocked target — i.e. no bytes left the engine.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from scanner.http_engine import GuardedHttpEngine
from scanner.scope import OutOfScopeError, ScopeManager, UnauthorizedTargetError


@respx.mock
async def test_out_of_scope_request_never_sent(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    route = respx.get("https://evil.com/").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(manager) as engine:
        with pytest.raises(OutOfScopeError):
            await engine.get("https://evil.com/")
    assert route.called is False  # the guarantee: nothing was sent


@respx.mock
async def test_unauthorized_but_in_scope_request_never_sent(manager: ScopeManager) -> None:
    # In scope, but not authorized → still must not touch the wire.
    route = respx.get("https://app.example.com/").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(manager) as engine:
        with pytest.raises(UnauthorizedTargetError):
            await engine.get("https://app.example.com/")
    assert route.called is False


@respx.mock
async def test_authorized_in_scope_request_is_sent(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    route = respx.get("https://app.example.com/search").mock(
        return_value=httpx.Response(200, text="ok")
    )
    async with GuardedHttpEngine(manager) as engine:
        resp = await engine.get("https://app.example.com/search")
    assert resp.status_code == 200
    assert route.called is True


@respx.mock
async def test_redirect_to_out_of_scope_is_blocked_at_the_wire(manager: ScopeManager) -> None:
    """Even a redirect the library would follow is gated by the request event hook."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get("https://app.example.com/go").mock(
        return_value=httpx.Response(302, headers={"Location": "https://evil.com/"})
    )
    evil = respx.get("https://evil.com/").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(manager, follow_redirects=True) as engine:
        with pytest.raises(OutOfScopeError):
            await engine.get("https://app.example.com/go")
    assert evil.called is False  # redirect target was refused before sending


@respx.mock
async def test_custom_default_headers_are_sent(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    route = respx.get("https://app.example.com/").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(manager, headers={"User-Agent": "DAST/0.1"}) as engine:
        await engine.get("https://app.example.com/")
    assert route.calls.last.request.headers["user-agent"] == "DAST/0.1"


@respx.mock
async def test_session_cookie_persists_across_requests(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get("https://app.example.com/set").mock(
        return_value=httpx.Response(200, headers={"set-cookie": "sid=xyz; Path=/"})
    )
    second = respx.get("https://app.example.com/next").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(manager) as engine:
        await engine.get("https://app.example.com/set")
        await engine.get("https://app.example.com/next")
    assert "sid=xyz" in second.calls.last.request.headers.get("cookie", "")
