"""Session-cookie authentication (for OTP/2FA/SSO sites) and the cookie-mode guards."""

from __future__ import annotations

import httpx
import respx

from api.state import AppState, ScanRecord
from scanner.http_engine import FormLoginAuthenticator, FormLoginConfig, GuardedHttpEngine
from scanner.scope import ScopeConfig, ScopeManager, ScopeRule


def _manager() -> ScopeManager:
    mgr = ScopeManager(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    mgr.authorize("app.example.com", authorized_by="t")
    return mgr


@respx.mock
async def test_session_cookie_mode_reuses_the_session() -> None:
    # The verify page shows "Dashboard" only when the session cookie is present.
    def handler(request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie", "")
        body = "Welcome — Dashboard" if "sess=abc123" in cookie else "Please log in"
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    respx.route(host="app.example.com").mock(side_effect=handler)
    cfg = FormLoginConfig(
        login_url="", username_field="", password_field="", username="", password="",
        session_cookie="sess=abc123; other=1",
        verify_url="https://app.example.com/dashboard", success_contains="Dashboard",
    )
    async with GuardedHttpEngine(_manager()) as engine:
        result = await FormLoginAuthenticator(cfg).authenticate(engine)

    assert result.success is True
    assert "sess" in result.cookies_captured
    # the cookie is now on the engine's jar and will ride on every scan request
    assert any(c.name == "sess" for c in engine.cookies.jar)


@respx.mock
async def test_session_cookie_mode_detects_expired_cookie() -> None:
    respx.route(host="app.example.com").mock(
        return_value=httpx.Response(
            200, text="Please log in", headers={"content-type": "text/html"}
        )
    )
    cfg = FormLoginConfig(
        login_url="", username_field="", password_field="", username="", password="",
        session_cookie="sess=stale",
        verify_url="https://app.example.com/dashboard", success_contains="Dashboard",
    )
    async with GuardedHttpEngine(_manager()) as engine:
        result = await FormLoginAuthenticator(cfg).authenticate(engine)
    assert result.success is False  # success text absent → cookie likely expired


async def test_session_fixation_check_skipped_in_cookie_mode() -> None:
    # The session-fixation check needs a login *form*; in cookie mode login_url is
    # empty. It must skip (return None), not fetch "" and abort the scan.
    state = AppState(audit_path=None)
    record = ScanRecord(
        id="s", seed_url="https://app.example.com/", target="app.example.com", active=True,
        login=FormLoginConfig(
            login_url="", username_field="", password_field="", username="", password="",
            session_cookie="sess=abc",
        ),
    )
    assert await state._session_fixation_finding(record) is None
