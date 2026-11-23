"""A plain form login whose answer redirects out of scope was judged on the bare
302 (status < 400, no login form in an empty body) and reported "logged in": the
scan then ran signed out while saying it was authenticated. The landing page was
never seen, so that is a failed login, and the message names the origin."""

from __future__ import annotations

import httpx
import respx

from scanner.http_engine import FormLoginAuthenticator, FormLoginConfig, GuardedHttpEngine
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule
from scanner.scope.blocked import origins_to_offer

SEED = "https://app.example.com/"
FORM = ('<form method="post" action="/login"><input name="user">'
        '<input type="password" name="password"><button>Go</button></form>')


async def _login(redirect_to: str, **cfg):  # type: ignore[no-untyped-def]
    respx.get(SEED + "login").mock(return_value=httpx.Response(200, text=FORM))
    respx.post(SEED + "login").mock(return_value=httpx.Response(
        302, headers={"location": redirect_to, "set-cookie": "sid=1; Path=/"}))
    scope = ScopeManager(ScopeConfig(rules=(
        ScopeRule(host="app.example.com"),
        ScopeRule(host="sso.example.com", ports=frozenset({443})),
    )), audit=AuditLog())
    scope.authorize("app.example.com", authorized_by="t")
    async with GuardedHttpEngine(scope) as engine:
        return await FormLoginAuthenticator(FormLoginConfig(
            login_url=SEED + "login", username="u", password="p",
            username_field="user", password_field="password", **cfg,
        )).authenticate(engine)


@respx.mock
async def test_a_redirect_out_of_scope_is_not_a_login() -> None:
    result = await _login("https://sso.example.com/authorize?state=abc")
    assert not result.success
    assert result.detail.startswith(
        "signing in went on to https://sso.example.com, which was blocked by scope: ")
    # Origins only: the redirect's query can carry a state or a code.
    assert "state=abc" not in result.detail
    assert origins_to_offer(SEED, f"authentication_failed: {result.detail}", []) == [
        "https://sso.example.com"]


@respx.mock
async def test_a_redirect_inside_scope_still_lands_and_signs_in() -> None:
    respx.get(SEED + "home").mock(return_value=httpx.Response(200, text="<p>Welcome</p>"))
    result = await _login("/home")
    assert result.success, result.detail


@respx.mock
async def test_a_saved_session_whose_check_page_redirects_away_is_not_reused() -> None:
    respx.get(SEED + "account").mock(return_value=httpx.Response(
        302, headers={"location": "https://sso.example.com/login"}))
    scope = ScopeManager(ScopeConfig(rules=(ScopeRule(host="app.example.com"),)),
                         audit=AuditLog())
    scope.authorize("app.example.com", authorized_by="t")
    async with GuardedHttpEngine(scope) as engine:
        result = await FormLoginAuthenticator(FormLoginConfig(
            login_url=SEED + "login", username="u", password="p",
            username_field="user", password_field="password",
            session_cookie="sid=old", verify_url=SEED + "account",
        )).authenticate(engine)
    assert not result.success and "session may have expired" in result.detail
