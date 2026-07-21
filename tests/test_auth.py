"""Authenticated scanning: form login captures the session cookie for reuse."""

from __future__ import annotations

import httpx
import respx

from scanner.http_engine import FormLoginAuthenticator, FormLoginConfig, GuardedHttpEngine
from scanner.scope import ScopeManager


def _cfg(**over: object) -> FormLoginConfig:
    base = dict(
        login_url="https://app.example.com/login",
        username_field="username",
        password_field="password",
        username="alice",
        password="s3cret",
    )
    base.update(over)
    return FormLoginConfig(**base)  # type: ignore[arg-type]


@respx.mock
async def test_form_login_captures_session_cookie(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(200))
    login = respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(
            200,
            text="Welcome alice",
            headers={"content-type": "text/html", "set-cookie": "session=abc123; Path=/"},
        )
    )

    async with GuardedHttpEngine(manager) as engine:
        result = await FormLoginAuthenticator(
            _cfg(success_contains="Welcome")
        ).authenticate(engine)
        assert result.success is True
        assert "session" in result.cookies_captured

        # The captured cookie is reused automatically on the next request.
        protected = respx.get(host="app.example.com", path="/account").mock(
            return_value=httpx.Response(200, text="ok")
        )
        await engine.get("https://app.example.com/account")

    # Login POST carried the submitted credentials.
    assert login.called
    sent_body = login.calls.last.request.content.decode()
    assert "username=alice" in sent_body and "password=s3cret" in sent_body
    # Protected request carried the session cookie.
    assert "session=abc123" in protected.calls.last.request.headers.get("cookie", "")

    # And the login was audited.
    assert manager.audit.find("session.authenticated")


@respx.mock
async def test_form_login_failure_is_detected(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(200))
    respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(
            200, text="Invalid credentials", headers={"content-type": "text/html"}
        )
    )

    async with GuardedHttpEngine(manager) as engine:
        result = await FormLoginAuthenticator(
            _cfg(failure_contains="Invalid credentials")
        ).authenticate(engine)

    assert result.success is False


@respx.mock
async def test_default_success_without_new_cookie(manager: ScopeManager) -> None:
    """DVWA-style: the session cookie is set on the pre-login GET, so a successful
    login issues NO new cookie. Default detection must still call it a success —
    because the response is the app, not a login form."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(200, headers={"set-cookie": "PHPSESSID=x; Path=/"}))
    respx.post(host="app.example.com", path="/login").mock(  # no new cookie, no login form
        return_value=httpx.Response(200, text="<h1>Dashboard</h1> welcome admin",
                                    headers={"content-type": "text/html"}))

    async with GuardedHttpEngine(manager) as engine:
        result = await FormLoginAuthenticator(_cfg()).authenticate(engine)  # no success_contains
    assert result.success is True


@respx.mock
async def test_default_failure_still_on_login_form(manager: ScopeManager) -> None:
    """A failed login lands back on the login form (a password field) → failure."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(200))
    respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(200, headers={"content-type": "text/html"},
                                    text='<form><input type="password" name="password"></form>'))

    async with GuardedHttpEngine(manager) as engine:
        result = await FormLoginAuthenticator(_cfg()).authenticate(engine)
    assert result.success is False


@respx.mock
async def test_login_auto_submits_full_form(manager: ScopeManager) -> None:
    """With only URL + username + password, the scanner must resubmit the login
    form's own hidden CSRF token and submit button (like DVWA needs) — no need to
    hand-list csrf_field / extra_fields."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(
        200, headers={"content-type": "text/html"},
        text=('<form action="/login" method="post">'
              '<input name="username"><input type="password" name="password">'
              '<input type="hidden" name="user_token" value="TOK123">'
              '<input type="submit" name="Login" value="Login"></form>')))
    login = respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(200, text="<h1>Dashboard</h1>",
                                    headers={"content-type": "text/html"}))

    async with GuardedHttpEngine(manager) as engine:
        res = await FormLoginAuthenticator(_cfg()).authenticate(engine)  # minimal config
        assert res.success is True

    body = login.calls.last.request.content.decode()
    assert "user_token=TOK123" in body   # hidden CSRF token auto-included
    assert "Login=Login" in body          # submit button auto-included
    assert "username=alice" in body and "password=s3cret" in body


@respx.mock
async def test_login_to_unauthorized_host_is_blocked(manager: ScopeManager) -> None:
    # No authorization granted → the login POST must be refused by the gate.
    from scanner.scope import UnauthorizedTargetError

    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(200))
    posted = respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(200)
    )

    async with GuardedHttpEngine(manager) as engine:
        raised = False
        try:
            await FormLoginAuthenticator(_cfg(prefetch=False)).authenticate(engine)
        except UnauthorizedTargetError:
            raised = True
    assert raised
    assert posted.called is False
