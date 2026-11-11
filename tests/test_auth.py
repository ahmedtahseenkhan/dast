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


# AltoroMutual (demo.testfire.net) in miniature: the boxes are labelled
# "Username:"/"Password:" but named uid/passw, and /login.jsp posts to /doLogin.
_ALTORO_LOGIN = (
    '<form action="doLogin" method="post" name="login">'
    "<td>Username:</td><td><input type='text' id='uid' name='uid' value=''></td>"
    "<td>Password:</td><td><input type='password' id='passw' name='passw'></td>"
    "<input type='submit' name='btnSubmit' value='Login'></form>"
)


@respx.mock
async def test_login_uses_the_forms_own_field_names_and_action(manager: ScopeManager) -> None:
    """A user who types the visible labels as field names must still get logged in:
    the names and the POST target come off the page, not off the form in our UI."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(
        200, text=_ALTORO_LOGIN, headers={"content-type": "text/html"}))
    handler = respx.post(host="app.example.com", path="/doLogin").mock(
        return_value=httpx.Response(200, text="<h1>Hello alice</h1>",
                                    headers={"content-type": "text/html"}))

    async with GuardedHttpEngine(manager) as engine:
        res = await FormLoginAuthenticator(
            _cfg(username_field="Username", password_field="password")
        ).authenticate(engine)
        assert res.success is True, res.detail

    body = handler.calls.last.request.content.decode()
    assert "uid=alice" in body and "passw=s3cret" in body
    assert "btnSubmit=Login" in body          # submit button carried over
    assert "Username=alice" not in body        # the label is not a field


@respx.mock
async def test_failed_login_reports_what_it_submitted(manager: ScopeManager) -> None:
    """A bare "login failed" is the hardest thing in the product to debug — the
    detail must name the fields and the URL that were actually used."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(
        200, text=_ALTORO_LOGIN, headers={"content-type": "text/html"}))
    respx.post(host="app.example.com", path="/doLogin").mock(
        return_value=httpx.Response(200, text=_ALTORO_LOGIN,
                                    headers={"content-type": "text/html"}))

    async with GuardedHttpEngine(manager) as engine:
        res = await FormLoginAuthenticator(_cfg(password="wrong")).authenticate(engine)

    assert res.success is False
    assert "uid/passw" in res.detail
    assert "https://app.example.com/doLogin" in res.detail


@respx.mock
async def test_login_falls_back_to_configured_fields_without_a_form(
    manager: ScopeManager,
) -> None:
    """A JS-rendered login page has no <form> to read — the configured names and the
    login URL itself still have to be used."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(
        200, text="<div id='app'></div>", headers={"content-type": "text/html"}))
    handler = respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(200, text="ok", headers={"content-type": "text/html"}))

    async with GuardedHttpEngine(manager) as engine:
        res = await FormLoginAuthenticator(_cfg(success_contains="ok")).authenticate(engine)
        assert res.success is True

    body = handler.calls.last.request.content.decode()
    assert "username=alice" in body and "password=s3cret" in body


@respx.mock
async def test_a_search_box_is_not_mistaken_for_a_login_form(manager: ScopeManager) -> None:
    """Only a form with a password box is a login form — a page whose sole form is a
    site search must not redirect the login POST to /search."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(
        200, headers={"content-type": "text/html"},
        text='<form action="/search"><input type="text" name="query"></form>'))
    handler = respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(200, text="ok", headers={"content-type": "text/html"}))

    async with GuardedHttpEngine(manager) as engine:
        res = await FormLoginAuthenticator(_cfg(success_contains="ok")).authenticate(engine)
        assert res.success is True

    body = handler.calls.last.request.content.decode()
    assert "username=alice" in body and "query=alice" not in body


# ------------------------------------------------------ token in the login response
@respx.mock
async def test_form_login_carries_a_token_the_json_response_hands_back(
    manager: ScopeManager,
) -> None:
    """A JSON API's login sets no cookie; the token is in the body. Until this the
    authenticator judged that 200 "logged in", dropped the token and crawled the app
    as a stranger while the scan reported itself authenticated."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(200))
    respx.post(host="app.example.com", path="/login").mock(return_value=httpx.Response(
        200, json={"access_token": "eyJ.T", "token_type": "bearer"},
    ))
    account = respx.get(host="app.example.com", path="/account").mock(
        return_value=httpx.Response(
            200, text="<h1>Account</h1>", headers={"content-type": "text/html"}
        ))

    async with GuardedHttpEngine(manager) as engine:
        result = await FormLoginAuthenticator(
            _cfg(verify_url="https://app.example.com/account")
        ).authenticate(engine)
        await engine.get("https://app.example.com/account")  # a later probe
    assert result.success is True and "Authorization" in result.detail
    assert account.calls.last.request.headers["authorization"] == "Bearer eyJ.T"


@respx.mock
async def test_form_login_fails_plainly_when_json_gives_neither_cookie_nor_token(
    manager: ScopeManager,
) -> None:
    """No cookie before or after, no token field we know, a JSON reply: there is no
    credential at all to carry, so calling it a login would scan unauthenticated."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/login").mock(return_value=httpx.Response(200))
    respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(200, json={"ok": True, "session": {"id": 7}}))

    async with GuardedHttpEngine(manager) as engine:
        result = await FormLoginAuthenticator(_cfg()).authenticate(engine)
    assert result.success is False
    assert "Dynamic" in result.detail and "no session cookie" in result.detail
