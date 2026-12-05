"""Checks that conclude "signed in", "registered" or "served the protected resource"
from a body that an SPA shell, a sign-in page or a JSON 401 also produces.

Each test is a shape that gave a finding before: a page every path gets, a status
that means "no", or a page with no password field because JavaScript draws the form.
"""

from __future__ import annotations

import secrets

import httpx
import pytest
import respx

from api.state import AppState
from detection.checks.api_auth import ApiAuthNotEnforcedCheck
from detection.checks.api_versions import ApiVersionSiblingCheck
from detection.checks.identity_flows import PasswordPolicyCheck, RegistrationWeaknessCheck
from detection.signed_in import signed_in_view, views_differ
from scanner.executor import Executor
from scanner.http_engine import FormLoginConfig, GuardedHttpEngine
from scanner.importers import Operation
from scanner.scope import ScopeConfig, ScopeManager, ScopeRule
from scanner.transport import HttpTransaction

HOST = "app.example.com"
_LOGIN_HTML = (
    "<html><body><form method='post' action='/login'>"
    "<input name='username'><input type='password' name='password'></form></body></html>"
)
_DASH = "<html><body><h1>Your projects</h1><ul><li>Q3 audit</li><li>Vendor review</li>" \
        "</ul><p>Signed in as admin</p></body></html>"


def _shell() -> str:
    """An SPA shell: same markup every time, a fresh nonce per render."""
    return ("<!doctype html><html><head><title>App</title>"
            f"<script nonce='{secrets.token_urlsafe(18)}' src='/static/app-4f2a91.js'></script>"
            "</head><body><div id='root'>Loading…</div></body></html>")


def _tx(status: int, body: str, headers: dict | None = None) -> HttpTransaction:
    return HttpTransaction("GET", f"https://{HOST}/dashboard", status,
                           headers or {"content-type": "text/html"}, body, 1.0)


# ------------------------------------------------------------- the shared judgement
def test_a_401_after_logout_is_signed_out_not_signed_in() -> None:
    before, anon = _tx(200, _DASH), _tx(200, _LOGIN_HTML)
    after = _tx(401, '{"error":"unauthorized"}', {"content-type": "application/json"})
    assert signed_in_view(after, signed_in=before, anonymous=anon) is False


def test_redirect_and_sign_in_page_are_signed_out() -> None:
    before, anon = _tx(200, _DASH), _tx(302, "", {"location": "/login"})
    assert signed_in_view(_tx(302, "", {"location": "/login"}),
                          signed_in=before, anonymous=anon) is False
    assert signed_in_view(_tx(200, _LOGIN_HTML), signed_in=before, anonymous=anon) is False


def test_the_same_shell_for_everyone_says_nothing() -> None:
    before, anon, after = _tx(200, _shell()), _tx(200, _shell()), _tx(200, _shell())
    assert views_differ(before, anon) is False
    assert signed_in_view(after, signed_in=before, anonymous=anon) is None


def test_a_limiter_answering_the_replay_says_nothing() -> None:
    before, anon = _tx(200, _DASH), _tx(200, _LOGIN_HTML)
    assert signed_in_view(_tx(429, "Too Many Requests", {"retry-after": "30"}),
                          signed_in=before, anonymous=anon) is None


def test_a_marker_the_anonymous_page_also_shows_proves_nothing() -> None:
    page = "<html><body>Welcome to Acme</body></html>"
    before, anon = _tx(200, page + "<p>Q3 audit</p>"), _tx(200, page)
    assert views_differ(before, anon, marker="Welcome") is False
    assert signed_in_view(_tx(200, page), signed_in=before, anonymous=anon,
                          marker="Welcome") is None


def test_the_signed_in_page_is_recognised() -> None:
    before, anon = _tx(200, _DASH), _tx(200, _LOGIN_HTML)
    assert signed_in_view(_tx(200, _DASH), signed_in=before, anonymous=anon) is True
    assert signed_in_view(_tx(200, _DASH), signed_in=before, anonymous=anon,
                          marker="Signed in as admin") is True


# -------------------------------------------------------------------- logout probe
def _state() -> AppState:
    st = AppState(audit_path=None)
    st.set_scope_config(ScopeConfig(rules=(ScopeRule(host=HOST, schemes=frozenset({"https"})),)))
    st.authorize(HOST, authorized_by="tester", method="test")
    return st


def _login(**kw) -> FormLoginConfig:  # type: ignore[no-untyped-def]
    return FormLoginConfig(
        login_url=f"https://{HOST}/login", username_field="username",
        password_field="password", username="admin", password="admin",
        verify_url=f"https://{HOST}/dashboard", **kw,
    )


def _mount_login() -> None:
    respx.get(f"https://{HOST}/login").mock(return_value=httpx.Response(200, text=_LOGIN_HTML))
    respx.post(f"https://{HOST}/login").mock(return_value=httpx.Response(
        200, text=_DASH, headers={"set-cookie": "sessionid=S1; Path=/"}))


async def _logout_finding(login: FormLoginConfig):  # type: ignore[no-untyped-def]
    st = _state()
    return await st._logout_invalidation_finding(st.create_scan(f"https://{HOST}/", login=login))


@respx.mock
async def test_logout_on_an_spa_host_is_not_reported() -> None:
    """The shell for every path, /logout included. Nothing logs out and nothing can
    tell signed-in from signed-out, so there is no finding."""
    _mount_login()
    respx.get(url__regex=rf"https://{HOST}/(?!login).*").mock(
        side_effect=lambda r: httpx.Response(200, text=_shell()))
    assert await _logout_finding(_login()) is None


@respx.mock
async def test_logout_with_an_api_verify_url_answering_401_is_not_reported() -> None:
    """Logged out correctly: the API now says 401. No password field in that JSON,
    which the old check read as "still signed in"."""
    _mount_login()
    state = {"out": False}

    def dashboard(request: httpx.Request) -> httpx.Response:
        if state["out"] or "sessionid" not in request.headers.get("cookie", ""):
            return httpx.Response(401, json={"error": "unauthorized"})
        return httpx.Response(200, text=_DASH)

    def logout(_request: httpx.Request) -> httpx.Response:
        state["out"] = True
        return httpx.Response(204)

    respx.get(f"https://{HOST}/dashboard").mock(side_effect=dashboard)
    respx.get(f"https://{HOST}/logout").mock(side_effect=logout)
    respx.get(url__regex=rf"https://{HOST}/.*").mock(return_value=httpx.Response(404))
    assert await _logout_finding(_login()) is None


@respx.mock
async def test_no_logout_endpoint_means_nothing_was_tested() -> None:
    """Every logout path 404s. The session was never logged out, so its surviving is
    not a finding about logout."""
    _mount_login()
    respx.get(f"https://{HOST}/dashboard").mock(side_effect=lambda r: httpx.Response(
        200, text=_DASH if "sessionid" in r.headers.get("cookie", "") else _LOGIN_HTML))
    respx.get(url__regex=rf"https://{HOST}/.*").mock(return_value=httpx.Response(404))
    assert await _logout_finding(_login()) is None


@respx.mock
async def test_a_session_that_survives_logout_is_still_reported() -> None:
    _mount_login()
    respx.get(f"https://{HOST}/dashboard").mock(side_effect=lambda r: httpx.Response(
        200, text=_DASH if "sessionid" in r.headers.get("cookie", "") else _LOGIN_HTML))
    respx.get(f"https://{HOST}/logout").mock(return_value=httpx.Response(200, text="bye"))
    respx.get(url__regex=rf"https://{HOST}/.*").mock(return_value=httpx.Response(404))
    finding = await _logout_finding(_login())
    assert finding is not None and finding.check_id == "logout-not-invalidated"
    assert finding.evidence["logout_url"].endswith("/logout")
    assert finding.transaction is not None and "Your projects" in finding.transaction.text


# ------------------------------------------------------------------- registration
_REGISTER_FORM = (
    "<html><body><h1>Welcome to Acme</h1><form method='post' action='/register'>"
    "<input type='text' name='username'><input type='email' name='email'>"
    "<input type='password' name='password'><button>Sign up</button></form></body></html>"
)


def _mount_registration(post: httpx.Response, *, other: httpx.Response | None = None) -> None:
    def app(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return post
        if request.url.path == "/register":
            return httpx.Response(200, text=_REGISTER_FORM, headers={"content-type": "text/html"})
        return other or httpx.Response(404, text="Not Found")

    respx.route(host=HOST).mock(side_effect=app)


async def _no_wait(_seconds: float) -> None:
    return None


async def _registration_findings(manager: ScopeManager) -> list:
    manager.authorize(HOST, authorized_by="tester@corp")
    async with GuardedHttpEngine(manager) as engine:
        engine._sleep = _no_wait  # the limiter case would otherwise wait out Retry-After
        prober = Executor(engine)
        return [
            *await RegistrationWeaknessCheck().scan(f"https://{HOST}/", [], prober),
            *await PasswordPolicyCheck().scan(f"https://{HOST}/", [], prober),
        ]


@pytest.mark.parametrize("post", [
    # The POST lands on the SPA shell: no password field, no error words.
    httpx.Response(200, text="<!doctype html><div id='root'></div>" + "x" * 200,
                   headers={"content-type": "text/html"}),
    # Back to the form with an error flag.
    httpx.Response(302, headers={"location": "/register?error=password_weak"}),
    # Back to the form, the message in a flash cookie.
    httpx.Response(303, headers={"location": "/register"}),
    # A generic page that carries only what the sign-up page already said.
    httpx.Response(200, text="<html><body><h1>Welcome to Acme</h1><p>Hi.</p></body></html>",
                   headers={"content-type": "text/html"}),
    # A limiter refusing the sign-up.
    httpx.Response(429, text="slow down", headers={"retry-after": "5"}),
    # A JSON envelope with no success statement.
    httpx.Response(200, json={"status": "pending", "next": "captcha"}),
], ids=["spa-shell", "redirect-error", "redirect-to-form", "page-welcome", "throttled",
        "json-envelope"])
async def test_a_rejected_or_unknown_sign_up_is_not_reported(
    manager: ScopeManager, post: httpx.Response,
) -> None:
    with respx.mock:
        _mount_registration(post)
        assert await _registration_findings(manager) == []


async def test_a_sign_up_that_landed_on_the_catch_all_is_not_reported(
    manager: ScopeManager,
) -> None:
    shell = "<!doctype html><html><body>Welcome! <div id=root></div></body></html>"
    with respx.mock:
        _mount_registration(
            httpx.Response(200, text=shell, headers={"content-type": "text/html"}),
            other=httpx.Response(200, text=shell, headers={"content-type": "text/html"}),
        )
        assert await _registration_findings(manager) == []


@pytest.mark.parametrize("post", [
    httpx.Response(302, headers={"location": "/welcome"}),
    httpx.Response(200, text="<html><body><p>Account created. Check your inbox.</p></body></html>",
                   headers={"content-type": "text/html"}),
], ids=["redirect-away", "says-created"])
async def test_an_accepted_weak_password_is_still_reported(
    manager: ScopeManager, post: httpx.Response,
) -> None:
    with respx.mock:
        _mount_registration(post)
        found = {f.check_id for f in await _registration_findings(manager)}
    assert found == {"registration-weaknesses", "weak-password-policy"}


# --------------------------------------------------------------- api auth enforced
_PROTECTED = Operation(method="GET", path="/api/orders",
                       url="https://api.example.com/api/orders", auth=("bearerAuth",))
_ORDERS = '{"orders":[{"id":1,"customer":"alice","total":"119.00","card":"4111"}]}'


async def _api_auth(manager: ScopeManager, respond) -> list:  # type: ignore[no-untyped-def]
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.route(host="api.example.com").mock(side_effect=respond)
    async with GuardedHttpEngine(manager) as anon, GuardedHttpEngine(manager) as engine:
        engine.set_default_header("Authorization", "Bearer real-token")
        check = ApiAuthNotEnforcedCheck([_PROTECTED], Executor(anon))
        return await check.run([], [], Executor(engine))


def _authed(request: httpx.Request) -> bool:
    return "authorization" in request.headers


@respx.mock
async def test_anonymous_spa_shell_is_not_the_resource(manager: ScopeManager) -> None:
    """The host serves its shell to every path the API gateway does not claim; the
    client then calls the API and gets a 401. The shell is not the orders."""
    def respond(request: httpx.Request) -> httpx.Response:
        if _authed(request):
            return httpx.Response(200, text=_ORDERS, headers={"content-type": "application/json"})
        return httpx.Response(200, text=_shell(), headers={"content-type": "text/html"})
    assert await _api_auth(manager, respond) == []


@respx.mock
async def test_anonymous_sign_in_page_is_authentication_working(manager: ScopeManager) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if _authed(request):
            return httpx.Response(200, text=_ORDERS, headers={"content-type": "application/json"})
        if request.url.path == "/api/orders":
            return httpx.Response(200, text=_LOGIN_HTML, headers={"content-type": "text/html"})
        return httpx.Response(404)
    assert await _api_auth(manager, respond) == []


@respx.mock
async def test_html_to_the_anonymous_caller_where_the_api_answers_json(
    manager: ScopeManager,
) -> None:
    """Not the shell, not a login form: a "please sign in" landing page drawn by
    JavaScript. The credentialed caller gets JSON, so this is a different document."""
    page = ("<html><body><div id=app data-route='/api/orders'></div>"
            "<script>location='/sso/start'</script></body></html>")

    def respond(request: httpx.Request) -> httpx.Response:
        if _authed(request):
            return httpx.Response(200, text=_ORDERS, headers={"content-type": "application/json"})
        if request.url.path == "/api/orders":
            return httpx.Response(200, text=page, headers={"content-type": "text/html"})
        return httpx.Response(404)
    assert await _api_auth(manager, respond) == []


@respx.mock
async def test_unprotected_orders_are_still_reported_without_a_fake_replay_proof(
    manager: ScopeManager,
) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/orders":
            return httpx.Response(200, text=_ORDERS, headers={"content-type": "application/json"})
        return httpx.Response(404)
    findings = await _api_auth(manager, respond)
    assert [f.check_id for f in findings] == ["api-auth-not-enforced"]
    # A replay goes through the credentialed prober; "200" in the body proves nothing.
    assert "verification_proof" not in findings[0].evidence


# ------------------------------------------------------------- api version sibling
@respx.mock
async def test_a_shell_with_a_per_request_nonce_is_not_another_version(
    manager: ScopeManager,
) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com").mock(side_effect=lambda r: httpx.Response(
        200, text=_shell(), headers={"content-type": "text/html"}))
    async with GuardedHttpEngine(manager) as engine:
        assert await ApiVersionSiblingCheck().scan(
            "https://api.example.com/api/v2", [], Executor(engine)) == []


# ------------------------------------------------- a check page that redirects
def _redirect(to: str) -> HttpTransaction:
    return HttpTransaction("GET", f"https://{HOST}/dashboard", 307, {"location": to}, "", 1.0)


def test_a_dashboard_that_sends_a_signed_in_visitor_on_is_told_apart_by_where() -> None:
    """/dashboard sends a signed-in visitor to /clients and a signed-out one to /login:
    two empty redirects, told apart only by where they go. Read as "the same", the sign-in
    check warned the scan could not notice a sign-out, and the logout check never ran."""
    signed, anon = _redirect("/clients"), _redirect("/login?callbackUrl=%2Fdashboard")
    assert views_differ(signed, anon)
    assert not views_differ(signed, _redirect("/clients?x=1"))  # the same place
    login_page = HttpTransaction("GET", f"https://{HOST}/dashboard", 200, {}, _LOGIN_HTML, 1.0)
    assert views_differ(signed, login_page)
    # A replayed session still sent to /clients is signed in, not "a redirect, so out".
    assert signed_in_view(_redirect("/clients"), signed_in=signed, anonymous=anon) is True
    assert signed_in_view(_redirect("/login"), signed_in=signed, anonymous=anon) is False
    refused = HttpTransaction("GET", f"https://{HOST}/dashboard", 401, {}, "", 1.0)
    assert signed_in_view(refused, signed_in=signed, anonymous=anon) is False
    assert signed_in_view(_redirect("/elsewhere"), signed_in=signed, anonymous=anon) is None
