"""Why a scan lost its session, and the ways it was made to (shaheenom.com, 2026-11-22).

Two scans of the owner's sites ended with "the authenticated session was lost … (a
token expired, or re-authentication failed)". Neither had either:

* shaheenom.com (Laravel): the layout's sign-out form, ``POST /logout`` with a hidden
  ``_token``, was an attack input carrying the page's real token, so the first
  baseline probe of it signed the scan out. The crawler never followed the link; the
  form's inputs went in anyway.
* analytics.shaheenom.com: signed out three times in two hours, every re-login worked,
  and the fourth sign-out was not even tried — a lifetime cap of three — so the rest
  of the scan tested the app signed out. An endpoint that refuses a session no matter
  what (an API that wants a token) cost a re-login on each probe the same way.

And the warning named neither cause nor where the sign-outs were seen.
"""

from __future__ import annotations

import httpx
import respx

from api.state import AppState, drop_session_ending
from detection.api_coverage import NOT_BASELINED
from detection.api_coverage import measure as measure_api_coverage
from scanner.crawler import CrawlConfig, Crawler
from scanner.http_engine import GuardedHttpEngine
from scanner.http_engine.session import SessionKeeper
from scanner.importers import Operation
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeConfig, ScopeManager, ScopeRule
from scanner.session_ending import ends_session
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

SITE = "https://app.example.com"


# ------------------------------------------------------------- a sign-out is never probed
def test_sign_out_urls_across_frameworks() -> None:
    for url in (f"{SITE}/logout", f"{SITE}/users/sign_out", f"{SITE}/index.php?action=logout",
                f"{SITE}/account/log-off", f"{SITE}/auth/signout"):
        assert ends_session(url), url
    for url in (f"{SITE}/login", f"{SITE}/settings/sessions", f"{SITE}/blog/out-of-office"):
        assert not ends_session(url), url


#: shaheenom.com's layout: a Laravel sign-out form on every page, beside a real form.
_LAYOUT = """
<html><body>
  <nav><form method="POST" action="/logout">
    <input type="hidden" name="_token" value="Qk3xV9pL2mN8rT4wY6zA1bC5dE7fG0hJ">
    <button type="submit">Log out</button></form></nav>
  <form method="GET" action="/invoices"><input name="customer"></form>
</body></html>
"""


@respx.mock
async def test_the_sign_out_form_is_not_an_input() -> None:
    # Its own scope with no /logout exclusion, as shaheenom.com's scan had: the session-
    # ending rule alone must keep the form out.
    manager = ScopeManager(ScopeConfig(rules=(
        ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com").mock(return_value=httpx.Response(
        200, text=_LAYOUT, headers={"content-type": "text/html"}))
    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=1, max_pages=5)).crawl(SITE + "/")
    assert not any("logout" in i.url for i in result.inputs)
    assert any(i.name == "customer" for i in result.inputs)  # the real form still is


def test_sign_out_inputs_and_endpoints_are_dropped_before_the_active_pass() -> None:
    # The gate every source passes through: a form, a script-mined endpoint, an API spec.
    def inp(url: str, method: str = "POST") -> InjectableInput:
        return InjectableInput(url=url, method=method, location=InputLocation.BODY,
                               name="_token", example_value="real-token")
    inputs = [inp(f"{SITE}/logout"), inp(f"{SITE}/users/sign_out", "DELETE"),
              inp(f"{SITE}/invoices", "GET")]
    kept, endpoints, skipped = drop_session_ending(
        inputs, [f"{SITE}/invoices", f"{SITE}/logout?next=/"])
    assert [i.url for i in kept] == [f"{SITE}/invoices"]
    assert endpoints == [f"{SITE}/invoices"]
    assert skipped == ["POST /logout", "DELETE /users/sign_out"]


async def test_an_api_spec_logout_is_not_baselined() -> None:
    # A GET is "read-only" by method; a GET /logout still ends the session.
    sent: list[str] = []

    class _Api:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            sent.append(probe.url)
            return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, "{}", 1.0))

    ops = [Operation(method="GET", path="/api/logout", url=f"{SITE}/api/logout"),
           Operation(method="GET", path="/api/me", url=f"{SITE}/api/me")]
    coverage = await measure_api_coverage(ops, _Api())
    assert sent == [f"{SITE}/api/me"]
    assert {e.path: e.status for e in coverage.endpoints}["/api/logout"] == NOT_BASELINED


# ----------------------------------------------------------------- the session keeper
def _tx(url: str, status: int = 200, location: str | None = None) -> HttpTransaction:
    headers = {"location": location} if location else {}
    return HttpTransaction("GET", url, status, headers, "page", 1.0)


class _App:
    """A signed-in session that ``/sign-me-out`` ends; ``/api/*`` refuses a cookie
    session always (it wants a token). Re-login restores the session."""

    def __init__(self) -> None:
        self.signed_in = True

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        path = probe.url.split(SITE, 1)[-1]
        if path.startswith("/api/"):
            return ProbeResult(probe, _tx(probe.url, 401))
        if path == "/sign-me-out":
            self.signed_in = False
            return ProbeResult(probe, _tx(probe.url, 302, "/"))
        if not self.signed_in:
            return ProbeResult(probe, _tx(probe.url, 302, "/login"))
        return ProbeResult(probe, _tx(probe.url))


class _Relogin:
    login_path = "/login"

    def __init__(self, app: _App, works: bool = True) -> None:
        self._app, self._works, self.logins = app, works, 0

    async def reauthenticate(self, engine) -> bool:  # type: ignore[no-untyped-def]
        self.logins += 1
        self._app.signed_in = self._works
        return self._works


async def _probe(keeper: SessionKeeper, path: str, times: int = 1) -> None:
    for _ in range(times):
        await keeper.send(ProbeRequest("GET", SITE + path))


async def test_a_long_scan_signed_out_now_and_then_keeps_its_session() -> None:
    # analytics.shaheenom.com: signed out four times, far apart; every re-login works.
    app = _App()
    keeper = SessionKeeper(app, engine=None, reauthenticator=_Relogin(app))
    for _ in range(4):
        await _probe(keeper, "/page", 600)
        await _probe(keeper, "/sign-me-out")
    await _probe(keeper, "/page", 10)
    assert not keeper.session_lost
    assert keeper.renewals["after_sign_out"] == 4
    assert app.signed_in


async def test_an_endpoint_that_refuses_any_session_costs_one_login_not_the_scan() -> None:
    app = _App()
    relogin = _Relogin(app)
    keeper = SessionKeeper(app, engine=None, reauthenticator=relogin)
    await _probe(keeper, "/api/orders", 20)
    await _probe(keeper, "/api/users", 20)
    await _probe(keeper, "/page", 5)
    assert not keeper.session_lost
    assert relogin.logins == 2  # one per endpoint, to learn it refuses the session
    assert keeper.refusing_endpoints == {"GET /api/orders": "401", "GET /api/users": "401"}


async def test_a_scan_signed_out_over_and_over_names_the_request_that_does_it() -> None:
    app = _App()
    keeper = SessionKeeper(app, engine=None, reauthenticator=_Relogin(app))
    for _ in range(5):
        await _probe(keeper, "/sign-me-out")
        await _probe(keeper, "/page")
    assert keeper.session_lost
    assert keeper.lost_reason == "signed_out_repeatedly"
    first = keeper.sign_outs[0]
    assert first == {"noticed_on": "GET /page", "answer": "302 → /login",
                     "after": "GET /sign-me-out"}


async def test_a_failed_re_login_says_so() -> None:
    app = _App()
    keeper = SessionKeeper(app, engine=None, reauthenticator=_Relogin(app, works=False))
    await _probe(keeper, "/sign-me-out")
    await _probe(keeper, "/page")
    assert keeper.session_lost and keeper.lost_reason == "relogin_failed"


# ------------------------------------------------------------------------ the warning
def test_the_warning_says_how_the_session_was_lost_and_where() -> None:
    state = AppState(audit_path=None)
    record = state.create_scan(SITE + "/", active=True)
    record.session_lost = True
    record.session_lost_reason = "signed_out_repeatedly"
    record.session_sign_outs = [{"noticed_on": "GET /page", "answer": "302 → /login",
                                 "after": "POST /logout"}]
    (warning,) = [w for w in state.coverage_warnings(record) if "signed out again" in w]
    assert "re-authentication failed" not in warning
    assert "GET /page answered 302 → /login (the request before it: POST /logout)" in warning

    record.session_lost = False
    record.session_refusing_endpoints = {"GET /api/orders": "401"}
    record.session_ending_skipped = ["POST /logout"]
    warnings = state.coverage_warnings(record)
    assert any("GET /api/orders (401)" in w and "API token" in w for w in warnings)
    assert any("sign-out URLs were not tested (POST /logout)" in w for w in warnings)


# ------------------------------------- a probe's own cookie does not replace the session
@respx.mock
async def test_a_probe_with_its_own_cookie_leaves_the_scan_signed_in() -> None:
    """Laravel answers an unreadable laravel-session with a fresh, anonymous one. The
    client stored it in the scan's jar over the signed-in cookie, so the next ordinary
    request was signed out — three times in one scan of a clean Laravel app (precision
    suite, 2026-11-22), and the likeliest cause of shaheenom.com's sign-outs."""
    from scanner.executor import Executor

    manager = ScopeManager(ScopeConfig(rules=(
        ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    manager.authorize("app.example.com", authorized_by="tester@corp")

    def app(request: httpx.Request) -> httpx.Response:
        signed_in = "laravel-session=alice" in request.headers.get("cookie", "")
        if signed_in:
            return httpx.Response(200, text="orders")
        return httpx.Response(302, headers={"location": "/login",
                                            "set-cookie": "laravel-session=anon; Path=/"})

    respx.get(host="app.example.com").mock(side_effect=app)
    async with GuardedHttpEngine(manager) as engine:
        engine.set_default_cookie("laravel-session", "alice", "app.example.com")
        executor = Executor(engine)
        probe = ProbeRequest("GET", f"{SITE}/orders", cookies={"laravel-session": "x' OR '1"})
        assert (await executor.send(probe)).transaction.status_code == 302
        forged = ProbeRequest("GET", f"{SITE}/orders", headers={"Cookie": "laravel-session=y"})
        await executor.send(forged)
        after = await executor.send(ProbeRequest("GET", f"{SITE}/orders"))
    assert after.transaction.status_code == 200


def test_a_sign_out_that_deletes_the_session_resource_is_never_probed() -> None:
    """Rails 8's authentication generator signs out with `button_to "Sign out",
    session_path, method: :delete`: a POST to /session carrying _method=delete and the
    page's authenticity token, with no sign-out word in the URL. It was probed as an
    ordinary form and signed a clean Rails app's scan out four times (precision suite,
    2026-11-22). The sign-in form posts to the same /session and stays testable."""
    from scanner.session_ending import input_ends_session

    def form(name: str, siblings: dict, url: str = f"{SITE}/session",
             method: str = "POST") -> InjectableInput:
        return InjectableInput(url=url, method=method, location=InputLocation.BODY,
                               name=name, example_value="x", siblings=siblings)

    sign_out = form("authenticity_token", {"_method": "delete"})
    sign_in = form("email_address", {"password": "p", "authenticity_token": "t"})
    api_out = form("token", {}, url=f"{SITE}/api/auth/session", method="DELETE")
    delete_order = form("authenticity_token", {"_method": "delete"}, url=f"{SITE}/orders/3")
    assert input_ends_session(sign_out) and input_ends_session(api_out)
    assert not input_ends_session(sign_in) and not input_ends_session(delete_order)
    kept, _, skipped = drop_session_ending([sign_out, sign_in], [])
    assert kept == [sign_in] and skipped == ["POST /session"]


# ------------------------------------------- a bearer token that outlives sign-out
def _token_api(revokes: bool):  # type: ignore[no-untyped-def]
    """A JSON API: POST /login returns a JWT; /api/me needs it; POST /api/auth/logout
    signs out — revoking the token only when ``revokes``."""
    import base64
    import json as _json
    import time as _time

    claims = base64.urlsafe_b64encode(_json.dumps(
        {"sub": "alice", "exp": int(_time.time()) + 1800}).encode()).rstrip(b"=").decode()
    token = f"eyJhbGciOiJIUzI1NiJ9.{claims}.c2ln"
    revoked: set[str] = set()

    def app(request: httpx.Request) -> httpx.Response:
        bearer = request.headers.get("authorization", "").removeprefix("Bearer ")
        if request.url.path == "/login":
            if request.method == "GET":
                return httpx.Response(200, text="<form method=post><input name=email>"
                                      "<input type=password name=password></form>",
                                      headers={"content-type": "text/html"})
            return httpx.Response(200, json={"access_token": token, "token_type": "bearer"})
        if request.url.path == "/api/auth/logout" and request.method == "POST":
            if revokes:
                revoked.add(bearer)
            return httpx.Response(204)
        if request.url.path == "/api/me":
            if bearer == token and bearer not in revoked:
                return httpx.Response(200, json={"email": "alice@example.com", "role": "author",
                                                 "contracts": 12})
            return httpx.Response(401, json={"detail": "Not authenticated"})
        return httpx.Response(404, json={"detail": "Not Found"})

    return app


@respx.mock
async def test_a_bearer_token_that_outlives_sign_out_is_reported() -> None:
    """A contracts API kept honouring its access token for 30 minutes after logout;
    the logout check only knew cookie sessions and tested nothing (owner review,
    2026-11-23)."""
    from api.state import AppState
    from scanner.http_engine import FormLoginConfig

    for revokes in (False, True):
        respx.routes.clear()
        respx.route(host="app.example.com").mock(side_effect=_token_api(revokes))
        state = AppState(audit_path=None)
        state.set_scope_config(ScopeConfig(rules=(
            ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
        state.authorize("app.example.com", authorized_by="tester@corp")
        record = state.create_scan(f"{SITE}/", login=FormLoginConfig(
            login_url=f"{SITE}/login", username="alice@example.com", password="pw",
            username_field="email", password_field="password",
            verify_url=f"{SITE}/api/me"))
        finding = await state._logout_invalidation_finding(record)
        if revokes:
            assert finding is None
        else:
            assert finding is not None
            assert finding.title == "Access token remains valid after logout"
            assert finding.evidence["logout"] == f"POST {SITE}/api/auth/logout"
            assert 25 <= finding.evidence["token_seconds_left"] // 60 <= 30
