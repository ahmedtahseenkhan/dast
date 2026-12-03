"""A scan signed in with a token or cookie on a local app keeps that session
(2026-12-03).

Two bugs, one scan of a Next.js admin panel on ``localhost`` with a JWT cookie:

* the browser was handed the cookie under ``localhost.local`` — the cookie jar's
  name for a dotless host — which a browser never sends to ``localhost``, so the
  crawl saw the login page and stopped at one page;
* with no login page configured, the login page's own form (requested by checks
  probing ``/admin/login``) was read as a sign-out, and after three the report said
  the valid token had been lost and the rest was tested signed out.
"""

from __future__ import annotations

import pytest

from scanner.crawler.dynamic import playwright_cookies
from scanner.http_engine import GuardedHttpEngine, host_domain, jar_domain
from scanner.http_engine.session import SessionKeeper
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

_LOGIN_PAGE = ('<form><input name="email"><input type="password" name="password">'
               "<button>Sign in</button></form>")


# ------------------------------------------------------- the cookie, jar → browser
@pytest.mark.parametrize("host", ["localhost", "dvwa", "app.example.com", "printer.local"])
def test_host_domain_undoes_jar_domain(host: str) -> None:
    assert host_domain(jar_domain(host), host) == host


def test_a_real_dot_local_host_is_kept() -> None:
    assert host_domain("printer.local", "printer.local") == "printer.local"
    assert host_domain(".example.com", "app.example.com") == "example.com"


async def test_the_browser_gets_a_localhost_cookie_under_localhost(manager) -> None:  # type: ignore[no-untyped-def]
    async with GuardedHttpEngine(manager) as engine:
        engine.set_default_cookie("jm_session", "TOKEN", domain="localhost")
        (cookie,) = playwright_cookies(engine.cookies.jar, "http://localhost:3100/admin")
    assert cookie["domain"] == "localhost" and cookie["value"] == "TOKEN"


async def test_a_cookie_input_probe_keeps_the_localhost_session(manager) -> None:  # type: ignore[no-untyped-def]
    from scanner.executor.executor import Executor

    async with GuardedHttpEngine(manager) as engine:
        engine.set_default_cookie("jm_session", "TOKEN", domain="localhost")
        header = Executor(engine)._cookie_header("http://localhost:3100/p", {"theme": "x"})
    assert header == "theme=x; jm_session=TOKEN"


# ------------------------------------------- the login page is not a sign-out
class _App:
    """A token-authenticated app that is signed in throughout: its login page shows
    the form to everyone, every other page is the signed-in view."""

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        login = "/login" in probe.url
        return ProbeResult(probe, HttpTransaction(
            "GET", probe.url, 200, {}, _LOGIN_PAGE if login else "<h1>Orders</h1>", 1.0))


async def test_requesting_the_login_page_is_not_a_sign_out() -> None:
    keeper = SessionKeeper(_App(), engine=None, reauthenticator=None)
    for path in ("/admin/login", "/admin/login?next=/admin", "/login", "/admin/orders"):
        for _ in range(3):
            await keeper.send(ProbeRequest("GET", f"http://localhost:3100{path}"))
    assert not keeper.session_lost
    assert keeper.sign_outs == []


class _SignedOut:
    """The token died: every page now renders the sign-in form in place."""

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, _LOGIN_PAGE, 1.0))


async def test_a_signed_in_page_showing_the_login_form_is_still_a_sign_out() -> None:
    keeper = SessionKeeper(_SignedOut(), engine=None, reauthenticator=None)
    for path in ("/admin/orders", "/admin/users", "/admin/catalog"):
        await keeper.send(ProbeRequest("GET", f"http://localhost:3100{path}"))
    assert keeper.session_lost and keeper.lost_reason == "cannot_renew"
