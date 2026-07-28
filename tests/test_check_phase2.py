"""Phase-2 session-lifecycle checks: cookie hygiene (#42/#43) and logout
invalidation (#44).

The logout probe is the high-value one — it authenticates, calls logout, then
replays the captured cookie and checks whether it is still valid. Real engine + auth
flow, mocked network, mirroring the session-fixation test.
"""

from __future__ import annotations

import httpx
import respx

from api.state import AppState
from detection.checks import SessionHygieneCheck
from scanner.http_engine import FormLoginConfig
from scanner.scope import ScopeConfig, ScopeRule
from scanner.transport import HttpTransaction


def _tx(setcookie: str | None = None, cache: str | None = None) -> HttpTransaction:
    headers: dict[str, str] = {"content-type": "text/html"}
    if setcookie is not None:
        headers["set-cookie"] = setcookie
    if cache is not None:
        headers["cache-control"] = cache
    return HttpTransaction("GET", "https://app.example.com/dash", 200, headers, "ok", 1.0)


# ------------------------------------------------------------- #42/#43 passive
def test_persistent_session_cookie_flagged() -> None:
    tx = _tx("JSESSIONID=abc; Max-Age=604800; Path=/", cache="no-store")
    fs = SessionHygieneCheck().inspect(tx)
    assert any(f.check_id == "persistent-session-cookie" for f in fs)


def test_session_cookie_no_persistence_not_flagged_as_persistent() -> None:
    fs = SessionHygieneCheck().inspect(_tx("JSESSIONID=abc; Path=/; HttpOnly", cache="no-store"))
    assert not any(f.check_id == "persistent-session-cookie" for f in fs)


def test_session_response_cacheable_flagged() -> None:
    fs = SessionHygieneCheck().inspect(_tx("sessionid=abc; Path=/"))  # no cache-control
    assert any(f.check_id == "sensitive-response-cacheable" for f in fs)


def test_session_response_no_store_not_flagged() -> None:
    fs = SessionHygieneCheck().inspect(_tx("sessionid=abc; Path=/", cache="no-store, private"))
    assert not any(f.check_id == "sensitive-response-cacheable" for f in fs)


def test_non_session_cookie_ignored() -> None:
    fs = SessionHygieneCheck().inspect(_tx("theme=dark; Max-Age=999999"))
    assert fs == []  # not a session identifier → nothing to report


# --------------------------------------------------------------- #44 logout probe
_LOGIN_HTML = (
    "<html><body><form method='post' action='/login'>"
    "<input name='username'><input type='password' name='password'></form></body></html>"
)
_DASH = "<html><body>Welcome admin</body></html>"


def _state() -> AppState:
    st = AppState(audit_path=None)
    st.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    st.authorize("app.example.com", authorized_by="tester", method="test")
    return st


def _login() -> FormLoginConfig:
    return FormLoginConfig(
        login_url="https://app.example.com/login",
        username_field="username", password_field="password",
        username="admin", password="admin",
        verify_url="https://app.example.com/dashboard",
        success_contains="Welcome admin",
    )


@respx.mock
async def test_logout_not_invalidated_detected() -> None:
    """Vulnerable app: the session stays valid after logout (server never kills it)."""
    respx.get("https://app.example.com/login").mock(
        return_value=httpx.Response(200, text=_LOGIN_HTML)
    )
    respx.post("https://app.example.com/login").mock(
        return_value=httpx.Response(200, text=_DASH, headers={"set-cookie": "sessionid=S1; Path=/"})
    )
    # /dashboard always returns the authenticated page as long as any session cookie
    # is presented — i.e. logout did NOT invalidate it server-side.
    respx.get("https://app.example.com/dashboard").mock(
        side_effect=lambda r: httpx.Response(
            200, text=_DASH if "sessionid" in r.headers.get("cookie", "") else _LOGIN_HTML
        )
    )
    respx.get(url__regex=r"https://app\.example\.com/(logout|logoff|sign).*").mock(
        return_value=httpx.Response(200, text="bye")  # logout clears nothing server-side
    )

    st = _state()
    rec = st.create_scan("https://app.example.com/", login=_login())
    finding = await st._logout_invalidation_finding(rec)
    assert finding is not None
    assert finding.check_id == "logout-not-invalidated"
    assert finding.cwe == "CWE-613"


@respx.mock
async def test_logout_invalidated_no_finding() -> None:
    """Safe app: after logout the session is dead — /dashboard shows the login form."""
    logged_out = {"done": False}

    respx.get("https://app.example.com/login").mock(
        return_value=httpx.Response(200, text=_LOGIN_HTML)
    )
    respx.post("https://app.example.com/login").mock(
        return_value=httpx.Response(200, text=_DASH, headers={"set-cookie": "sessionid=S1; Path=/"})
    )

    def dashboard(request: httpx.Request) -> httpx.Response:
        if logged_out["done"]:
            return httpx.Response(200, text=_LOGIN_HTML)  # session invalidated
        return httpx.Response(200, text=_DASH)

    respx.get("https://app.example.com/dashboard").mock(side_effect=dashboard)

    def do_logout(_request: httpx.Request) -> httpx.Response:
        logged_out["done"] = True
        return httpx.Response(200, text="bye")

    respx.get(url__regex=r"https://app\.example\.com/(logout|logoff|sign).*").mock(
        side_effect=do_logout
    )

    st = _state()
    rec = st.create_scan("https://app.example.com/", login=_login())
    finding = await st._logout_invalidation_finding(rec)
    assert finding is None


# ------------------------------------------------------------ #78 flash content
def test_flash_object_flagged() -> None:
    from detection.checks import FlashContentCheck
    tx = HttpTransaction(
        "GET", "https://app.example.com/", 200, {"content-type": "text/html"},
        '<html><body><embed src="/movie.swf" type="application/x-shockwave-flash"></body></html>',
        1.0,
    )
    fs = FlashContentCheck().inspect(tx)
    assert len(fs) == 1 and fs[0].check_id == "flash-content-present"


def test_no_flash_not_flagged() -> None:
    from detection.checks import FlashContentCheck
    tx = HttpTransaction(
        "GET", "https://app.example.com/", 200, {"content-type": "text/html"},
        "<html><body>no flash here, just a link to file.swf</body></html>", 1.0,
    )
    assert FlashContentCheck().inspect(tx) == []
