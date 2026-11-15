"""Session-fixation probe (CWE-384) — real engine + auth flow, mocked network."""

from __future__ import annotations

import httpx
import respx

from api.state import AppState
from scanner.http_engine import FormLoginConfig
from scanner.scope import ScopeConfig, ScopeRule

_LOGIN_HTML = (
    "<html><body><form method='post' action='/login'>"
    "<input name='username'><input type='password' name='password'>"
    "<button>Log in</button></form></body></html>"
)
_WELCOME = "<html><body>Welcome admin. <a href='/logout'>Log out</a></body></html>"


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
        username_field="username",
        password_field="password",
        username="admin",
        password="admin",
    )


def _mock_login(*, get_cookie: str | None, post_cookie: str | None, post_body: str = _WELCOME):
    def on_get(_request: httpx.Request) -> httpx.Response:
        headers = {"set-cookie": get_cookie} if get_cookie else {}
        return httpx.Response(200, text=_LOGIN_HTML, headers=headers)

    def on_post(_request: httpx.Request) -> httpx.Response:
        headers = {"set-cookie": post_cookie} if post_cookie else {}
        return httpx.Response(200, text=post_body, headers=headers)

    respx.get("https://app.example.com/login").mock(side_effect=on_get)
    respx.post("https://app.example.com/login").mock(side_effect=on_post)


# ----------------------------------------------------------- pure helper
def test_session_cookie_values_picks_only_session_names() -> None:
    c = httpx.Cookies()
    c.set("session", "abc", domain="app.example.com")
    c.set("theme", "dark", domain="app.example.com")
    c.set("csrf_token", "xyz", domain="app.example.com")
    vals = AppState._session_cookie_values(c)
    assert vals["session"] == "abc"
    assert "theme" not in vals  # not a session identifier
    # A CSRF cookie that survives login is correct behaviour, not fixation: matching
    # "token" anywhere in the name reported it as one (checks-auth-session.md).
    assert "csrf_token" not in vals


def test_a_pre_login_csrf_or_cdn_cookie_is_never_reported_as_fixation() -> None:
    c = httpx.Cookies()
    for name in ("XSRF-TOKEN", "next-auth.csrf-token", "next-auth.callback-url", "__cf_bm",
                 "_hjSessionUser_1", "AWSALB"):
        c.set(name, "v", domain="app.example.com")
    c.set("next-auth.session-token", "s", domain="app.example.com")
    c.set("_shop_session", "r", domain="app.example.com")
    assert set(AppState._session_cookie_values(c)) == {"next-auth.session-token",
                                                       "_shop_session"}


# ----------------------------------------------------------- probe behaviour
@respx.mock
async def test_fixation_detected_when_session_not_rotated() -> None:
    st = _state()
    rec = st.create_scan("https://app.example.com/", login=_login())
    _mock_login(get_cookie="session=FIXED123; Path=/", post_cookie="session=FIXED123; Path=/")

    finding = await st._session_fixation_finding(rec)
    assert finding is not None
    assert finding.cwe == "CWE-384"
    assert finding.severity.value == "medium"
    assert "session" in finding.evidence["unchanged_cookies"]


@respx.mock
async def test_no_finding_when_session_rotated_on_login() -> None:
    st = _state()
    rec = st.create_scan("https://app.example.com/", login=_login())
    _mock_login(get_cookie="session=ANON123; Path=/", post_cookie="session=ROTATED999; Path=/")

    assert await st._session_fixation_finding(rec) is None


@respx.mock
async def test_no_finding_when_no_anonymous_session_cookie() -> None:
    st = _state()
    rec = st.create_scan("https://app.example.com/", login=_login())
    _mock_login(get_cookie=None, post_cookie="session=NEW123; Path=/")

    assert await st._session_fixation_finding(rec) is None


@respx.mock
async def test_no_finding_when_login_fails() -> None:
    st = _state()
    rec = st.create_scan("https://app.example.com/", login=_login())
    # POST re-shows the login form (password field present) → auth judged failed.
    _mock_login(
        get_cookie="session=FIXED123; Path=/",
        post_cookie="session=FIXED123; Path=/",
        post_body=_LOGIN_HTML,
    )

    assert await st._session_fixation_finding(rec) is None


async def test_no_finding_without_login_config() -> None:
    st = _state()
    rec = st.create_scan("https://app.example.com/")  # unauthenticated scan
    assert await st._session_fixation_finding(rec) is None
