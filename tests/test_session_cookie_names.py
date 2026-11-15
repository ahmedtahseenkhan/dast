"""Which cookie is the session: one rule for every check (scanner/session_cookie.py).

The fixation and logout probes matched ``sess|sid|auth|token`` anywhere in a cookie's
name, so CSRF, next-auth flow, CDN and analytics cookies counted as the session and a
CSRF cookie that survived login was reported as fixation (checks-auth-session.md).
The hygiene checks used an exact list that missed Rails' and next-auth's sessions.
"""

from __future__ import annotations

import pytest

import scanner.session_cookie as session_cookie
from detection.checks import SessionHygieneCheck
from scanner.transport import HttpTransaction

SESSIONS = (
    "JSESSIONID", "PHPSESSID", "ASP.NET_SessionId", "ASPSESSIONIDQASDRTQB", "connect.sid",
    "laravel_session", "_shop_session", "sessionid", "session", "sid", "__Host-session",
    "next-auth.session-token", "__Secure-next-auth.session-token", "sessionToken",
    "auth_token", "access_token", "token", "jwt", "SESS1a2b3c4d5e6f7a8b9c0d",
    "wordpress_logged_in_abc", ".AspNetCore.Cookies",
)
OTHERS = (
    "XSRF-TOKEN", "csrftoken", "_csrf", "csrf_token", "next-auth.csrf-token",
    "next-auth.callback-url", "__cf_bm", "cf_clearance", "_ga", "_hjSessionUser_123",
    "_hjSession_123", "AWSALB", "incap_ses_123_456", "possession", "oauth_state",
    "device_token", "intercom-session-abc", "auth_redirect", "theme",
)


@pytest.mark.parametrize("name", SESSIONS)
def test_a_session_cookie_is_recognised(name: str) -> None:
    assert session_cookie.is_session_cookie(name)


@pytest.mark.parametrize("name", OTHERS)
def test_a_cookie_with_another_purpose_is_not_the_session(name: str) -> None:
    assert not session_cookie.is_session_cookie(name)


def _tx(setcookie: str) -> HttpTransaction:
    return HttpTransaction("GET", "https://app.example.com/dash", 200,
                           {"content-type": "text/html", "set-cookie": setcookie,
                            "cache-control": "no-store"}, "ok", 1.0)


def test_hygiene_judges_framework_sessions_the_exact_list_missed() -> None:
    fs = SessionHygieneCheck().inspect(_tx("_shop_session=abc; Max-Age=604800; Path=/"))
    assert [f.check_id for f in fs] == ["persistent-session-cookie"]


def test_hygiene_leaves_a_persistent_csrf_cookie_alone() -> None:
    assert SessionHygieneCheck().inspect(_tx("XSRF-TOKEN=abc; Max-Age=604800; Path=/")) == []
