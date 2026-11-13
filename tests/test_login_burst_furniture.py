"""Login-burst checks must not stand down on throttle *furniture*.

The four burst checks (default credentials, user enumeration, weak lockout, OTP) stop
when the target starts refusing — a lockout, a rate limit, a WAF block. The signal for
that includes phrases like "too many attempts" / "try again later". But a perfectly
ordinary login or OTP page can carry those phrases in its own markup or bundled help
text, present from the very first response. Reading that as a limiter made every check
abort and report nothing — a false negative that hid genuinely missing controls on
exactly the pages that talk about rate limiting.

The fix is differential: a throttle/lockout *phrase* counts only when it emerged after
the first (baseline) response; status/header refusals (429/503/Retry-After, WAF, bot
challenge) still count on their own. Each test here pairs a furniture page that must
now be assessed with an emerging limiter that must still stop the burst.
"""

from __future__ import annotations

from detection.checks import (
    DefaultCredentialsCheck,
    OtpBruteForceCheck,
    UserEnumerationCheck,
    WeakLockoutCheck,
)
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

# A phrase the burst checks watch for, sitting in the page's own help text.
_FURNITURE = ("<p class='help'>Trouble signing in? If you see &ldquo;too many "
              "attempts&rdquo;, please wait and try again later.</p>")
_LOGIN_FORM = (
    "<form method='post' action='/login'>"
    "<input type='text' name='username'><input type='password' name='password'>"
    "<button>Log in</button></form>"
)


def _tx(body: str, status: int = 200, headers: dict | None = None) -> HttpTransaction:
    return HttpTransaction("POST", "https://app.example.com/login", status, headers or {},
                           body, 1.0)


class _Login:
    """GET → the login page (with furniture); POST → ``responder(user, pw)`` body."""

    def __init__(self, responder) -> None:  # type: ignore[no-untyped-def]
        self._responder = responder

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.method == "GET":
            return ProbeResult(probe, _tx(_FURNITURE + _LOGIN_FORM))
        status, body, headers = self._responder(
            probe.data.get("username", ""), probe.data.get("password", ""))
        return ProbeResult(probe, _tx(body, status, headers))


async def _scan(check) -> list:  # type: ignore[no-untyped-def]
    return await check.scan("https://app.example.com/login", [], _Login(check._responder))  # type: ignore[attr-defined]


# ------------------------------------------------------------- default credentials
async def test_default_credentials_still_found_behind_furniture() -> None:
    def responder(user, pw):  # type: ignore[no-untyped-def]
        if user == "admin" and pw == "admin":
            return 200, _FURNITURE + "Welcome admin. <a href='/logout'>Log out</a>", {}
        return 200, _FURNITURE + "Incorrect password. " + _LOGIN_FORM, {}

    check = DefaultCredentialsCheck()
    check._responder = responder  # type: ignore[attr-defined]
    findings = await _scan(check)
    assert findings and findings[0].evidence["password"] == "admin", (
        "the furniture phrase in the baseline must not abort the check")


async def test_default_credentials_still_stops_on_an_emerging_lock() -> None:
    state = {"n": 0}

    def responder(_user, _pw):  # type: ignore[no-untyped-def]
        state["n"] += 1
        if state["n"] >= 2:  # a lock that appears only after the baseline
            return 423, "<body>Account locked. Too many attempts.</body>", {}
        return 200, _FURNITURE + "Incorrect password. " + _LOGIN_FORM, {}

    check = DefaultCredentialsCheck()
    check._responder = responder  # type: ignore[attr-defined]
    assert await _scan(check) == []


# --------------------------------------------------------------- user enumeration
_EXISTING = {"admin", "administrator", "test"}


async def test_user_enumeration_still_found_behind_furniture() -> None:
    def responder(user, _pw):  # type: ignore[no-untyped-def]
        if user.lower() in _EXISTING:
            return 200, _FURNITURE + "Incorrect password.", {}
        return 200, _FURNITURE + "No such user.", {}

    check = UserEnumerationCheck()
    check._responder = responder  # type: ignore[attr-defined]
    assert await _scan(check), "a real enumeration difference must survive the furniture"


# --------------------------------------------------------------------- weak lockout
async def test_weak_lockout_still_found_behind_furniture() -> None:
    # Every response carries the furniture phrase, and the form never actually locks.
    def responder(_user, _pw):  # type: ignore[no-untyped-def]
        return 200, _FURNITURE + "Incorrect password.", {}

    check = WeakLockoutCheck()
    check._responder = responder  # type: ignore[attr-defined]
    findings = await _scan(check)
    assert findings and findings[0].cwe == "CWE-307", (
        "a page that only mentions rate limiting still has no lockout — report it")


async def test_weak_lockout_still_stops_when_a_lock_message_emerges() -> None:
    state = {"n": 0}

    def responder(_user, _pw):  # type: ignore[no-untyped-def]
        state["n"] += 1
        # The word "locked" is NOT in the baseline furniture; it appears mid-burst.
        if state["n"] >= 3:
            return 200, _FURNITURE + "Your account has been locked.", {}
        return 200, _FURNITURE + "Incorrect password.", {}

    check = WeakLockoutCheck()
    check._responder = responder  # type: ignore[attr-defined]
    assert await _scan(check) == []


# ----------------------------------------------------------------------------- OTP
_OTP_FORM = ('<form method="post" action="/verify"><input name="otp">'
             '<input name="sid" value="s1"></form>')


class _Otp:
    """GET → an OTP page with furniture; POST → ``body(n)`` for the n-th attempt."""

    def __init__(self, body) -> None:  # type: ignore[no-untyped-def]
        self._body, self._n = body, 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.method == "GET":
            page = _FURNITURE + _OTP_FORM
            return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, page, 1.0))
        self._n += 1
        status, body = self._body(self._n)
        return ProbeResult(probe, HttpTransaction("POST", probe.url, status, {}, body, 1.0))


async def test_otp_still_found_behind_furniture() -> None:
    # Every verify response repeats the furniture "too many attempts" help line, but
    # the endpoint never actually throttles.
    findings = await OtpBruteForceCheck().scan(
        "https://app.example.com/verify", ["https://app.example.com/verify"],
        _Otp(lambda _n: (200, _FURNITURE + "Invalid code")),
    )
    assert findings and findings[0].check_id == "otp-no-rate-limit"


async def test_otp_still_stops_when_throttling_emerges() -> None:
    def body(n):  # type: ignore[no-untyped-def]
        if n >= 4:
            return 200, _FURNITURE + "Slow down — captcha required."
        return 200, _FURNITURE + "Invalid code"

    findings = await OtpBruteForceCheck().scan(
        "https://app.example.com/verify", ["https://app.example.com/verify"], _Otp(body),
    )
    assert findings == []
