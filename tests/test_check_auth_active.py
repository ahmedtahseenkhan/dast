"""Default-credentials and weak-lockout site checks + destructive gating."""

from __future__ import annotations

from detection.checks import DefaultCredentialsCheck, WeakLockoutCheck
from detection.orchestrator import build_default_engine
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

_LOGIN_PAGE = (
    "<html><body><form method='post' action='/login'>"
    "<input type='text' name='username'>"
    "<input type='password' name='password'>"
    "<button>Log in</button></form></body></html>"
)


def _tx(url: str, text: str, status: int = 200, headers: dict | None = None) -> HttpTransaction:
    return HttpTransaction("POST", url, status, headers or {}, text, 1.0)


class _LoginServer:
    """GET → login page; POST → response decided by (username, password)."""

    def __init__(self, responder) -> None:  # responder(user, pw) -> (status, body, headers)
        self._responder = responder

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.method == "GET":
            return ProbeResult(probe, _tx(probe.url, _LOGIN_PAGE))
        status, body, headers = self._responder(
            probe.data.get("username", ""), probe.data.get("password", "")
        )
        return ProbeResult(probe, _tx(probe.url, body, status, headers))


# --------------------------------------------------------------- default creds
def _default_cred_responder(user, pw):
    if user == "admin" and pw == "admin":  # the seeded default
        return 200, "<html><body>Welcome admin. <a href='/logout'>Log out</a></body></html>", {}
    if user in {"admin", "administrator", "test"}:
        return 200, "<html><body>Incorrect password. " + _LOGIN_PAGE + "</body></html>", {}
    return 200, "<html><body>No such user. " + _LOGIN_PAGE + "</body></html>", {}


async def _run(check, responder):  # type: ignore[no-untyped-def]
    return await check.scan("https://app.example.com/login", [], _LoginServer(responder))


async def test_default_credentials_detected() -> None:
    findings = await _run(DefaultCredentialsCheck(), _default_cred_responder)
    assert findings, "expected a default-credentials finding"
    f = findings[0]
    assert f.cwe == "CWE-1392"
    assert f.severity.value == "critical"
    assert f.evidence["username"] == "admin" and f.evidence["password"] == "admin"


async def test_no_default_credentials_is_quiet() -> None:
    # Every login fails and re-shows the form → no finding, no false positive.
    def responder(_user, _pw):
        return 200, "<html><body>Login failed. " + _LOGIN_PAGE + "</body></html>", {}

    assert await _run(DefaultCredentialsCheck(), responder) == []


async def test_default_creds_no_form_rerender_needs_positive_signal() -> None:
    # The app doesn't re-render the login form on failure (JSON-ish error) and never
    # authenticates → must NOT false-positive on "no password field present".
    def responder(_user, _pw):
        return 200, '{"error": "invalid credentials"}', {}

    assert await _run(DefaultCredentialsCheck(), responder) == []


# ----------------------------------------------------------------- weak lockout
async def test_weak_lockout_detected_when_no_throttle() -> None:
    def responder(_user, _pw):
        return 200, "<html><body>Incorrect password.</body></html>", {}

    findings = await _run(WeakLockoutCheck(), responder)
    assert findings and findings[0].cwe == "CWE-307"
    assert findings[0].evidence["failed_attempts_sent"] >= 5


async def test_lockout_present_yields_no_finding_429() -> None:
    state = {"n": 0}

    def responder(_user, _pw):
        state["n"] += 1
        if state["n"] >= 3:
            return 429, "Too many attempts. Try again later.", {"retry-after": "60"}
        return 200, "Incorrect password.", {}

    assert await _run(WeakLockoutCheck(), responder) == []


async def test_lockout_message_yields_no_finding() -> None:
    state = {"n": 0}

    def responder(_user, _pw):
        state["n"] += 1
        if state["n"] >= 3:
            return 200, "Your account has been locked due to too many attempts.", {}
        return 200, "Incorrect password.", {}

    assert await _run(WeakLockoutCheck(), responder) == []


# --------------------------------------------------------------------- gating
def test_destructive_checks_off_by_default() -> None:
    engine = build_default_engine()
    ids = {c.check_id for c in engine.site_checks}
    assert "default-credentials" not in ids
    assert "weak-lockout" not in ids


def test_destructive_checks_present_when_opted_in() -> None:
    engine = build_default_engine(allow_destructive=True)
    ids = {c.check_id for c in engine.site_checks}
    assert "default-credentials" in ids
    assert "weak-lockout" in ids
