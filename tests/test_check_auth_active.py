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


# ------------------------------------------------- safety: lockout/throttle handling
# A target that locks or rate-limits after a few bad logins must never have its
# refusal page read as a success, and the burst must stop rather than keep hammering
# a possibly-locking account. These pin the shared is_lockout_or_throttle() wiring.


class _CountingLoginServer(_LoginServer):
    """Records how many POST attempts were made, and can start locking after N."""

    def __init__(self, responder) -> None:  # type: ignore[no-untyped-def]
        super().__init__(responder)
        self.posts = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.method != "GET":
            self.posts += 1
        return await super().send(probe)


def _locks_after(n: int, status: int = 423):
    """Responder that answers wrong-password for the first n posts, then locks."""
    state = {"posts": 0}

    def responder(user, pw):  # type: ignore[no-untyped-def]
        state["posts"] += 1
        if state["posts"] > n:
            return status, "<html><body>Account locked. Try again later.</body></html>", {}
        return 200, "<html><body>Incorrect password. " + _LOGIN_PAGE + "</body></html>", {}

    return responder


async def test_default_credentials_not_claimed_from_lockout_page() -> None:
    # The lockout page has no password field, which the old check read as "logged in".
    findings = await _run(DefaultCredentialsCheck(), _locks_after(2))
    assert findings == [], "a lockout page must not be reported as default credentials"


async def test_default_credentials_stops_bursting_once_locked() -> None:
    server = _CountingLoginServer(_locks_after(2))
    await DefaultCredentialsCheck().scan("https://app.example.com/login", [], server)
    # 1 failed-login baseline + at most 2 real attempts before the lock is seen, then stop.
    assert server.posts <= 4, f"kept sending after lockout: {server.posts} posts"


async def test_default_credentials_bails_when_baseline_is_throttled() -> None:
    def always_429(user, pw):  # type: ignore[no-untyped-def]
        return 429, "<html><body>Too many requests</body></html>", {"retry-after": "60"}

    assert await _run(DefaultCredentialsCheck(), always_429) == []


async def test_weak_lockout_not_reported_when_already_locked_423() -> None:
    # Uniform 423 with no lockout *word* used to slip past (not 429) and be read as
    # "all responses identical → no lockout". It must be recognised as a lockout.
    def always_locked(user, pw):  # type: ignore[no-untyped-def]
        return 423, "<html><body>denied</body></html>", {}

    assert await _run(WeakLockoutCheck(), always_locked) == []


async def test_user_enumeration_not_claimed_from_late_throttle() -> None:
    from detection.checks import UserEnumerationCheck

    # Both baseline probes answer the same; then a per-IP limit trips for later
    # candidates. The differing throttle response must not read as "account exists".
    state = {"posts": 0}

    def responder(user, pw):  # type: ignore[no-untyped-def]
        state["posts"] += 1
        if state["posts"] > 2:
            return 429, "<html><body>Too many requests</body></html>", {"retry-after": "30"}
        return 200, "<html><body>Invalid credentials." + _LOGIN_PAGE + "</body></html>", {}

    assert await _run(UserEnumerationCheck(), responder) == []
