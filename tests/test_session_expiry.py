"""SessionKeeper detects a session lost mid-scan in the ways it actually gets lost.

The bug this closes: detection was one signal — a redirect back to the login page.
An API scan whose bearer token expires mid-scan gets ``401`` with a JSON body and no
redirect, so nothing fired, and the scan reported COMPLETED after testing error
pages. A clean report that only means "we were turned away at the door" is the worst
possible output, so the priority here is that a lost session is never silent.
"""

from __future__ import annotations

from scanner.http_engine.session import SessionKeeper
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


def _tx(status=200, text="ok", headers=None, url="http://api/x"):  # type: ignore[no-untyped-def]
    return HttpTransaction("GET", url, status, dict(headers or {}), text, 1.0)


class _Sequence:
    """Serves a scripted sequence of responses, one per probe."""

    def __init__(self, responses: list) -> None:
        self._responses = responses
        self._i = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        tx = self._responses[min(self._i, len(self._responses) - 1)]
        self._i += 1
        return ProbeResult(probe, _tx(**tx) if isinstance(tx, dict) else tx)


LOGIN_FORM_BODY = '<form><input name="user"><input type="password" name="pw"></form>'


# ------------------------------------------------------ detection signals (API case)
async def test_401_is_detected_as_logged_out() -> None:
    """The reported bug: a bearer token expires, the API answers 401, no redirect."""
    inner = _Sequence([{"status": 401, "text": '{"error":"token expired"}'}] * 5)
    keeper = SessionKeeper(inner, engine=None, reauthenticator=None, lost_threshold=3)
    for _ in range(5):
        await keeper.send(ProbeRequest("GET", "http://api/orders"))
    assert keeper.session_lost


async def test_www_authenticate_header_is_detected() -> None:
    inner = _Sequence(
        [{"status": 400, "headers": {"WWW-Authenticate": "Bearer"}, "text": "no"}] * 5
    )
    keeper = SessionKeeper(inner, engine=None, reauthenticator=None, lost_threshold=3)
    for _ in range(5):
        await keeper.send(ProbeRequest("GET", "http://api/x"))
    assert keeper.session_lost


async def test_login_form_body_is_detected() -> None:
    """A cookie web-app that renders the login page with a 200 instead of redirecting."""
    inner = _Sequence([{"status": 200, "text": LOGIN_FORM_BODY}] * 5)
    keeper = SessionKeeper(inner, engine=None, reauthenticator=None, lost_threshold=3)
    for _ in range(5):
        await keeper.send(ProbeRequest("GET", "http://app/account"))
    assert keeper.session_lost


# --------------------------------------------------------- false-positive controls
async def test_bare_403_is_not_treated_as_logout() -> None:
    """403 routinely means 'authenticated but forbidden' — a legitimate access-control
    result the scanner must not mask by re-authenticating or warning."""
    inner = _Sequence([{"status": 403, "text": '{"error":"forbidden"}'}] * 10)
    keeper = SessionKeeper(inner, engine=None, reauthenticator=None, lost_threshold=3)
    for _ in range(10):
        await keeper.send(ProbeRequest("GET", "http://api/admin"))
    assert not keeper.session_lost


async def test_a_single_401_does_not_declare_the_session_lost() -> None:
    """One 401 can be a legitimately privileged endpoint. Only a *pervasive* pattern
    means the credential died, so the loss is declared at a threshold, not on one."""
    inner = _Sequence(
        [{"status": 401, "text": "no"}, {"status": 200, "text": "fine"}]
        + [{"status": 200, "text": "fine"}] * 8
    )
    keeper = SessionKeeper(inner, engine=None, reauthenticator=None, lost_threshold=3)
    for _ in range(10):
        await keeper.send(ProbeRequest("GET", "http://api/x"))
    assert not keeper.session_lost


async def test_healthy_session_never_flags() -> None:
    inner = _Sequence([{"status": 200, "text": "results"}] * 10)
    keeper = SessionKeeper(inner, engine=None, reauthenticator=None, lost_threshold=3)
    for _ in range(10):
        await keeper.send(ProbeRequest("GET", "http://api/x"))
    assert not keeper.session_lost


# ------------------------------------------------------------- recovery (form login)
class _RecoveringReauth:
    """Flips the sequence to healthy responses on the first successful re-auth."""

    login_path = "/login"

    def __init__(self, sequence: _Sequence, healthy: dict) -> None:
        self._sequence = sequence
        self._healthy = healthy

    async def reauthenticate(self, engine) -> bool:  # type: ignore[no-untyped-def]
        self._sequence._responses = [self._healthy]
        self._sequence._i = 0
        return True


async def test_form_login_recovers_and_is_not_marked_lost() -> None:
    """A form-login scan re-authenticates on the 401 and the retry succeeds, so the
    session is not declared lost — recovery, not just detection."""
    seq = _Sequence([{"status": 401, "text": "expired"}])
    keeper = SessionKeeper(
        seq, engine=None, reauthenticator=_RecoveringReauth(seq, {"status": 200, "text": "ok"})
    )
    result = await keeper.send(ProbeRequest("GET", "http://api/orders"))
    assert result.transaction.status_code == 200
    assert not keeper.session_lost
    assert keeper.reauth_count == 1
