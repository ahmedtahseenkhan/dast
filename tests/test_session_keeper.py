"""SessionKeeper: detect a dropped session mid-scan, re-authenticate, retry once."""

from __future__ import annotations

from scanner.http_engine.session import SessionKeeper
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


def _tx(url, status=200, location=None, text="ok", headers=None):  # type: ignore[no-untyped-def]
    hdrs = dict(headers or {})
    if location:
        hdrs["location"] = location
    return HttpTransaction("GET", url, status, hdrs, text, 1.0)


class _Inner:
    """Serves logout-redirects until re-auth flips it to 'logged in'."""

    def __init__(self) -> None:
        self.logged_in = False
        self.calls = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.calls += 1
        if self.logged_in:
            return ProbeResult(probe, _tx(probe.url, 200, text="secret vulnerable page"))
        return ProbeResult(probe, _tx(probe.url, 302, location="/login.php", text=""))


class _FakeReauth:
    """A reauthenticator that flips the inner prober to logged-in on success."""

    login_path = "/login.php"

    def __init__(self, inner: _Inner, succeeds: bool) -> None:
        self._inner = inner
        self._succeeds = succeeds

    async def reauthenticate(self, engine) -> bool:  # type: ignore[no-untyped-def]
        self._inner.logged_in = self._succeeds
        return self._succeeds


def _keeper(inner: _Inner, succeeds: bool) -> SessionKeeper:
    return SessionKeeper(inner, engine=None, reauthenticator=_FakeReauth(inner, succeeds))


async def test_recovers_by_reauthenticating() -> None:
    inner = _Inner()
    keeper = _keeper(inner, succeeds=True)
    result = await keeper.send(ProbeRequest("GET", "http://app/vulnerabilities/sqli/?id=1"))
    assert result.transaction is not None
    assert result.transaction.status_code == 200
    assert "vulnerable" in result.transaction.text
    assert not keeper.session_lost


async def test_login_page_probe_not_treated_as_logout() -> None:
    inner = _Inner()
    keeper = _keeper(inner, succeeds=True)
    before = keeper.reauth_count
    await keeper.send(ProbeRequest("GET", "http://app/login.php"))
    assert keeper.reauth_count == before


async def test_bounded_reauth_attempts() -> None:
    inner = _Inner()
    keeper = _keeper(inner, succeeds=False)  # re-auth never succeeds
    for _ in range(10):
        await keeper.send(ProbeRequest("GET", "http://app/x"))
    assert keeper.reauth_count <= 3  # capped, no infinite loop
    assert keeper.session_lost  # and the loss is recorded, not silent
