"""SessionKeeper: detect a dropped session mid-scan, re-authenticate, retry once."""

from __future__ import annotations

from scanner.http_engine.auth import FormLoginConfig
from scanner.http_engine.session import SessionKeeper
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

LOGIN = FormLoginConfig(
    login_url="http://app/login.php",
    username_field="u",
    password_field="p",
    username="admin",
    password="pw",
)


def _tx(url, status=200, location=None, text="ok"):
    headers = {"location": location} if location else {}
    return HttpTransaction("GET", url, status, headers, text, 1.0)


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


class _Engine:
    """Stub engine whose 'authenticate' flips the inner prober to logged-in."""

    def __init__(self, inner: _Inner) -> None:
        self._inner = inner


async def _make(monkeypatched_success: bool, inner: _Inner):
    keeper = SessionKeeper(inner, _Engine(inner), LOGIN, max_reauths=3)

    async def fake_reauth() -> bool:
        inner.logged_in = monkeypatched_success
        return monkeypatched_success

    keeper._reauthenticate = fake_reauth  # type: ignore[method-assign]
    return keeper


async def test_recovers_by_reauthenticating() -> None:
    inner = _Inner()
    keeper = await _make(True, inner)
    result = await keeper.send(ProbeRequest("GET", "http://app/vulnerabilities/sqli/?id=1"))
    assert result.transaction is not None
    assert result.transaction.status_code == 200
    assert "vulnerable" in result.transaction.text


async def test_login_page_probe_not_treated_as_logout() -> None:
    inner = _Inner()
    keeper = await _make(True, inner)
    # A probe to the login path returning a redirect must NOT trigger re-auth.
    before = keeper.reauth_count
    await keeper.send(ProbeRequest("GET", "http://app/login.php"))
    assert keeper.reauth_count == before


async def test_bounded_reauth_attempts() -> None:
    inner = _Inner()
    keeper = await _make(False, inner)  # re-auth never succeeds
    for _ in range(10):
        await keeper.send(ProbeRequest("GET", "http://app/x"))
    assert keeper.reauth_count <= 3  # capped, no infinite loop
