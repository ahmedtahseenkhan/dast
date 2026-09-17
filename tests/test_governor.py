"""Scan governance: request budget, deadline, and cancel all stop a scan."""

from __future__ import annotations

import asyncio

import pytest

from scanner.governor import GovernedProber
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult, ScanStopped


class _Inner:
    def __init__(self) -> None:
        self.calls = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.calls += 1
        return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, "ok", 1.0))


REQ = ProbeRequest("GET", "http://x/")


async def test_request_budget_stops() -> None:
    inner = _Inner()
    g = GovernedProber(inner, max_requests=3)
    for _ in range(3):
        await g.send(REQ)
    with pytest.raises(ScanStopped):
        await g.send(REQ)
    assert inner.calls == 3 and g.requests_sent == 3
    assert "budget" in (g.stopped_reason or "")


async def test_cancel_stops() -> None:
    flag = {"c": False}
    g = GovernedProber(_Inner(), is_cancelled=lambda: flag["c"])
    await g.send(REQ)
    flag["c"] = True
    with pytest.raises(ScanStopped):
        await g.send(REQ)
    assert "cancel" in (g.stopped_reason or "")


async def test_deadline_stops() -> None:
    past = asyncio.get_event_loop().time() - 1
    g = GovernedProber(_Inner(), deadline=past)
    with pytest.raises(ScanStopped):
        await g.send(REQ)
    assert "time" in (g.stopped_reason or "")


async def test_unlimited_passes_through() -> None:
    inner = _Inner()
    g = GovernedProber(inner)  # no limits
    for _ in range(5):
        assert (await g.send(REQ)).ok
    assert inner.calls == 5


class _FakeEngine:
    def __init__(self) -> None:
        self.backoff_events = {"app.example.com": 3}
        self.rate_limited_hosts = {"app.example.com"}


class _Executor:
    def __init__(self, engine: _FakeEngine) -> None:
        self._engine = engine

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, "ok", 1.0))


class _Keeper:
    """A session-keeper-shaped wrapper: the engine is two hops away."""

    def __init__(self, inner: _Executor) -> None:
        self._inner = inner

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        return await self._inner.send(probe)


async def test_backoff_events_pass_through_from_the_engine() -> None:
    engine = _FakeEngine()
    g = GovernedProber(_Keeper(_Executor(engine)))
    await g.send(REQ)
    assert g.backoff_events == {"app.example.com": 3}
    assert g.rate_limited_hosts == {"app.example.com"}
    engine.backoff_events["app.example.com"] += 1
    assert g.backoff_events["app.example.com"] == 4  # live, not a snapshot at construction
    assert g.requests_sent == 1


def test_backoff_events_empty_without_an_engine() -> None:
    g = GovernedProber(_Inner())
    assert g.backoff_events == {} and g.rate_limited_hosts == set()
