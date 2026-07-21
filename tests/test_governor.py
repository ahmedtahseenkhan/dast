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
