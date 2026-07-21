"""Scan governance — a Prober wrapper that stops a scan that runs too long, sends
too many requests, or is cancelled.

Every check reaches the network through the Prober, so wrapping it is the one choke
point that governs the *whole* scan regardless of which checks are running. When a
limit trips it raises :class:`ScanStopped`, which the detection engine catches and
turns into a partial result — so a runaway scan (e.g. a huge site behind a WAF that
tarpits every request) ends cleanly instead of running forever.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

from scanner.transport import Prober, ProbeRequest, ProbeResult, ScanStopped


class GovernedProber:
    def __init__(
        self,
        inner: Prober,
        *,
        deadline: float | None = None,          # event-loop clock value to stop at
        max_requests: int | None = None,        # hard cap on requests sent
        is_cancelled: Callable[[], bool] | None = None,
    ) -> None:
        self._inner = inner
        self._deadline = deadline
        self._max = max_requests
        self._is_cancelled = is_cancelled
        self._count = 0
        self.stopped_reason: str | None = None

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        reason = self._limit_hit()
        if reason is not None:
            self.stopped_reason = reason
            raise ScanStopped(reason)
        self._count += 1
        return await self._inner.send(probe)

    def _limit_hit(self) -> str | None:
        if self._max is not None and self._count >= self._max:
            return f"request budget reached ({self._max} requests)"
        if self._deadline is not None and asyncio.get_event_loop().time() >= self._deadline:
            return "time limit reached"
        if self._is_cancelled is not None and self._is_cancelled():
            return "cancelled by user"
        return None

    @property
    def requests_sent(self) -> int:
        return self._count
