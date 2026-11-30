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

    def exhausted(self) -> bool:
        """Whether the next send would be refused (time, budget or cancel). For work
        that never sends through this prober — a browser load — to stop at the same
        limits (detection/passes.py ``out_of_time``)."""
        return self._limit_hit() is not None

    @property
    def requests_sent(self) -> int:
        return self._count

    @property
    def deadline(self) -> float | None:
        """The event-loop clock value this prober stops at, or None. The detection
        engine plans its passes against it (detection/passes.py)."""
        return self._deadline

    @property
    def backoff_events(self) -> dict[str, int]:
        """Per-host count of rate-limit backoffs (429/503/Retry-After) the engine
        behind this prober recorded — ``{}`` when no engine-backed prober is found.
        Lets a scan report "the target rate-limited us N times"."""
        engine = _find_engine(self._inner)
        events = getattr(engine, "backoff_events", None)
        return dict(events) if isinstance(events, dict) else {}

    @property
    def rate_limited_hosts(self) -> set[str]:
        engine = _find_engine(self._inner)
        hosts = getattr(engine, "rate_limited_hosts", None)
        return set(hosts) if isinstance(hosts, set | frozenset) else set()

    @property
    def edge_error_events(self) -> dict[str, int]:
        """Per-host count of probes the CDN answered with its own origin-error page
        (Cloudflare 520-527/530). Those probes tested the CDN, not the application."""
        engine = _find_engine(self._inner)
        events = getattr(engine, "edge_error_events", None)
        return dict(events) if isinstance(events, dict) else {}


_ENGINE_LINKS = ("_engine", "engine", "_inner", "inner", "_prober", "prober")


def _find_engine(prober: object, depth: int = 8) -> object | None:
    """Walk a chain of prober wrappers (governor → session keeper → executor) to
    the HTTP engine, duck-typed on ``backoff_events`` so no import of the engine
    is needed here. Returns None when the chain ends without one (test doubles)."""
    seen: set[int] = set()
    queue = [prober]
    while queue and depth > 0:
        depth -= 1
        current = queue.pop(0)
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if hasattr(current, "backoff_events") and hasattr(current, "rate_limited_hosts"):
            if not isinstance(current, GovernedProber):
                return current
        for name in _ENGINE_LINKS:
            nxt = getattr(current, name, None)
            if nxt is not None and nxt is not current:
                queue.append(nxt)
    return None
