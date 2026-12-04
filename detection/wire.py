"""Who is on the wire at once during the active pass.

The active pass runs several (input, check) units side by side
(``LocalDetectionEngine._turn_wide``). A check sends its probes one after another,
so one unit at a time left about one request in flight: on a target answering in
~1 s, a 3,091-unit pass ran at two units a minute — towards a day — while the HTTP
engine's cap of 5 requests in flight and its per-host pacing were never reached
(2026-12-03). :func:`active_concurrency` says how many units run together; the
engine still paces and caps every request they send.

One kind of check must not share the wire: a verdict read off response *times* (a
payload that must delay the answer by a set amount, judged against the input's own
baseline). Other probes in flight to the same host stretch both measurements, and
not evenly. Such a check declares ``serial = True`` (detection/checks/base.py), and
its probes go through a :class:`GatedProber` that holds the :class:`WireGate`
exclusively: each waits for every other probe to come back, and nothing else is
sent until it has. Every other unit's probes hold the gate shared. Between a serial
check's probes the rest carry on, so the order of the units — input by input, every
applicable check — is unchanged, and so is what a scan cut short by its time limit
has covered: the first inputs whole, not every input but one check.
"""

from __future__ import annotations

import asyncio
import os
from contextvars import ContextVar

from scanner.transport import Prober, ProbeRequest, ProbeResult

#: Units of the active pass in flight at once, by default: the HTTP engine's own cap
#: on requests in flight (GuardedHttpEngine ``max_concurrency``), so the pass can
#: fill the slots the engine already allows and no more.
_DEFAULT_ACTIVE_CONCURRENCY = 5
_MAX_ACTIVE_CONCURRENCY = 8


#: This scan's own setting (a saved target's or a scan's speed), set by the scan
#: runner for the run. A context variable, so concurrent scans in one worker each
#: see their own and every task the engine starts inherits it.
SCAN_ACTIVE_CONCURRENCY: ContextVar[int | None] = ContextVar(
    "scan_active_concurrency", default=None)


def active_concurrency() -> int:
    """This scan's setting, else ``DAST_ACTIVE_CONCURRENCY`` (1-8), else the default.
    1 is the old pass: one unit at a time."""
    own = SCAN_ACTIVE_CONCURRENCY.get()
    if own is not None:
        return min(max(int(own), 1), _MAX_ACTIVE_CONCURRENCY)
    raw = os.environ.get("DAST_ACTIVE_CONCURRENCY", "").strip()
    try:
        value = int(raw) if raw else _DEFAULT_ACTIVE_CONCURRENCY
    except ValueError:
        return _DEFAULT_ACTIVE_CONCURRENCY
    return min(max(value, 1), _MAX_ACTIVE_CONCURRENCY)


class WireGate:
    """Shared or exclusive access to the wire.

    Shared holders overlap. An exclusive holder waits for all of them to let go and
    keeps new ones waiting until it has. An exclusive holder *waiting* goes before
    new shared ones, so a steady stream of ordinary probes cannot starve a timing
    measurement.
    """

    def __init__(self) -> None:
        self._shared = 0
        self._exclusive = False
        self._exclusive_waiting = 0
        self._changed = asyncio.Condition()

    async def acquire(self, exclusive: bool) -> None:
        async with self._changed:
            if exclusive:
                self._exclusive_waiting += 1
                try:
                    await self._changed.wait_for(
                        lambda: not self._exclusive and self._shared == 0)
                finally:
                    self._exclusive_waiting -= 1
                self._exclusive = True
            else:
                await self._changed.wait_for(
                    lambda: not self._exclusive and self._exclusive_waiting == 0)
                self._shared += 1

    async def release(self, exclusive: bool) -> None:
        async with self._changed:
            if exclusive:
                self._exclusive = False
            else:
                self._shared -= 1
            self._changed.notify_all()

    @property
    def in_flight(self) -> int:
        """Probes holding the gate right now."""
        return self._shared + (1 if self._exclusive else 0)

    @property
    def exclusive_held(self) -> bool:
        return self._exclusive


class GatedProber:
    """A :class:`Prober` whose every send holds ``gate`` — exclusively for a check
    that reads response times, shared for the rest. ``inner`` keeps the chain
    walkable (detection/passes.py ``_chain``)."""

    def __init__(self, inner: Prober, gate: WireGate, *, exclusive: bool) -> None:
        self._inner = inner
        self._gate = gate
        self.exclusive = exclusive

    @property
    def inner(self) -> Prober:
        return self._inner

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        await self._gate.acquire(self.exclusive)
        try:
            return await self._inner.send(probe)
        finally:
            await self._gate.release(self.exclusive)
