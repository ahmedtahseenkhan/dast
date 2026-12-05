"""How the browser checks (DOM XSS, client storage, postMessage) spend their time.

A browser check loads a page per target, and every load ends with the wait for the
page's own script to settle (network idle, then a short pause: ~0.8 s for a page that
finished loading in 12 ms, more on a real site). Run one target after another, and
outside the prober the scan's limits are enforced on, those checks took the whole of
a scan's time: 136 page loads, 117 of 120 seconds, and the input tests — SQL
injection, XSS, command injection — never ran (2026-11-30). On a slow server the same
checks ran hours past the scan's limit.

:func:`run_targets` changes *when* each target runs, never *what* it does:

* **A few at a time.** Each target's work is unchanged — the same payloads, in the
  same order, each with the full settle wait — but up to
  :func:`browser_concurrency` targets load side by side, each in its own browser
  context. Same probes, same verdicts, less wall time.
* **Within the scan's limits.** Before each target it asks the pass clock and the
  scan's governor (:func:`detection.passes.out_of_time`). Out of time, it stops
  starting new targets and the check hands back what it found, marked unfinished, so
  the input tests get their share and the catch-up turn resumes the rest.
* **Resumable.** What a target produced is kept per scan, so the catch-up turn
  carries on from the first target that never ran instead of loading the finished
  ones again.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable, Hashable
from contextvars import ContextVar
from typing import Any

from ..passes import PassClock, _chain, out_of_time, yield_pass

#: Browser targets loaded at once, by default. Each is one page in its own context
#: on the target, so this is also how many page loads the target sees together.
_DEFAULT_CONCURRENCY = 3
_MAX_CONCURRENCY = 8


#: This scan's own setting, set by the scan runner for the run (see
#: detection/wire.py SCAN_ACTIVE_CONCURRENCY for why a context variable).
SCAN_BROWSER_CONCURRENCY: ContextVar[int | None] = ContextVar(
    "scan_browser_concurrency", default=None)


def browser_concurrency() -> int:
    """This scan's setting, else ``DAST_BROWSER_CONCURRENCY`` (1-8), else the default.
    1 is the old one-at-a-time behaviour."""
    own = SCAN_BROWSER_CONCURRENCY.get()
    if own is not None:
        return min(max(int(own), 1), _MAX_CONCURRENCY)
    raw = os.environ.get("DAST_BROWSER_CONCURRENCY", "").strip()
    try:
        value = int(raw) if raw else _DEFAULT_CONCURRENCY
    except ValueError:
        return _DEFAULT_CONCURRENCY
    return min(max(value, 1), _MAX_CONCURRENCY)


class TargetMemo:
    """What each target produced, for the scan the check is running in. A check
    instance belongs to one engine, but a test (or a re-run) can drive the same
    engine twice: the memo is tied to the run's pass clock, a new object per run,
    and starts empty when that changes."""

    def __init__(self) -> None:
        self._clock: object | None = None
        self.done: dict[Hashable, Any] = {}

    def for_run(self, prober: object) -> dict[Hashable, Any]:
        clock = next((p for p in _chain(prober) if isinstance(p, PassClock)), None)
        if clock is None or clock is not self._clock:
            self._clock = clock
            self.done = {}
        return self.done


async def run_targets(
    targets: list[tuple[Hashable, Callable[[], Awaitable[Any]]]],
    prober: object,
    memo: TargetMemo,
) -> tuple[list[tuple[Hashable, Any]], bool]:
    """Run each ``(key, job)`` not already done in this run; return the results of
    the ones that ran *now*, in ``targets`` order, and whether any were left for
    lack of time. A job that raises counts as done with result None (a render
    error is "nothing found", as before). When some were left, the pass is told to
    come back to this check (:func:`detection.passes.yield_pass`)."""
    done = memo.for_run(prober)
    pending = [(key, job) for key, job in targets if key not in done]
    if not pending:
        return [], False
    gate = asyncio.Semaphore(browser_concurrency())
    fresh: dict[Hashable, Any] = {}
    left = False

    async def one(key: Hashable, job: Callable[[], Awaitable[Any]]) -> None:
        nonlocal left
        async with gate:
            if out_of_time(prober):
                left = True
                return
            try:
                result = await job()
            except Exception:  # noqa: BLE001 — a render error is "nothing found"
                result = None
            done[key] = fresh[key] = result

    await asyncio.gather(*(one(key, job) for key, job in pending))
    if left:
        yield_pass(prober)
    return [(key, fresh[key]) for key, _ in pending if key in fresh], left
