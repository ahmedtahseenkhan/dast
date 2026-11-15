"""Comparing two groups of response times without reading the scan's own drift.

The password-reset timing test took every sample for one address, then every sample
for the other. Latency that rises over a run — the engine's backoff after a throttle,
a target warming up or tiring, a shared network path filling — then separated the two
groups by their order alone, and "every slow sample above every fast one" held for
addresses the server treats identically (checks-auth-session.md; audit RC3).

:func:`interleaved` takes the samples in pairs, one from each group, swapping which
goes first in every pair (A B, B A, A B, …), so drift lands on both groups alike.
:func:`separated` then asks for the difference inside every pair, not only between
the groups' medians and ranges: a ramp shifts both members of a pair together and
leaves no consistent in-pair gap.
"""

from __future__ import annotations

import statistics
from collections.abc import Awaitable, Callable

Sample = Callable[[], Awaitable[float | None]]


async def interleaved(first: Sample, second: Sample, pairs: int,
                      ) -> tuple[list[float], list[float]] | None:
    """``pairs`` samples of each group, taken alternately and in swapped order. None if
    any sample could not be taken."""
    a: list[float] = []
    b: list[float] = []
    for i in range(pairs):
        order = (first, second) if i % 2 == 0 else (second, first)
        x, y = await order[0](), await order[1]()
        if x is None or y is None:
            return None
        if i % 2 == 0:
            a.append(x)
            b.append(y)
        else:
            a.append(y)
            b.append(x)
    return a, b


def separated(a: list[float], b: list[float], min_delta_ms: float) -> bool:
    """True when one group is consistently slower than the other: the medians are at
    least ``min_delta_ms`` apart, the groups do not overlap, and every pair differs
    the same way by at least half that."""
    if not a or len(a) != len(b):
        return False
    a_slower = statistics.median(a) >= statistics.median(b)
    slow, fast = (a, b) if a_slower else (b, a)
    if statistics.median(slow) - statistics.median(fast) < min_delta_ms:
        return False
    if min(slow) <= max(fast):
        return False
    return all(s - f >= min_delta_ms / 2 for s, f in zip(slow, fast, strict=True))
