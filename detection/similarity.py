"""How alike two response bodies are, fast enough to run on every probe.

``similarity(a, b)`` is the share of the two texts that is common to both, in
characters: ``2 * LCS / (len(a) + len(b))``, where LCS is the length of their longest
common subsequence. 1.0 is identical, 0.0 shares nothing.

It replaced ``difflib.SequenceMatcher(autojunk=False).ratio()`` (2026-11-30). That
call is quadratic on page-sized text: 1-4 s of CPU for two 20 000-character pages,
and a scan runs on one event loop, so every comparison stopped *every* check —
nothing was sent while it ran. A deep scan of a news site spent 96 of its 265 minutes
sending no request at all, and a one-page local scan spent 79 % of its time inside
that call. This computes the exact LCS with a bit-parallel algorithm on Python's
big integers (Allison-Dix / Hyyrö): about 35 ms for the same two pages.

On the scale the checks read it — 0.95 "the same view", 0.90 "a different answer" —
it agrees with SequenceMatcher to about 0.01 (``tests/test_similarity.py``).
SequenceMatcher's matching blocks are themselves a common subsequence, so this is
never lower than the old figure: it can only call two pages *more* alike, so it never
invents a differential the old measure did not see. It differs on unrelated pages
(two articles in one template: ~0.77 here, ~0.25 there); both are far below any
threshold a check uses.
"""

from __future__ import annotations


def similarity(a: str, b: str) -> float:
    """``2 * LCS(a, b) / (len(a) + len(b))``; 1.0 for two empty strings."""
    if a == b:
        return 1.0
    total = len(a) + len(b)
    # A common prefix and suffix belong to every longest common subsequence, and
    # most comparisons are of near-identical pages: strip them so the bit-vectors
    # cover only the part that differs.
    shortest = min(len(a), len(b))
    prefix = 0
    while prefix < shortest and a[prefix] == b[prefix]:
        prefix += 1
    suffix = 0
    while suffix < shortest - prefix and a[len(a) - 1 - suffix] == b[len(b) - 1 - suffix]:
        suffix += 1
    a, b = a[prefix:len(a) - suffix], b[prefix:len(b) - suffix]
    common = prefix + suffix
    if a and b:
        common += _lcs_length(a, b)
    return 2.0 * common / total


def _lcs_length(a: str, b: str) -> int:
    """Length of the longest common subsequence, bit-parallel: one bit per character
    of the longer text, one pass of a few big-integer operations per character of the
    shorter one. A zero bit in ``v`` marks a position that extends the subsequence."""
    if len(a) < len(b):
        a, b = b, a
    masks: dict[str, int] = {}
    for i, ch in enumerate(a):
        masks[ch] = masks.get(ch, 0) | (1 << i)
    full = (1 << len(a)) - 1
    v = full
    for ch in b:
        u = v & masks.get(ch, 0)
        v = ((v + u) | (v - u)) & full
    return len(a) - v.bit_count()
