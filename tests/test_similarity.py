"""The page comparison every differential check reads (detection/similarity.py).

It replaced difflib's SequenceMatcher(autojunk=False), which took 1-4 s of CPU per pair
of page-sized bodies and stopped the whole scan while it ran: a news-site scan sent
nothing for 96 of its 265 minutes (2026-11-30). These pin both halves of the swap: the
numbers the checks' thresholds read are the same, and the time is not.
"""

from __future__ import annotations

import random
import string
import time
from difflib import SequenceMatcher

import pytest

from detection.checks._diff import ratio
from detection.signed_in import similarity as view_similarity
from detection.similarity import similarity
from scanner.transport import HttpTransaction

_rng = random.Random(7)
_WORDS = ["".join(_rng.choices(string.ascii_lowercase, k=_rng.randint(2, 9))) for _ in range(300)]
_URDU = ["".join(_rng.choices("ابپتٹثجچحخدڈذرڑزژسشصضطظعغفقکگلمنوہھیے", k=_rng.randint(2, 7)))
         for _ in range(300)]
_HEAD = "<!doctype html><html><head><title>News</title></head><body><nav>menu</nav><ul>"


def _rows(seed: int, n: int, vocab: list[str]) -> list[str]:
    r = random.Random(seed)
    return [f'<li class="post-item"><a class="post-link" href="/news/{r.randint(1, 9999)}">'
            f'{" ".join(r.choices(vocab, k=7))}</a><span class="date">2026-11-{r.randint(10, 28)}'
            "</span></li>" for _ in range(n)]


def _page(rows: list[str]) -> str:
    return (_HEAD + "".join(rows))[:20000]


def _old(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b, autojunk=False).ratio()


_BASE = _rows(1, 300, _WORDS)
_URDU_BASE = _rows(5, 300, _URDU)
# Pairs the checks actually compare: the same page re-rendered, a true condition that
# drops a row, a false condition that empties the list, a partly different listing.
PAIRS = {
    "identical": (_page(_BASE), _page(_BASE)),
    "token changed": (_page(_BASE), _page(_BASE).replace("menu", "menu x9f", 1)),
    "one row removed": (_page(_BASE), _page(_BASE[:40] + _BASE[41:])),
    "10% rows changed": (_page(_BASE), _page(
        [b if i % 10 else _rows(i, 1, _WORDS)[0] for i, b in enumerate(_BASE)])),
    "30% rows changed": (_page(_BASE), _page(
        [b if i % 3 else _rows(i + 500, 1, _WORDS)[0] for i, b in enumerate(_BASE)])),
    "results vs empty": (_page(_BASE), _HEAD + "<li>No results found</li></ul>"),
    "urdu 10% changed": (_page(_URDU_BASE), _page(
        [b if i % 10 else _rows(i + 9, 1, _URDU)[0] for i, b in enumerate(_URDU_BASE)])),
}


@pytest.mark.parametrize("name", list(PAIRS))
def test_agrees_with_the_old_measure_where_the_thresholds_read_it(name: str) -> None:
    a, b = PAIRS[name]
    old, new = _old(a, b), similarity(a, b)
    # Never lower: SequenceMatcher's matches are a common subsequence, so the longest
    # one is at least as long. A page never reads as more different than it did.
    assert new >= old - 1e-9
    # And on the band the checks decide on (0.90 / 0.95), the same verdict.
    if old >= 0.85:
        assert new - old <= 0.015, (old, new)
        assert (old >= 0.95) == (new >= 0.95) and (old >= 0.90) == (new >= 0.90)
    else:
        assert new < 0.90  # a real difference stays a difference


def test_two_unrelated_pages_stay_far_below_any_threshold() -> None:
    a, b = _page(_BASE), _page(_rows(2, 300, _WORDS))
    assert similarity(a, b) < 0.85
    a, b = _page(_URDU_BASE), _page(_rows(4, 300, _URDU))
    assert similarity(a, b) < 0.85


def test_edges() -> None:
    assert similarity("", "") == 1.0
    assert similarity("abc", "") == 0.0
    assert similarity("abc", "abc") == 1.0
    assert similarity("abcd", "abxd") == pytest.approx(0.75)
    assert similarity("xabcy", "abc") == pytest.approx(0.75)


def test_a_page_sized_comparison_does_not_stall_the_scan() -> None:
    # The old call took 1-4 s here, on the scan's only thread. 0.5 s is a generous
    # ceiling for slow CI; it measures ~35 ms.
    a = _page(_BASE)
    b = _page(_rows(2, 300, _WORDS))
    small_alphabet = "".join(random.Random(3).choices('<>/=" divclasspanhref', k=20000))
    other = "".join(random.Random(4).choices('<>/=" divclasspanhref', k=20000))
    for x, y in ((a, b), (small_alphabet, other)):
        started = time.perf_counter()
        similarity(x, y)
        assert time.perf_counter() - started < 0.5


def test_the_differential_helpers_use_it() -> None:
    a, b = PAIRS["30% rows changed"]
    assert ratio(a, b) == similarity(a, b)
    ta = HttpTransaction("GET", "https://app/", 200, {}, a, 1.0)
    tb = HttpTransaction("GET", "https://app/", 200, {}, b, 1.0)
    assert view_similarity(ta, tb) == pytest.approx(similarity(a, b), abs=0.02)
