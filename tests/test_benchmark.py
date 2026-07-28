"""The detection benchmark as a CI regression gate.

This runs the real engine against the labeled corpus and fails if detection quality
regresses in either direction — a payload change that stops finding a vulnerability
(recall drops) or one that starts crying wolf on safe code (a false positive). A
number moving is a failing test, which is the whole point of keeping a benchmark:
"we still find SQLi" stops being a feeling and becomes an assertion.

The benchmark is deterministic (local target, no network), so the thresholds are
tight. The zero-false-positive assertion mirrors the project's standing rule that the
safe corpus must never produce a finding.
"""

from __future__ import annotations

from benchmark import run_benchmark, serve_target

# Minimum aggregate recall. 1.0 today; the small margin lets a genuinely harder case
# be added later without a green run flipping red, while any real detection
# regression (losing a whole class) drops well below this.
_MIN_RECALL = 0.90
# The scanner must not flag correctly-defended endpoints. Non-negotiable, so: zero.
_MAX_FALSE_POSITIVES = 0
_MIN_MEAN_YOUDEN = 0.90


async def test_detection_benchmark_meets_thresholds() -> None:
    with serve_target() as base:
        scorecard = await run_benchmark(base)

    totals = scorecard.totals
    false_positives = [
        (r.case.name, sorted(r.fired_check_ids))
        for r in scorecard.results
        if r.fired_check_ids and not r.case.vulnerable
    ]
    missed = [
        r.case.name
        for r in scorecard.results
        if r.case.vulnerable and not (r.fired_check_ids & r.case.detects)
    ]

    assert len(false_positives) <= _MAX_FALSE_POSITIVES, (
        f"scanner flagged correctly-defended endpoints (false positives): "
        f"{false_positives}"
    )
    assert totals.recall >= _MIN_RECALL, (
        f"recall {totals.recall:.2f} < {_MIN_RECALL}; vulnerabilities went undetected: "
        f"{missed}"
    )
    assert scorecard.mean_youden >= _MIN_MEAN_YOUDEN, (
        f"mean Youden {scorecard.mean_youden:.3f} < {_MIN_MEAN_YOUDEN}"
    )


async def test_benchmark_corpus_is_balanced() -> None:
    """A benchmark with no safe cases measures recall only and says nothing about
    precision. Guard that the corpus keeps both."""
    from benchmark import CORPUS

    vulnerable = [c for c in CORPUS if c.vulnerable]
    safe = [c for c in CORPUS if not c.vulnerable]
    assert len(vulnerable) >= 6
    assert len(safe) >= 6, "precision is untestable without safe cases"
