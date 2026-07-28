"""NovaScan detection benchmark.

A labeled corpus of matched vulnerable/safe endpoints, a harness that runs the real
detection engine against it, and an OWASP-Benchmark-style scorecard (recall, false-
positive rate, Youden index). Run it with ``python -m benchmark``; it also backs the
CI regression gate in ``tests/test_benchmark.py``.
"""

from __future__ import annotations

from .corpus import CORPUS, Case
from .harness import CategoryScore, Scorecard, run_benchmark, serve_target
from .scorecard import render_markdown

__all__ = [
    "CORPUS",
    "Case",
    "CategoryScore",
    "Scorecard",
    "render_markdown",
    "run_benchmark",
    "serve_target",
]
