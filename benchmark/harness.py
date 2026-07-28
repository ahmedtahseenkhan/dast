"""Run the scanner against the labeled corpus and score it like OWASP Benchmark.

For every case we run the injection checks through the real scope-guarded engine and
compare what fired to the ground-truth label, then reduce the results to a per-category
confusion matrix and the standard metrics: recall (true-positive rate), false-positive
rate, precision, and the Youden index (TPR − FPR), which is the single number OWASP
Benchmark uses to score a tool. A perfect tool scores 1.0; guessing scores 0.0.

Each category is a binary classifier over the *whole* corpus, so a check firing on an
endpoint of a different class counts against it as a false positive — the honest way
to measure precision, not just recall.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from dataclasses import dataclass

from detection.checks import (
    CommandInjectionCheck,
    CssInjectionCheck,
    MailHeaderInjectionCheck,
    MalformedInputCheck,
    OpenRedirectCheck,
    PathTraversalCheck,
    ReflectedXssCheck,
    SqlInjectionCheck,
    SstiCheck,
)
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import Authorization, ScopeConfig, ScopeManager, ScopeRule

from .corpus import CORPUS, Case


def _checks() -> list:
    """The injection checks the benchmark measures. Instantiated fresh per run."""
    return [
        SqlInjectionCheck(),
        ReflectedXssCheck(),
        PathTraversalCheck(),
        CommandInjectionCheck(),
        SstiCheck(),
        OpenRedirectCheck(),
        CssInjectionCheck(),
        MailHeaderInjectionCheck(),
        MalformedInputCheck(),
    ]


@dataclass(frozen=True)
class CaseResult:
    case: Case
    fired_check_ids: frozenset[str]  # checks that reported a finding on this case


@dataclass(frozen=True)
class CategoryScore:
    category: str
    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def recall(self) -> float:  # true-positive rate
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0

    @property
    def fpr(self) -> float:  # false-positive rate
        return self.fp / (self.fp + self.tn) if (self.fp + self.tn) else 0.0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 1.0

    @property
    def youden(self) -> float:  # OWASP Benchmark score: TPR − FPR
        return self.recall - self.fpr


@dataclass(frozen=True)
class Scorecard:
    per_category: list[CategoryScore]
    results: list[CaseResult]

    @property
    def totals(self) -> CategoryScore:
        return CategoryScore(
            "overall",
            sum(c.tp for c in self.per_category),
            sum(c.fp for c in self.per_category),
            sum(c.fn for c in self.per_category),
            sum(c.tn for c in self.per_category),
        )

    @property
    def mean_youden(self) -> float:
        return (
            sum(c.youden for c in self.per_category) / len(self.per_category)
            if self.per_category
            else 0.0
        )


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextlib.contextmanager
def serve_target():  # type: ignore[no-untyped-def]
    """Run the benchmark target on localhost for the duration of the block."""
    import uvicorn

    from .target import app

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.time() + 15
        while time.time() < deadline and not getattr(server, "started", False):
            time.sleep(0.05)
        if not getattr(server, "started", False):
            raise RuntimeError("benchmark target did not start")
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def _manager(base: str) -> ScopeManager:
    host, _, port = base.split("//", 1)[1].partition(":")
    import datetime

    manager = ScopeManager(
        ScopeConfig(
            rules=(
                ScopeRule(host=host, schemes=frozenset({"http"}), ports=frozenset({int(port)})),
            )
        )
    )
    manager.restore_authorization(
        Authorization(
            target=host, authorized_by="benchmark",
            authorized_at=datetime.datetime.now(datetime.UTC),
            method="benchmark-attestation", note="labeled benchmark corpus",
        )
    )
    return manager


async def _run_case(base: str, case: Case, checks: list) -> CaseResult:
    inp = InjectableInput(
        url=f"{base}{case.path}",
        method="GET",
        location=InputLocation.QUERY,
        name=case.param,
        example_value=case.example_value,
    )
    fired: set[str] = set()
    # per_host_interval 0: localhost, no politeness pacing needed — keeps the run fast.
    async with GuardedHttpEngine(_manager(base), per_host_interval_seconds=0.0) as engine:
        prober = Executor(engine)
        for check in checks:
            if not check.applies_to(inp):
                continue
            findings = await check.run(inp, prober)
            if any(f.param == case.param for f in findings):
                fired.add(check.check_id)
    return CaseResult(case, frozenset(fired))


async def run_benchmark(base: str) -> Scorecard:
    """Run every case against the injection checks and score the results."""
    checks = _checks()
    results = [await _run_case(base, case, checks) for case in CORPUS]
    return _score(results)


def _score(results: list[CaseResult]) -> Scorecard:
    from .corpus import CATEGORY_CHECKS

    per_category: list[CategoryScore] = []
    for category, check_ids in sorted(CATEGORY_CHECKS.items()):
        tp = fp = fn = tn = 0
        for r in results:
            # Ground truth for this category: vulnerable AND of this exact class.
            is_positive = r.case.vulnerable and r.case.category == category
            flagged = bool(r.fired_check_ids & check_ids)
            if is_positive and flagged:
                tp += 1
            elif is_positive and not flagged:
                fn += 1
            elif not is_positive and flagged:
                fp += 1
            else:
                tn += 1
        per_category.append(CategoryScore(category, tp, fp, fn, tn))
    return Scorecard(per_category, results)
