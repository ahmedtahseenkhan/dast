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
from urllib.parse import urlsplit

from detection.checks import (
    CommandInjectionCheck,
    CorsCheck,
    CsrfCheck,
    CsrfTokenStrengthCheck,
    CssInjectionCheck,
    HttpParameterPollutionCheck,
    IdorCheck,
    JwtActiveVerificationCheck,
    LdapInjectionCheck,
    MailHeaderInjectionCheck,
    MalformedInputCheck,
    NoSqlInjectionCheck,
    OobCommandInjectionCheck,
    OobSqlInjectionCheck,
    OpenRedirectCheck,
    PasswordResetAbuseCheck,
    PathTraversalCheck,
    ReflectedXssCheck,
    SqlInjectionCheck,
    SsrfCheck,
    SstiCheck,
    StoredXssCheck,
    UserEnumerationCheck,
    VerticalPrivEscCheck,
    WeakLockoutCheck,
    XxeCheck,
)
from oast import InMemoryCollaborator
from scanner.executor import Executor, FreshSessionProber
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import Authorization, ScopeConfig, ScopeManager, ScopeRule
from scanner.transport import ProbeRequest

from .corpus import CORPUS, Case

#: The two identities flow checks run as (benchmark/target_access.py): the scan's
#: primary session is the administrator, its second identity an ordinary member.
_PRIMARY = {"Authorization": "Bearer alice"}
_SECONDARY = {"Authorization": "Bearer bob"}

_LOCATIONS = {
    "query": InputLocation.QUERY,
    "body": InputLocation.BODY,
    "path": InputLocation.PATH,
}


@dataclass
class _Probers:
    """Everything a check may be constructed with, for one case."""

    primary: Executor
    secondary: Executor
    fresh: FreshSessionProber
    oast: InMemoryCollaborator


def _checks(kind: str, p: _Probers) -> list:
    """The checks the benchmark measures for one case shape, built fresh per case.

    Every measured check of a shape runs against every case of that shape, so a check
    firing on another class's endpoint counts against it as a false positive."""
    if kind == "active":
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
            LdapInjectionCheck(),
            NoSqlInjectionCheck(),
            HttpParameterPollutionCheck(),
            SsrfCheck(p.oast, poll_attempts=3, poll_delay=0.15),
            OobSqlInjectionCheck(p.oast, poll_attempts=3, poll_delay=0.15),
            OobCommandInjectionCheck(p.oast, poll_attempts=3, poll_delay=0.15),
            JwtActiveVerificationCheck(),
        ]
    if kind == "passive":
        return [CsrfCheck()]
    if kind == "site":
        # User enumeration before lockout: the lockout burst locks the probed account,
        # and a locked account answers every username alike.
        return [
            CsrfTokenStrengthCheck(fresh_prober=p.fresh),
            CorsCheck(),
            UserEnumerationCheck(),
            WeakLockoutCheck(),
            PasswordResetAbuseCheck(),
        ]
    if kind == "flow":
        return [
            XxeCheck(p.oast, poll_attempts=3, poll_delay=0.15),
            StoredXssCheck(),
            # The fresh-session prober carries no credentials: the anonymous caller.
            IdorCheck(secondary=p.secondary, anonymous=p.fresh),
            VerticalPrivEscCheck(secondary=p.secondary),
        ]
    raise ValueError(f"unknown case kind {kind!r}")


@dataclass(frozen=True)
class Reported:
    """One finding as the *report* would carry it: its rating after the scan's evidence
    gate, and whether its reproduction command can actually be run.

    Detection was the only thing scored, so a true positive rated Medium by the gate,
    or a POST finding whose ``curl`` had no body, passed every run (client engagement
    report, 2026-11-30). Both are measured here, on the same finding objects."""

    check_id: str
    severity: str  # after gate_by_evidence
    held_by_gate: bool
    repro_has_body: bool | None  # None: not a write with a payload, nothing to check


@dataclass(frozen=True)
class CaseResult:
    case: Case
    fired_check_ids: frozenset[str]  # checks that reported a finding on this case
    reported: tuple[Reported, ...] = ()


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


def _engine(base: str, headers: dict[str, str] | None = None) -> GuardedHttpEngine:
    # per_host_interval 0: localhost, no politeness pacing needed — keeps the run fast.
    return GuardedHttpEngine(_manager(base), per_host_interval_seconds=0.0, headers=headers)


def _about_case(finding, case: Case) -> bool:  # type: ignore[no-untyped-def]
    """Whether a finding is about this case's subject: its parameter for an input
    check, its page for a page, host or flow check (which report no parameter)."""
    if case.kind == "active":
        return finding.param == case.param
    # A flow check may report where the effect lands (stored XSS: the page that serves
    # the payload), so any of the case's own pages counts.
    return urlsplit(finding.target_url).path in {case.path, *case.pages}


async def _run_case(base: str, case: Case, oast: InMemoryCollaborator) -> CaseResult:
    url = f"{base}{case.path}"
    inp = InjectableInput(
        url=url,
        method=case.method,
        location=_LOCATIONS[case.location],
        name=case.param,
        example_value=case.example_value,
    )
    pages = [f"{base}{p}" for p in (case.pages or (case.path,))]
    fired: set[str] = set()
    about: list = []  # the findings about this case, for the report-side measures
    async with (
        _engine(base, _PRIMARY) as primary,
        _engine(base, _SECONDARY) as secondary,
        _engine(base) as fresh,
    ):
        probers = _Probers(Executor(primary), Executor(secondary),
                           FreshSessionProber(fresh), oast)
        for check in _checks(case.kind, probers):
            if case.kind == "active":
                if not check.applies_to(inp):
                    continue
                findings = await check.run(inp, probers.primary)
            elif case.kind == "passive":
                page = await probers.primary.send(ProbeRequest("GET", url))
                findings = check.inspect(page.transaction) if page.transaction else []
            elif case.kind == "site":
                findings = await check.scan(base, pages, probers.primary)
            else:
                inputs = [inp] if case.param else []
                findings = await check.run(inputs, pages, probers.primary)
            # By the ids the findings carry: one check may report several kinds
            # (password-reset-enumeration, -rate-limit, …), each its own category.
            fired |= {f.check_id for f in findings if _about_case(f, case)}
            about += [f for f in findings if _about_case(f, case)]
    return CaseResult(case, frozenset(fired), tuple(_reported(about)))


def _reported(findings: list) -> list[Reported]:  # type: ignore[type-arg]
    """The findings as the report presents them: through the scan's evidence gate, then
    the reproduction command."""
    from detection.provenance import gate_by_evidence
    from reports.reproduction import curl_command

    out: list[Reported] = []
    for f in gate_by_evidence(findings):
        tx = f.transaction
        sends_body = tx is not None and tx.method.upper() in {"POST", "PUT", "PATCH"}
        out.append(Reported(
            check_id=f.check_id,
            severity=str(f.severity).lower(),
            held_by_gate="severity_before_gate" in (f.evidence or {}),
            repro_has_body=("--data-raw" in curl_command(f)) if sends_body else None,
        ))
    return out


async def run_benchmark(base: str) -> Scorecard:
    """Run every case against the measured checks and score the results."""
    from . import target_auth, target_blind, target_injection

    # Logins count failures and the guestbook keeps entries; start every run clean.
    target_auth.reset()
    target_blind.reset()
    oast = InMemoryCollaborator(f"{base}/oast")
    target_injection.COLLABORATOR = oast  # the target records callbacks into it
    try:
        results = [await _run_case(base, case, oast) for case in CORPUS]
    finally:
        target_injection.COLLABORATOR = None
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
