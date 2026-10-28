"""Remediation forecast: Kaplan–Meier over the triage history — checked against a
textbook dataset and hand-worked cases, and honest when history is too thin."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from reports.forecast import build_forecast, kaplan_meier

NOW = datetime(2026, 10, 28, 12, 0, tzinfo=UTC)


def _days_ago(n: float) -> datetime:
    return NOW - timedelta(days=n)


class _Book:
    """Builds issue dicts and triage history rows the way list_issues and
    triage_history_for return them."""

    def __init__(self) -> None:
        self.issues: list[dict] = []
        self.history: list[dict] = []

    def add(self, sev: str, opened_days_ago: float, *, fixed_after: float | None = None,
            closed_as: str | None = None, closed_after: float | None = None,
            due_in: float | None = None, reopened_after: float | None = None) -> str:
        fp = f"fp{len(self.issues)}"
        first = _days_ago(opened_days_ago)
        status = "new"
        if fixed_after is not None:
            self.history.append({"fingerprint": fp, "status": "fixed",
                                 "at": first + timedelta(days=fixed_after)})
            status = "fixed"
        if closed_as is not None:
            self.history.append({"fingerprint": fp, "status": closed_as,
                                 "at": first + timedelta(days=closed_after or 0)})
            status = closed_as
        if reopened_after is not None:
            self.history.append({"fingerprint": fp, "status": "confirmed",
                                 "at": first + timedelta(days=reopened_after)})
            status = "confirmed"
        last = max((h["at"] for h in self.history if h["fingerprint"] == fp), default=None)
        self.issues.append({
            "fingerprint": fp, "title": f"{sev} issue", "severity": sev,
            "target_url": "https://app.example.com/", "first_seen": first, "status": status,
            "updated_at": last, "sla_due": NOW + timedelta(days=due_in) if due_in is not None
            else None,
        })
        return fp

    def forecast(self, **kw):  # type: ignore[no-untyped-def]
        return build_forecast(self.issues, self.history, now=NOW, **kw)


# --------------------------------------------------------------- estimator
def test_kaplan_meier_matches_the_textbook() -> None:
    # Gehan's 6-MP leukaemia remission times ("+" = censored), the standard KM example.
    raw = "6 6 6 6+ 7 9+ 10 10+ 11+ 13 16 17+ 19+ 20+ 22 23 25+ 32+ 32+ 34+ 35+".split()
    km = kaplan_meier([(float(x.rstrip("+")), not x.endswith("+")) for x in raw])
    assert [round(s, 3) for s in km.surv] == [0.857, 0.807, 0.753, 0.690, 0.627, 0.538, 0.448]
    assert km.first_below(0.5) == 23.0
    assert (km.events, km.censored) == (9, 12)


# ----------------------------------------------------------- hand-worked case
@pytest.fixture
def book() -> _Book:
    b = _Book()
    for d in (10, 20, 30, 40):
        b.add("high", 100, fixed_after=d)
    b.open_fp = b.add("high", 25, due_in=5)  # type: ignore[attr-defined]  # 30-day SLA
    return b


def test_model_median_and_p80(book: _Book) -> None:
    (high,) = [m for m in book.forecast().models if m.severity == "high"]
    assert (high.basis, high.events, high.censored) == ("severity", 4, 1)
    assert (high.median_days, high.p80_days) == (30.0, 40.0)


def test_breach_probability_is_conditioned_on_age(book: _Book) -> None:
    (issue,) = book.forecast().issues
    # S(25) = 0.6, S(30) = 0.3  ->  P(miss | open 25 days) = 0.5
    assert issue.p_breach == 0.5 and issue.band == "likely"
    assert issue.predicted_fix == (NOW + timedelta(days=5)).date().isoformat()


def test_still_open_slow_issues_are_not_ignored() -> None:
    b = _Book()
    for d in (5, 6, 7):
        b.add("high", 200, fixed_after=d)
    for _ in range(5):
        b.add("high", 100)  # open for 100 days and counting
    (high,) = b.forecast().models
    # A naive mean of fixed issues says 6 days. Most highs are in fact still open at
    # 100 days, so the median is not reached — reported as "more than", not invented.
    assert high.median_days is None and high.longest_days == 7.0


def test_thin_severity_borrows_the_pooled_curve() -> None:
    b = _Book()
    b.add("high", 50, fixed_after=10)
    for d in (5, 15, 25):
        b.add("low", 50, fixed_after=d)
    models = {m.severity: m for m in b.forecast().models}
    assert models["low"].basis == "severity" and models["high"].basis == "pooled"
    assert any("use the curve of all severities" in n for n in b.forecast().notes)


def test_not_enough_history_says_so_and_still_flags_overdue() -> None:
    b = _Book()
    b.add("high", 50, fixed_after=10)
    b.add("high", 40, due_in=-10)  # deadline already passed
    b.add("medium", 10, due_in=80)
    f = b.forecast()
    assert any("Not enough history" in n for n in f.notes)
    assert {i.band for i in f.issues} == {"overdue", "unknown"}
    assert all(i.p_breach is None for i in f.issues)


def test_no_deadline_band() -> None:
    b = _Book()
    for d in (1, 2, 3):
        b.add("info", 30, fixed_after=d)
    b.add("info", 2)
    assert b.forecast().issues[0].band == "no_deadline"


def test_false_positive_is_not_a_fix_and_reopened_counts_as_open() -> None:
    b = _Book()
    for d in (10, 20, 30):
        b.add("high", 100, fixed_after=d)
    b.add("high", 100, closed_as="false_positive", closed_after=2)
    b.add("high", 60, closed_as="accepted_risk", closed_after=5, reopened_after=10, due_in=10)
    f = b.forecast()
    (high,) = f.models
    assert high.events == 3  # the false positive is censored, not counted as fixed
    assert len(f.issues) == 1 and f.issues[0].age_days == 60.0


def test_ordering_puts_overdue_and_likely_first(book: _Book) -> None:
    book.add("high", 1, due_in=29)
    book.add("high", 40, due_in=-10)
    bands = [i.band for i in book.forecast().issues]
    assert bands[0] == "overdue" and bands[1] == "likely"


# ----------------------------------------------------------------- backlog
def test_backlog_clears() -> None:
    b = _Book()
    for i in range(16):  # 16 closed in the last 8 weeks
        b.add("low", 100 + i, fixed_after=100 + i - 10)
    for i in range(8):  # 8 new in the last 8 weeks, still open
        b.add("low", 5 + i)
    for _ in range(2):
        b.add("low", 200)
    flow = b.forecast().flow
    assert (flow.arrivals_per_week, flow.closures_per_week, flow.open_now) == (1.0, 2.0, 10)
    assert flow.clears_in_weeks == 10.0
    assert flow.projected == {"4w": 6, "8w": 2, "12w": 0}
    assert "clears in about 10 weeks" in flow.sentence


def test_backlog_grows() -> None:
    b = _Book()
    for i in range(16):
        b.add("low", 3 * i + 1)
    flow = b.forecast().flow
    assert flow.clears_in_weeks is None and "grows by about 2.0 a week" in flow.sentence


# --------------------------------------------------------------------- API
def test_forecast_route() -> None:
    apimain.state = AppState(audit_path=None)
    st = apimain.state
    findings = [
        Finding(check_id=f"c{i}", title=f"t{i}", severity=Severity.HIGH, confidence=1.0,
                cwe="CWE-0", target_url="https://app.example.com/") for i in range(5)
    ]
    st.repo.create_scan({"id": "s1", "seed_url": "https://app.example.com/",
                         "target": "app.example.com", "status": "completed",
                         "created_at": _days_ago(60), "result": {}})
    st.repo.save_findings("s1", findings, seen_at=_days_ago(60))
    for f, d in zip(findings[:3], (10, 20, 30), strict=True):
        st.repo.set_triage(f.fingerprint, "fixed", "", "dev", _days_ago(60 - d))
    body = TestClient(apimain.app).get("/metrics/forecast?limit=1").json()
    assert body["models"][0]["severity"] == "high" and body["models"][0]["events"] == 3
    assert body["issues_total"] == 2 and len(body["issues"]) == 1
    assert body["summary"]["overdue"] == 2  # 60 days open against a 30-day SLA


def test_nearly_flat_backlog_is_called_steady_not_cleared() -> None:
    b = _Book()
    for i in range(17):  # 17 closed in 8 weeks …
        b.add("low", 100 + i, fixed_after=100 + i - 10)
    for i in range(16):  # … against 16 new: 0.125 a week net, "clears in 112 weeks"
        b.add("low", 3 * i + 1)
    flow = b.forecast().flow
    assert flow.clears_in_weeks is None and "holding steady" in flow.sentence


def test_deadline_beyond_any_fix_on_record_is_unknown_not_certain() -> None:
    b = _Book()
    for d in (5, 10, 15):
        b.add("low", 300, fixed_after=d)
    b.add("low", 100, due_in=80)  # 180-day SLA; the slowest low fix ever took 15 days
    (issue,) = b.forecast().issues
    assert issue.band == "unknown" and issue.p_breach is None


def test_beyond_history_is_on_track_when_even_the_upper_bound_is_small() -> None:
    b = _Book()
    for d in (2, 3, 4, 5, 6, 7, 8, 9, 10):
        b.add("low", 300, fixed_after=d)
    b.add("low", 300)  # one slow one keeps S(last) above zero: S(10) = 0.1
    b.add("low", 1, due_in=179)
    fresh = next(i for i in b.forecast().issues if i.age_days == 1.0)
    # S(10)/S(1) = 0.1 / 1.0 bounds the chance to miss below the at-risk line.
    assert fresh.band == "on_track" and fresh.p_breach is None
