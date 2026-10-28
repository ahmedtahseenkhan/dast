"""Deterministic finding prioritisation — the no-LLM triage assistant."""

from __future__ import annotations

from reports.prioritize import Priority, prioritize, rank


def _issue(**kw) -> dict:
    base = {
        "severity": "high",
        "cvss_score": 0.0,
        "verified": True,
        "requires_auth": None,
        "status": "new",
        "sla_breached": False,
        "age_days": 0,
        "occurrences": 1,
    }
    base.update(kw)
    return base


def test_verified_internet_reachable_critical_is_p1():
    p = prioritize(
        _issue(severity="critical", cvss_score=9.8, verified=True, requires_auth=False)
    )
    assert p.band == "P1"
    assert p.score >= 80
    assert "verified (reproducible evidence)" in p.factors
    assert "reachable without authentication" in p.factors


def test_unverified_discounts_below_verified():
    kw = dict(severity="high", cvss_score=7.5, requires_auth=True)
    hi = prioritize(_issue(verified=True, **kw))
    lo = prioritize(_issue(verified=False, **kw))
    assert lo.score < hi.score
    assert "unverified (needs confirmation)" in lo.factors


def test_cvss_preferred_over_band_when_present():
    # A high-band finding with a low real CVSS scores below a high-band one with a
    # high CVSS: the declared metric wins over the coarse band.
    low_cvss = prioritize(_issue(severity="high", cvss_score=4.0))
    high_cvss = prioritize(_issue(severity="high", cvss_score=8.5))
    assert high_cvss.score > low_cvss.score


def test_unscored_falls_back_to_band():
    p = prioritize(_issue(severity="critical", cvss_score=0.0))
    assert "critical severity (unscored)" in p.factors
    assert p.score > 0


def test_closed_verdict_sinks_to_bottom():
    for status in ("false_positive", "accepted_risk", "fixed"):
        p = prioritize(
            _issue(severity="critical", cvss_score=9.8, requires_auth=False, status=status)
        )
        assert p.score <= 5.0
        assert p.band == "P4"
        assert any(status.replace("_", " ") in f for f in p.factors)


def test_sla_breach_raises_priority():
    kw = dict(severity="medium", cvss_score=5.0)
    breached = prioritize(_issue(sla_breached=True, **kw))
    ontime = prioritize(_issue(sla_breached=False, **kw))
    assert breached.score > ontime.score
    assert "past remediation SLA" in breached.factors


def test_age_adds_urgency_only_past_thirty_days():
    fresh = prioritize(_issue(severity="low", cvss_score=3.0, age_days=5))
    old = prioritize(_issue(severity="low", cvss_score=3.0, age_days=120))
    assert old.score > fresh.score
    assert any("open" in f for f in old.factors)
    assert not any("open" in f for f in fresh.factors)


def test_severity_dominates_asset_criticality():
    # A low-severity finding on a critical asset must not outrank a critical finding
    # on a low-criticality asset. Severity is the dominant term by design.
    low_on_crit = prioritize(
        _issue(severity="low", cvss_score=3.0), asset_criticality="critical"
    )
    crit_on_low = prioritize(
        _issue(severity="critical", cvss_score=9.5), asset_criticality="low"
    )
    assert crit_on_low.score > low_on_crit.score


def test_deterministic():
    issue = _issue(severity="high", cvss_score=7.1, requires_auth=False, occurrences=4)
    assert prioritize(issue) == prioritize(issue)


def test_score_is_bounded():
    maxed = prioritize(
        _issue(
            severity="critical", cvss_score=10.0, verified=True, requires_auth=False,
            sla_breached=True, age_days=999, occurrences=50,
        ),
        asset_criticality="critical",
    )
    assert 0.0 <= maxed.score <= 100.0


def test_rank_sorts_highest_first_and_does_not_mutate():
    issues = [
        _issue(severity="low", cvss_score=3.0),
        _issue(severity="critical", cvss_score=9.8, requires_auth=False),
        _issue(severity="medium", cvss_score=5.0),
    ]
    original = [dict(i) for i in issues]
    ranked = rank(issues)
    scores = [r["priority"]["score"] for r in ranked]
    assert scores == sorted(scores, reverse=True)
    assert ranked[0]["severity"] == "critical"
    assert "priority" not in issues[0]  # inputs untouched
    assert issues == original


def test_rank_uses_worst_asset_criticality():
    issue = _issue(severity="high", cvss_score=7.0, workspace_ids=["ws-pay", "ws-blog"])
    ranked = rank([issue], asset_criticality={"ws-pay": "critical", "ws-blog": "low"})
    assert any("critical-criticality asset" in f for f in ranked[0]["priority"]["factors"])


def test_priority_to_dict_round_trips():
    p = Priority(score=72.0, band="P2", factors=["a", "b"])
    assert p.to_dict() == {"score": 72.0, "band": "P2", "factors": ["a", "b"]}


def test_anonymous_reach_does_not_lift_trivial_above_serious():
    # Regression: a flat +12 "no login needed" bonus scored a verified LOW missing
    # header (37.1) above an unverified HIGH behind a login (33.8), and put the
    # header in the same band as a verified HIGH XSS. Exposure now scales with
    # technical severity, so circumstance can't invert a severity gap this large.
    trivial_anon = prioritize(
        _issue(severity="low", cvss_score=3.1, verified=True, requires_auth=False)
    )
    unverified_high = prioritize(
        _issue(severity="high", cvss_score=6.5, verified=False, requires_auth=True)
    )
    verified_high = prioritize(
        _issue(severity="high", cvss_score=7.4, verified=True, requires_auth=True)
    )
    assert unverified_high.score > trivial_anon.score
    assert verified_high.band != trivial_anon.band
