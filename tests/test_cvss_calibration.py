"""Every finding's CVSS score sits in its own severity's band (severity-calibration.md).

The engine stamped each check's one CVSS constant on every finding the check made,
whatever severity branch fired, and 46 of 81 class constants disagreed with the
check's own severity: a Low "JWT without exp" carried 9.8, a Low wildcard CORS header
7.4, a Medium lockout gap 7.4 as if accounts had been taken, a version banner 5.3.
Reports then explained the gap away on most findings ("CVSS rates this class Medium
in the abstract…"). detection/scoring.py calibrates the score per finding; these
tests hold the whole registry to it. tests/conftest.py checks every finding any test
makes the scanner produce.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

import detection.cvss as cv
from detection import Finding, Severity
from detection.orchestrator import build_default_engine
from detection.scoring import _BY_BRANCH, BRANCHES, RATED_APART, agrees, band, calibrated
from reports.html_report import _cvss_cell
from tests._emitted import emitted_branches, emitted_ids


def _registry() -> list:
    eng = build_default_engine(oast=MagicMock(), idor_secondary=MagicMock(),
                               dom_renderer=MagicMock(), allow_destructive=True,
                               profile="deep", site_type="web", api_operations=[MagicMock()],
                               anonymous_prober=MagicMock(), graphql_schema={"x": 1})
    seen: dict[str, object] = {}
    for check in (*eng.active_checks, *eng.passive_checks, *eng.site_checks,
                  *eng.flow_checks):
        seen.setdefault(check.check_id, check)
    return list(seen.values())


def _f(check: str, sev: Severity, metrics: cv.CvssMetrics | None) -> Finding:
    return Finding(check_id=check, title=f"{check} title", severity=sev, confidence=0.9,
                   cwe="CWE-200", target_url="https://app.example.com/", cvss=metrics)


# ---------------------------------------------------------------- the registry
def test_the_registry_is_not_empty() -> None:
    assert len(_registry()) >= 75 and len(emitted_branches()) >= 60


@pytest.mark.parametrize("check", _registry(), ids=lambda c: c.check_id)
def test_each_check_scores_its_own_severity(check) -> None:  # type: ignore[no-untyped-def]
    sev = str(check.severity)
    assert agrees(check.check_id, sev, check.cvss), (
        f"{check.check_id} is {sev} but its class vector scores {check.cvss.score} "
        f"({check.cvss.rating}); give it a preset in its band")


def test_every_literal_branch_scores_its_own_severity() -> None:
    """Branches no test reaches are read from the source: the severity a finding is
    built with, and the vector it carries or inherits."""
    misses = []
    for cid, sev, name, where in emitted_branches():
        metrics = getattr(cv, name, None)
        if sev == "info" or not isinstance(metrics, cv.CvssMetrics):
            continue  # a note scores nothing (Finding.__post_init__); non-literal vectors
        scored = calibrated(cid, sev, metrics)
        if not agrees(cid, sev, scored):
            misses.append(f"{where}: {cid} at {sev} scores {scored.score} ({scored.rating})")
    assert not misses, "\n".join(misses)


def test_each_branch_vector_sits_in_its_band() -> None:
    for (cid, sev), metrics in _BY_BRANCH.items():
        assert band(metrics) == sev, f"{cid}/{sev} scores {metrics.score} ({metrics.rating})"


def test_no_branch_or_exception_is_dead() -> None:
    dead = ({cid for cid, _ in BRANCHES} | set(RATED_APART)) - emitted_ids()
    assert not dead, f"no longer emitted, remove from detection/scoring.py: {sorted(dead)}"


def test_an_exception_is_kept_only_where_the_bands_really_differ() -> None:
    checks = {c.check_id: c for c in _registry()}
    for cid in RATED_APART:
        if cid in checks:
            assert band(checks[cid].cvss) != str(checks[cid].severity), (
                f"{cid} agrees now; drop it from RATED_APART")


# ------------------------------------------------- the cases severity-calibration.md lists
def test_a_branch_no_longer_inherits_the_class_score() -> None:
    no_exp = _f("jwt-weakness", Severity.LOW, cv.AUTH_BYPASS)
    assert no_exp.cvss_score < 4.0                      # it was 9.8
    wildcard = _f("cors-misconfiguration", Severity.LOW, cv.CORS_MISCONFIG)
    assert wildcard.cvss.rating == "Low"                # it was 7.4
    token = _f("session-token-entropy", Severity.HIGH, cv.CREDENTIAL_ATTACK_ENABLER)
    assert token.cvss.rating == "High"


def test_one_weakness_has_one_rating_whatever_the_route() -> None:
    checks = {c.check_id: c for c in _registry()}
    sqli, oob = checks["sql-injection"], checks["sql-injection-oob"]
    assert sqli.severity == oob.severity == Severity.CRITICAL
    assert sqli.cvss == oob.cvss
    forged = _f("jwt-weakness", Severity.CRITICAL, cv.CONDITIONAL_TAKEOVER)
    assert forged.cvss == checks["jwt-signature-not-verified"].cvss


def test_gaps_and_hints_are_scored_on_what_was_shown() -> None:
    checks = {c.check_id: c for c in _registry()}
    for cid in ("weak-lockout", "weak-password-policy", "registration-weaknesses",
                "password-reset-abuse"):
        assert checks[cid].cvss.score < 7.0, cid       # 7.4 scored them as takeovers
    assert checks["otp-no-rate-limit"].cvss.availability is cv.Impact.NONE
    assert checks["ssti"].cvss.score < 9.0              # evaluation is not execution
    for cid in ("server-version-disclosure", "html-comment-disclosure",
                "internal-ip-disclosure", "path-disclosure", "error-message-disclosure"):
        assert checks[cid].cvss.score < 4.0, cid        # banners and comments rate Low


def test_stored_findings_read_back_calibrated() -> None:
    # A finding saved before calibration still carries the class's 9.8.
    stored = _f("jwt-weakness", Severity.LOW, cv.from_vector(cv.AUTH_BYPASS.vector))
    assert stored.cvss == cv.MINOR_EXPOSURE


# -------------------------------------------------------------------- the report
def test_the_report_no_longer_explains_a_mismatch_away() -> None:
    no_exp = _f("jwt-weakness", Severity.LOW, cv.AUTH_BYPASS)
    assert "in the abstract" not in _cvss_cell(no_exp, no_exp.severity)
    xss = _f("reflected-xss", Severity.HIGH, cv.REFLECTED_XSS)
    cell = _cvss_cell(xss, xss.severity)
    assert "6.1" in cell and "own reflected-XSS example scores 6.1" in cell
    assert "in the abstract" not in cell
