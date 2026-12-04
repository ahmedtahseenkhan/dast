"""Reports read the scan's policy: a narrower policy is no evidence about what it left out.

Compliance marks a control not assessed when the policy ran none of its checks, and
caveats one it partly tested. A diff never calls a finding fixed when the current
scan's policy left out checks the baseline ran. The scan report names the policy.
"""

from __future__ import annotations

from datetime import UTC, datetime

from api import policies
from detection.catalog import catalog_ids
from reports import ScanReport, render_html
from reports.comparability import narrower
from reports.compliance import build_compliance_report
from reports.compliance.model import ControlStatus


def _report(stats: dict) -> ScanReport:
    t = datetime(2026, 12, 1, tzinfo=UTC)
    return ScanReport(
        scan_id="s1", target="app.example.com", seed_url="https://app.example.com/",
        status="completed", started_at=t, finished_at=t, generated_at=t, findings=[],
        stats=stats,
    )


def _stats(policy_id: str) -> dict:
    policy = policies.builtin(policy_id)
    return {"active": True, "authenticated": True, "dynamic": True, "profile": policy_id,
            "policy": policies.scan_summary(policy)}


def _control(report, standard: str, control_id: str):  # type: ignore[no-untyped-def]
    return next(c for c in report.get(standard).controls if c.control.id == control_id)


def test_a_control_none_of_whose_checks_ran_is_not_assessed() -> None:
    report = build_compliance_report(_report(_stats("xss")), ["owasp-top10"])
    crypto = _control(report, "owasp-top10", "A02")  # TLS, transport, JWT: none ran
    assert crypto.status is ControlStatus.NOT_ASSESSED
    assert any("Cross-site scripting" in r and "left out every check" in r
               for r in crypto.not_assessed_reasons)


def test_a_control_partly_tested_is_assessed_with_a_caveat() -> None:
    report = build_compliance_report(_report(_stats("xss")), ["owasp-top10"])
    injection = _control(report, "owasp-top10", "A03")
    assert injection.status is ControlStatus.NO_ISSUES
    assert any("CWE-89" in c for c in injection.coverage_caveats)


def test_a_full_policy_and_an_older_scan_change_nothing() -> None:
    full = build_compliance_report(_report(_stats("deep")), ["owasp-top10"])
    legacy = build_compliance_report(
        _report({"active": True, "authenticated": True, "dynamic": True}), ["owasp-top10"])
    for report in (full, legacy):
        assert report.coverage.policy_checks is None
        assert all(not any("scan policy" in r for r in c.not_assessed_reasons + c.coverage_caveats)
                   for c in report.get("owasp-top10").controls)


def test_the_compliance_policy_assesses_every_control_of_its_framework() -> None:
    for key in ("pci-dss", "cwe-top25", "owasp-api-top10"):
        report = build_compliance_report(_report(_stats(key)), [key])
        for control in report.get(key).controls:
            assert not any("scan policy" in r for r in control.not_assessed_reasons), (
                key, control.control.id)
            assert not any("scan policy" in c for c in control.coverage_caveats), (
                key, control.control.id)


def _scan(policy_id: str | None, recorded: bool = True) -> dict:
    result: dict = {}
    if policy_id and recorded:
        result["policy"] = policies.scan_summary(policies.builtin(policy_id))
    return {"profile": policy_id or "deep", "result": result, "active": True}


def test_a_narrower_policy_is_judged_finding_by_finding() -> None:
    """A focused scan's policy no longer makes the whole diff incomparable: a baseline
    finding whose check it ran can be fixed, one whose check it left out is not
    re-tested."""
    from detection import Finding, Severity
    from reports.comparability import Retest

    assert narrower(_scan("xss"), _scan("deep")) == []
    retest = Retest.of(_scan("xss"), [], [])
    assert retest.checks_run == policies.builtin("xss").enabled()

    def finding(check_id: str) -> Finding:
        return Finding(check_id=check_id, title=check_id, severity=Severity.HIGH,
                       confidence=0.9, cwe="CWE-79", target_url="https://a.example/")

    assert retest.reached(finding("reflected-xss"))
    assert not retest.reached(finding("sql-injection"))
    assert not retest.reached(finding("insecure-cookie"))  # security-headers did not run
    assert Retest.of(_scan("deep"), [], []).checks_run is None


def test_scans_recorded_before_policies_are_ranked_by_profile() -> None:
    assert narrower(_scan("light", recorded=False), _scan("deep", recorded=False)) == [
        "it used the light profile, the baseline scan the deep one"]
    assert narrower(_scan("deep", recorded=False), _scan("light", recorded=False)) == []
    # A current scan that recorded its checks is judged per finding, whatever the
    # baseline recorded; only an unrecorded current scan is ranked by its profile.
    assert narrower(_scan("xss"), _scan("deep", recorded=False)) == []
    assert narrower(_scan("xss", recorded=False), _scan("deep", recorded=False)) == [
        "it used the xss policy, the baseline scan the full one"]


def test_the_scan_report_names_the_policy_and_how_much_it_ran() -> None:
    html = render_html(_report(_stats("sqli")))
    ran = len(policies.builtin("sqli").enabled())
    assert f"SQL injection ({ran} of {len(catalog_ids())} checks)" in html
    full = render_html(_report(_stats("deep")))
    assert "Full scan" in full and "checks)" not in full.split("Full scan", 1)[1][:20]
