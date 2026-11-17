"""A scan that did not finish never reads as clean (report-claims R18, R34, R36).

A failed, stopped, cancelled, session-lost or unreachable scan with no findings used
to read "Clean" in the HTML report, "No issues confirmed" in the brief, "No gaps
observed" in compliance, a passing JUnit case, "found no vulnerabilities" in the
e-mail, "completed" in chat notifications, and "clean" on the dashboard. A light
scan counted as an active assessment, and "Nothing changed since the previous scan"
was printed with baseline findings this scan never re-tested.

Every surface now reads one rule, :func:`reports.completeness.scan_completeness`.
These tests pin the rule and each surface that decides "clean".
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from api.schemas import ScanOut
from api.state import AppState
from detection import Finding, Severity
from integrations.notifications import build_slack_payload, summarise_event
from integrations.report_delivery import render_report_summary
from reports import ScanDiff, ScanReport, render_html, to_json, to_junit, to_sarif
from reports.completeness import scan_completeness
from reports.compliance import build_compliance_report, render_compliance_html
from reports.compliance.json_report import to_compliance_json
from reports.compliance.model import ControlStatus, Requirement
from reports.executive import build_brief

HOST = "app.example.com"
T0 = datetime(2026, 11, 1, 9, 0, tzinfo=UTC)

SESSION_LOST_WARNING = (
    "The authenticated session was lost during the scan and could not be restored (a "
    "token expired, or re-authentication failed). Requests sent after that point tested "
    "the application logged-out."
)

# (status, stats) for every way a scan falls short of complete.
INCOMPLETE = {
    "failed": ("failed", {}),
    "refused": ("refused", {}),
    "running": ("running", {}),
    "stopped": ("stopped", {"stop_reason": "deadline reached"}),
    "cancelled": ("cancelled", {"stop_reason": "cancelled by operator"}),
    "stop-reason-on-completed": ("completed", {"stop_reason": "request budget exhausted"}),
    "session-lost": ("completed", {"session_lost": True}),
    "session-lost-older-record": ("completed", {"coverage_warnings": [SESSION_LOST_WARNING]}),
    "unreachable": ("completed", {"unreachable": True, "pages_crawled": 0}),
    "unreachable-older-record": ("completed", {
        "pages_crawled": 0,
        "note": "Target appears unreachable — 0 pages were crawled. Check the URL.",
    }),
}


def _report(status: str = "completed", stats: dict | None = None,
            findings: list[Finding] | None = None, diff: ScanDiff | None = None) -> ScanReport:
    return ScanReport(scan_id="s1", target=HOST, seed_url=f"https://{HOST}/", status=status,
                      started_at=T0, finished_at=T0, generated_at=T0,
                      findings=findings or [], stats=stats or {}, diff=diff)


def _finding(check: str = "security-headers", sev: Severity = Severity.LOW,
             path: str = "/") -> Finding:
    return Finding(check_id=check, title=check, severity=sev, confidence=0.9, cwe="CWE-693",
                   target_url=f"https://{HOST}{path}")


# --------------------------------------------------------------------- the rule
@pytest.mark.parametrize("case", sorted(INCOMPLETE))
def test_every_shortfall_is_incomplete_with_a_reason(case: str) -> None:
    status, stats = INCOMPLETE[case]
    done = scan_completeness(status, stats)
    assert not done.complete and done.reason


def test_a_finished_scan_is_complete() -> None:
    assert scan_completeness("completed", {"pages_crawled": 12}).complete
    # A report assembled outside the lifecycle (campaign roll-up) is judged on its stats.
    assert scan_completeness("campaign", {}).complete


def test_states() -> None:
    assert scan_completeness("failed", {}).state == "failed"
    assert scan_completeness("completed", {"unreachable": True}).state == "failed"
    assert scan_completeness("stopped", {"stop_reason": "x"}).state == "partial"
    assert scan_completeness("completed", {"session_lost": True}).state == "partial"
    assert scan_completeness("running", {}).state == "unfinished"
    assert "(deadline reached)" in scan_completeness("stopped", {"stop_reason":
                                                                 "deadline reached"}).reason


# -------------------------------------------------------------------- HTML report
@pytest.mark.parametrize("case", sorted(INCOMPLETE))
def test_html_never_reads_clean_for_an_incomplete_scan(case: str) -> None:
    html = render_html(_report(*INCOMPLETE[case]))
    assert "Aggregated risk posture: <b>Clean</b>" not in html
    assert "Aggregated risk posture: <b>Incomplete</b>" in html
    assert "no verified vulnerabilities" not in html
    assert 'class="partial" role="alert"' in html  # the banner no longer keys on stop_reason


def test_html_clean_scan_still_reads_clean() -> None:
    html = render_html(_report())
    assert "Aggregated risk posture: <b>Clean</b>" in html
    assert 'class="partial" role="alert"' not in html


def test_html_empty_report_does_not_claim_verified_100_percent() -> None:
    html = render_html(_report())
    assert ">100%<" not in html  # R6


def test_html_findings_from_an_incomplete_scan_say_it_is_not_the_whole_picture() -> None:
    html = render_html(_report("stopped", {"stop_reason": "deadline reached"}, [_finding()]))
    assert "did not complete" in html


# ----------------------------------------------------------------- executive brief
@pytest.mark.parametrize("case", sorted(INCOMPLETE))
def test_brief_posture_and_headline(case: str) -> None:
    status, stats = INCOMPLETE[case]
    brief = build_brief(_report(status, stats))
    assert brief.posture == "incomplete" and brief.posture_label == "Incomplete scan"
    assert "did not complete" in brief.headline
    assert brief.not_covered and brief.not_covered[0] == scan_completeness(status, stats).reason


def test_brief_session_loss_is_said_once() -> None:
    brief = build_brief(_report("completed", {"session_lost": True,
                                              "coverage_warnings": [SESSION_LOST_WARNING]}))
    assert sum("session was lost" in line for line in brief.not_covered) == 1


def _diff(**kw) -> ScanDiff:  # type: ignore[no-untyped-def]
    base = {"current_scan_id": "s1", "baseline_scan_id": "s0", "new": [], "fixed": [],
            "unchanged": []}
    return ScanDiff(**{**base, **kw})


def test_brief_never_says_nothing_changed_with_findings_not_retested() -> None:  # R34
    brief = build_brief(_report("stopped", {"stop_reason": "deadline reached"},
                                diff=_diff(not_retested=[_finding()])))
    assert brief.change is not None
    assert "Nothing changed" not in brief.change and "not re-tested" in brief.change


def test_brief_counts_a_severity_increase_as_a_change() -> None:
    from reports.diff import SeverityChange

    change = SeverityChange(finding=_finding(sev=Severity.HIGH), previous_severity=Severity.LOW)
    brief = build_brief(_report(diff=_diff(severity_increased=[change])))
    assert brief.change is not None and "Nothing changed" not in brief.change


# ---------------------------------------------------------------------- compliance
@pytest.mark.parametrize("case", sorted(INCOMPLETE))
def test_compliance_has_no_clean_controls_for_an_incomplete_scan(case: str) -> None:
    status, stats = INCOMPLETE[case]
    comp = build_compliance_report(_report(status, stats))
    statuses = {cr.status for sr in comp.standards for cr in sr.controls}
    assert ControlStatus.NO_ISSUES not in statuses
    html = render_compliance_html(comp)
    assert "No gaps observed" not in html and "Scan incomplete" in html
    assert to_compliance_json(comp)["scan"]["completeness"]["complete"] is False


def test_compliance_gaps_from_an_incomplete_scan_are_still_gaps() -> None:
    # Verified, as the check emits it with its proving response: an unverified one
    # marks the control "to confirm", not a gap.
    finding = Finding(check_id="sql-injection", title="t", severity=Severity.HIGH,
                      confidence=0.9, cwe="CWE-89", target_url=f"https://{HOST}/",
                      verified=True)
    comp = build_compliance_report(_report("stopped", {"stop_reason": "x"}, [finding]))
    assert any(sr.gap_count for sr in comp.standards)


def test_a_light_scan_does_not_count_as_an_active_assessment() -> None:  # R18
    comp = build_compliance_report(_report(stats={"profile": "light", "active": True}))
    active = [cr for sr in comp.standards for cr in sr.controls
              if Requirement.ACTIVE in cr.control.requires]
    assert active and all(cr.status is ControlStatus.NOT_ASSESSED for cr in active)
    assert all("light scan" in cr.not_assessed_reasons[0] for cr in active)


def test_a_complete_deep_scan_keeps_no_issues_observed() -> None:
    comp = build_compliance_report(_report(stats={"profile": "deep", "active": True,
                                                  "authenticated": True, "dynamic": True}))
    statuses = {cr.status for sr in comp.standards for cr in sr.controls}
    assert ControlStatus.NO_ISSUES in statuses
    assert "No gaps observed" in render_compliance_html(comp)


# ---------------------------------------------------------------- JUnit / SARIF / JSON
@pytest.mark.parametrize("case", sorted(INCOMPLETE))
def test_junit_never_passes_an_incomplete_scan_on_finding_nothing(case: str) -> None:
    xml = to_junit(_report(*INCOMPLETE[case]))
    assert "dast.clean" not in xml
    assert 'name="scan-did-not-complete"' in xml


@pytest.mark.parametrize("case", sorted(INCOMPLETE))
def test_junit_incomplete_scan_is_an_error(case: str) -> None:
    # It fails the build, as the CI clients' exit code 3 does.
    xml = to_junit(_report(*INCOMPLETE[case]))
    assert 'errors="1"' in xml and "<error " in xml


def test_junit_clean_complete_scan_still_passes() -> None:
    xml = to_junit(_report())
    assert "dast.clean" in xml and 'errors="0"' in xml and 'failures="0"' in xml


def test_junit_findings_and_incomplete_both_show() -> None:
    xml = to_junit(_report("stopped", {"stop_reason": "x"}, [_finding()]))
    assert 'failures="1"' in xml and 'errors="1"' in xml and 'tests="2"' in xml


def test_sarif_session_loss_is_not_a_successful_execution() -> None:
    (inv,) = to_sarif(_report("completed", {"session_lost": True}))["runs"][0]["invocations"]
    assert inv["executionSuccessful"] is False
    assert inv["toolExecutionNotifications"][0]["level"] == "error"


def test_json_carries_completeness() -> None:
    assert to_json(_report("failed"))["scan"]["completeness"]["state"] == "failed"
    assert to_json(_report())["scan"]["completeness"]["complete"] is True


# ----------------------------------------------------------- e-mail and notifications
def test_email_summary_of_an_incomplete_scan_is_not_found_no_vulnerabilities() -> None:
    reason = scan_completeness("stopped", {"stop_reason": "deadline reached"}).reason
    text, html = render_report_summary(
        {"target": HOST, "status": "stopped"}, {}, scan_url=None, share_url=None,
        since_last={"new": 0, "fixed": 0, "regressed": 0, "not_retested": 3},
        incomplete=reason,
    )
    assert "found no vulnerabilities" not in text and "did not complete" in text
    assert reason in text and "3 not re-tested" in text
    assert "did not complete" in html


def test_email_summary_of_a_complete_clean_scan_is_unchanged() -> None:
    text, _ = render_report_summary({"target": HOST}, {}, scan_url=None, share_url=None,
                                    since_last=None)
    assert text.startswith(f"The scan of {HOST} found no vulnerabilities.")


def test_chat_notification_of_a_stopped_scan_says_it_ended_early() -> None:
    scan = {"target": HOST, "status": "stopped", "result": {"stop_reason": "deadline reached"}}
    summary = summarise_event("scan.completed", {"scan": scan, "findings": []})
    assert "ended before completing" in summary.title
    assert any(k == "Coverage" for k, _ in summary.facts)
    assert "no findings in what it reached" in build_slack_payload(scan, [])["text"]


def test_chat_notification_of_a_complete_scan_is_unchanged() -> None:
    scan = {"target": HOST, "status": "completed", "result": {}}
    assert summarise_event("scan.completed", {"scan": scan, "findings": []}).title == (
        f"Scan of {HOST} completed")


# ------------------------------------------------------------------------ API / diff
def test_scan_out_carries_completeness_for_the_dashboard() -> None:
    out = ScanOut(id="x", target=HOST, seed_url=f"https://{HOST}/", status="failed")
    assert out.model_dump(mode="json")["completeness"]["complete"] is False


def _persist(st: AppState, sid: str, when: datetime, findings: list[Finding],
             status: str = "completed", result: dict | None = None) -> None:
    st.repo.create_scan({"id": sid, "seed_url": f"https://{HOST}/", "target": HOST,
                         "status": status, "created_at": when, "finished_at": when,
                         "result": {"findings": len(findings), **(result or {})}})
    st.repo.save_findings(sid, findings)


def test_a_scan_that_lost_its_session_does_not_mark_baseline_findings_fixed() -> None:
    st = AppState(audit_path=None)
    _persist(st, "base", T0, [_finding("sql-injection", Severity.HIGH, "/account")])
    _persist(st, "cur", T0 + timedelta(days=1), [], result={"session_lost": True})
    diff = st.compute_scan_diff("cur")
    assert diff is not None and diff.fixed == [] and len(diff.not_retested) == 1
