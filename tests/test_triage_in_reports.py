"""Triage verdicts apply to every report the same way (report-claims R12, R13, R41).

The executive brief dropped findings triaged false positive, accepted risk or fixed;
the technical report, compliance, SARIF and JUnit counted them, so a false positive
still failed PCI DSS and the CI build, the two reports disagreed on the total, and
the trend chart counted a false positive as a fix.

One rule (reports/triage.py), read through ScanReport: false positive and accepted
risk are out of every count, posture, gap and gate; "fixed" is out only when the
verdict post-dates the scan (fixed before it, and still observed, is a regression).
Closed findings stay listed: the HTML has a "Closed by triage" panel, JSON marks
them, SARIF carries them suppressed and JUnit skipped.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from reports import ScanReport, compute_trend, render_html, to_json, to_junit, to_sarif
from reports.compliance import build_compliance_report, render_compliance_html
from reports.compliance.json_report import to_compliance_json
from reports.executive import build_brief
from reports.triage import closed_status

HOST = "app.example.com"
T0 = datetime(2026, 11, 1, 9, 0, tzinfo=UTC)


def _f(check: str, sev: Severity, cwe: str, path: str) -> Finding:
    return Finding(check_id=check, title=f"{check} title", severity=sev, confidence=0.9,
                   cwe=cwe, target_url=f"https://{HOST}{path}", param="id",
                   location="query", verified=True, remediation="Fix it.")


# A high finding a person dismissed, and a low one still open.
DISMISSED = _f("sql-injection", Severity.HIGH, "CWE-89", "/search")
OPEN = _f("security-headers", Severity.LOW, "CWE-693", "/")


def _report(triage: dict, findings: list[Finding] | None = None) -> ScanReport:
    return ScanReport(scan_id="s1", target=HOST, seed_url=f"https://{HOST}/",
                      status="completed", started_at=T0, finished_at=T0, generated_at=T0,
                      findings=findings or [DISMISSED, OPEN], triage=triage,
                      stats={"profile": "deep", "active": True, "authenticated": True,
                             "dynamic": True})


FP = {DISMISSED.fingerprint: {"status": "false_positive", "note": "parameter is unused",
                              "updated_at": T0 + timedelta(days=1)}}


# --------------------------------------------------------------------- the rule
def test_rule() -> None:
    later, earlier = T0 + timedelta(days=1), T0 - timedelta(days=1)
    assert closed_status({"status": "false_positive"}, T0) == "false_positive"
    assert closed_status({"status": "accepted_risk"}, T0) == "accepted_risk"
    assert closed_status({"status": "fixed", "updated_at": later}, T0) == "fixed"
    # Fixed before this scan, which still saw it: a regression, so open.
    assert closed_status({"status": "fixed", "updated_at": earlier}, T0) is None
    assert closed_status({"status": "fixed", "updated_at": earlier.isoformat()}, T0) is None
    for entry in ({"status": "new"}, {"status": "confirmed"}, None):
        assert closed_status(entry, T0) is None


def test_totals_count_open_findings_and_say_what_was_left_out() -> None:
    report = _report(FP)
    assert report.summary()["total"] == 1 and report.summary()["high"] == 0
    assert report.triaged_out() == {"false_positive": 1}
    assert [f for f, _ in report.closed_findings] == [DISMISSED]


def test_a_regressed_fix_still_counts() -> None:
    report = _report({DISMISSED.fingerprint: {"status": "fixed",
                                              "updated_at": T0 - timedelta(days=2)}})
    assert report.summary()["high"] == 1 and report.triaged_out() == {}


# -------------------------------------------------------------- technical report
def test_html_counts_open_and_lists_the_closed_finding() -> None:
    html = render_html(_report(FP))
    assert "Aggregated risk posture: <b>Low</b>" in html  # the dismissed High sets nothing
    assert "Closed by triage (1)" in html and "parameter is unused" in html
    assert "false positive" in html


def test_html_all_closed_is_not_no_verified_findings() -> None:
    html = render_html(_report(FP, [DISMISSED]))
    assert "every finding the scan observed has been closed by triage" in html


def test_brief_and_technical_report_agree_on_the_total() -> None:  # R12
    for triage in ({}, FP, {DISMISSED.fingerprint: {"status": "accepted_risk"}}):
        report = _report(triage)
        assert build_brief(report).counts["open"] == report.summary()["total"]


# ---------------------------------------------------------------------- compliance
def test_a_false_positive_is_no_compliance_gap() -> None:
    gaps = {sr.standard.key: sr.gap_count for sr in build_compliance_report(_report(FP)).standards}
    untriaged = {sr.standard.key: sr.gap_count
                 for sr in build_compliance_report(_report({})).standards}
    assert sum(gaps.values()) < sum(untriaged.values())
    comp = build_compliance_report(_report(FP))
    assert "closed by triage" in render_compliance_html(comp)
    assert to_compliance_json(comp)["scan"]["triaged_out"] == {"false_positive": 1}


# ---------------------------------------------------------------- SARIF / JUnit / JSON
def test_sarif_carries_the_closed_finding_suppressed() -> None:
    results = to_sarif(_report(FP))["runs"][0]["results"]
    by_rule = {r["ruleId"]: r for r in results}
    sup = by_rule["sql-injection"]["suppressions"]
    assert sup[0]["kind"] == "external" and "false positive" in sup[0]["justification"]
    assert "suppressions" not in by_rule["security-headers"]


def test_junit_closed_finding_is_skipped_not_failed() -> None:
    xml = to_junit(_report(FP))
    assert 'failures="1"' in xml and 'skipped="1"' in xml
    assert "triaged as false positive" in xml


def test_junit_all_closed_passes() -> None:
    xml = to_junit(_report(FP, [DISMISSED]))
    assert 'failures="0"' in xml and "dast.clean" in xml


def test_json_summary_is_open_and_every_finding_is_listed() -> None:
    doc = to_json(_report(FP))
    assert doc["summary"]["total"] == 1 and doc["triaged_out"] == {"false_positive": 1}
    marks = {f["check_id"]: f["excluded_by_triage"] for f in doc["findings"]}
    assert marks == {"sql-injection": "false_positive", "security-headers": None}


# -------------------------------------------------------------------------- trend
def test_a_false_positive_is_not_a_fix() -> None:  # R41
    now = datetime(2026, 11, 10, 12, tzinfo=UTC)
    issue = {"fingerprint": "a", "severity": "high", "status": "false_positive",
             "first_seen": now - timedelta(days=3), "updated_at": now - timedelta(days=1)}
    history = [{"fingerprint": "a", "status": "false_positive", "at": now - timedelta(days=1)}]
    days = compute_trend([issue], history, days=5, now=now)
    assert sum(p.fixed for p in days) == 0 and sum(p.dismissed for p in days) == 1


# ------------------------------------------------------------- campaign rollup
def test_a_campaign_with_a_failed_member_is_not_complete(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)

    def fail(record):  # type: ignore[no-untyped-def]
        record.status, record.error = "failed", "ConnectError"
        apimain.state.repo.update_scan(record.id, status="failed", error="ConnectError")

    monkeypatch.setattr(apimain.state, "launch", fail)
    client = TestClient(apimain.app)
    created = client.post("/campaigns", json={
        "name": "Q4", "client": "ACME Corp", "targets": ["https://a.example.com/"],
        "authorized_by": "sec@acme.example", "confirm": True,
    })
    assert created.status_code in (200, 201), created.text
    doc = client.get(f"/campaigns/{created.json()['id']}/report.json").json()
    assert doc["scan"]["completeness"]["complete"] is False
    assert "a.example.com" in doc["scan"]["completeness"]["reason"]
