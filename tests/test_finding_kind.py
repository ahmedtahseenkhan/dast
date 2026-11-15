"""Every finding has a kind — vulnerability, hardening or note — and notes carry no risk.

The coverage note, "security.txt not published" and robots.txt had a vulnerability's
weight: a CVSS of 5.3, PCI DSS / SOC 2 / GDPR gaps, a "Low" posture on an otherwise
clean scan, and the lead of the executive summary (report-claims R9, R10, R14, R15,
R17, R40; root cause RC6). Commercial scanners report these as "Information" (Burp,
ZAP) or "Best Practice" (Invicti). detection/taxonomy.py classifies every id the
scanner can emit; these tests guard the table and each surface that weighs findings.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

from detection import Finding, Severity
from detection import cvss as cv
from detection.taxonomy import (
    _HARDENING_IDS,
    _NOTE_IDS,
    _VULNERABILITY_IDS,
    CLASSIFIED,
    kind_for,
)
from reports import ScanReport, render_html, to_json, to_junit
from reports.compliance import build_compliance_report
from reports.executive import build_brief
from reports.prioritize import prioritize
from tests._emitted import emitted_ids

HOST = "app.example.com"
T0 = datetime(2026, 11, 1, tzinfo=UTC)


def _f(check: str, sev: Severity, cwe: str = "CWE-200", path: str = "/",
       metrics: cv.CvssMetrics | None = None) -> Finding:
    return Finding(check_id=check, title=f"{check} title", severity=sev, confidence=0.9,
                   cwe=cwe, target_url=f"https://{HOST}{path}", verified=True,
                   remediation="Do the thing.", cvss=metrics)


SECURITY_TXT = _f("security-txt-missing", Severity.INFO, path="/.well-known/security.txt")
ROBOTS = _f("robots-disclosure", Severity.INFO, path="/robots.txt")
HEADERS = _f("security-headers", Severity.LOW, "CWE-693")
SQLI = _f("sql-injection", Severity.HIGH, "CWE-89", "/search")


def _report(findings: list[Finding]) -> ScanReport:
    return ScanReport(scan_id="s1", target=HOST, seed_url=f"https://{HOST}/",
                      status="completed", started_at=T0, finished_at=T0, generated_at=T0,
                      findings=findings,
                      stats={"profile": "deep", "active": True, "authenticated": True,
                             "dynamic": True})


# ---------------------------------------------------------------- the registry
def test_every_emitted_id_is_classified() -> None:
    missing = emitted_ids() - CLASSIFIED
    assert not missing, f"classify these in detection/taxonomy.py: {sorted(missing)}"


def test_no_classified_id_is_dead() -> None:
    dead = CLASSIFIED - emitted_ids()
    assert not dead, f"no longer emitted, remove from detection/taxonomy.py: {sorted(dead)}"


def test_each_id_has_one_kind() -> None:
    assert not (_NOTE_IDS & _HARDENING_IDS)
    assert not (_NOTE_IDS & _VULNERABILITY_IDS)
    assert not (_HARDENING_IDS & _VULNERABILITY_IDS)


def test_info_severity_is_a_note_whatever_the_id() -> None:
    # A branch reported at INFO is informational (a bucket that exists but is not
    # public); the same id at HIGH is a vulnerability.
    assert kind_for("cloud-storage-exposure", "info") == "note"
    assert kind_for("cloud-storage-exposure", "high") == "vulnerability"
    assert kind_for("security-headers", "low") == "hardening"
    assert kind_for("security-txt-missing", "low") == "note"
    assert kind_for("an-id-nobody-classified", "low") == "vulnerability"  # never loses weight


def test_a_note_has_no_cvss_impact_even_when_a_check_stamps_one() -> None:
    stamped = _f("security-txt-missing", Severity.INFO,
                 metrics=cv.CvssMetrics(confidentiality=cv.Impact.LOW))  # was 5.3
    assert stamped.cvss == cv.NO_IMPACT and stamped.cvss_score == 0.0
    restamped = replace(SECURITY_TXT, cvss=cv.CvssMetrics(confidentiality=cv.Impact.LOW))
    assert restamped.cvss_score == 0.0
    assert HEADERS.kind == "hardening" and SQLI.kind == "vulnerability"


# ----------------------------------------------------------------- the surfaces
def test_notes_alone_leave_the_posture_clean() -> None:
    html = render_html(_report([SECURITY_TXT, ROBOTS]))
    assert "Aggregated risk posture: <b>Clean</b>" in html
    assert "informational note(s), which carry no risk rating" in html


def test_a_note_fails_no_framework_in_the_html_panel() -> None:  # R15
    from reports.html_report import _compliance

    # GDPR failed on any CWE-200 finding, the security.txt note among them.
    report = _report([SECURITY_TXT, HEADERS])
    panel = _compliance(report.summary(), report.findings_sorted())
    assert "Gaps found" not in panel
    leak = _f("sensitive-data-exposure", Severity.LOW, "CWE-200")
    report = _report([leak])
    assert "Gaps found" in _compliance(report.summary(), report.findings_sorted())


def test_a_note_is_no_compliance_gap_and_not_unmapped() -> None:  # R17
    comp = build_compliance_report(_report([SECURITY_TXT, ROBOTS]))
    assert sum(sr.gap_count for sr in comp.standards) == 0
    assert all(not sr.unmapped for sr in comp.standards)
    with_vuln = build_compliance_report(_report([SECURITY_TXT, SQLI]))
    assert sum(sr.gap_count for sr in with_vuln.standards) > 0


def test_a_note_never_leads_the_brief() -> None:  # R9, R10
    brief = build_brief(_report([SECURITY_TXT, ROBOTS, HEADERS]))
    assert brief.counts["open"] == 1 and brief.counts["notes"] == 2
    assert [a.check_id for a in brief.actions] == ["security-headers"]
    assert {c.key for c in brief.categories} and all(
        "security.txt" not in c.title for c in brief.categories)
    only_notes = build_brief(_report([SECURITY_TXT]))
    assert only_notes.posture == "clean" and only_notes.actions == []
    assert any("informational note" in line for line in only_notes.overview)


def test_a_note_scores_below_any_issue() -> None:
    note = prioritize({"severity": "info", "cvss_score": 5.3, "verified": True, "kind": "note"})
    low = prioritize({"severity": "low", "cvss_score": 3.1, "verified": False,
                      "kind": "hardening"})
    assert note.score < low.score and any("informational note" in f for f in note.factors)


def test_junit_note_is_not_a_failure() -> None:  # R40
    xml = to_junit(_report([SECURITY_TXT, HEADERS]))
    assert 'failures="1"' in xml and "<system-out>" in xml


def test_json_carries_kind() -> None:
    kinds = {f["check_id"]: f["kind"] for f in to_json(_report([SECURITY_TXT, HEADERS,
                                                                SQLI]))["findings"]}
    assert kinds == {"security-txt-missing": "note", "security-headers": "hardening",
                     "sql-injection": "vulnerability"}
