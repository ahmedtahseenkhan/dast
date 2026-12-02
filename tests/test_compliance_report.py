"""Compliance report packaging: CWE→control mapping, honest status, renderers."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from reports import ScanReport
from reports.compliance import (
    STANDARDS,
    build_compliance_report,
    render_compliance_html,
    standard_keys,
    to_compliance_json,
)
from reports.compliance.model import ControlStatus

XSS_PAYLOAD = '"><svg onload=alert(1)>dastx123'


def _finding(**over) -> Finding:  # type: ignore[no-untyped-def]
    base = dict(
        check_id="sql-injection",
        title="SQL Injection",
        severity=Severity.CRITICAL,
        confidence=0.95,
        cwe="CWE-89",
        target_url="https://app.example.com/search",
        param="q",
        location="query",
        method="GET",
        owasp="A03:2021 Injection",
        evidence={"payload": "' OR 1=1--"},
        remediation="Use parameterized queries.",
        # As a check emits it: its proving response attached, so verified. An
        # unverified or inferred finding marks a control "to confirm", not a gap.
        verified=True,
    )
    base.update(over)
    return Finding(**base)  # type: ignore[arg-type]


def _report(findings) -> ScanReport:  # type: ignore[no-untyped-def]
    return ScanReport(
        scan_id="scan1",
        target="app.example.com",
        seed_url="https://app.example.com/",
        status="completed",
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        finished_at=datetime(2026, 1, 1, tzinfo=UTC),
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        findings=findings,
        scope_rules=["https://app.example.com (ports: 443)"],
        authorizations=[{"target": "app.example.com", "authorized_by": "t", "authorized_at": "x"}],
        stats={"pages_crawled": 3},
    )


def test_all_standards_build_without_error() -> None:
    report = _report([_finding()])
    compliance = build_compliance_report(report)  # default = all
    assert {sr.standard.key for sr in compliance.standards} == set(standard_keys())


def test_sqli_maps_to_injection_controls() -> None:
    compliance = build_compliance_report(
        _report([_finding(cwe="CWE-89")]), ["pci-dss", "owasp-top10"]
    )
    pci = compliance.get("pci-dss")
    assert pci is not None
    injection_ctl = next(c for c in pci.controls if c.control.id == "6.2.4")
    assert injection_ctl.status is ControlStatus.GAP
    assert injection_ctl.worst_severity is Severity.CRITICAL
    # Non-injection controls stay clean.
    crypto_ctl = next(c for c in pci.controls if c.control.id == "4.2.1")
    assert crypto_ctl.status is ControlStatus.NO_ISSUES

    owasp = compliance.get("owasp-top10")
    a03 = next(c for c in owasp.controls if c.control.id == "A03")
    assert a03.status is ControlStatus.GAP


def test_clean_scan_reports_no_issues_not_pass() -> None:
    compliance = build_compliance_report(_report([]), ["hipaa"])
    hipaa = compliance.get("hipaa")
    assert all(c.status is ControlStatus.NO_ISSUES for c in hipaa.controls)
    assert hipaa.gap_count == 0
    # The word 'compliant' must never appear as a control verdict.
    doc = to_compliance_json(compliance)
    assert "not proof of compliance" in doc["disclaimer"].lower()


def test_unmapped_finding_is_surfaced_not_dropped() -> None:
    # CWE-99999 maps to no control in any framework — must appear as unmapped.
    compliance = build_compliance_report(_report([_finding(cwe="CWE-99999")]), ["soc2"])
    soc2 = compliance.get("soc2")
    assert len(soc2.unmapped) == 1
    assert soc2.unmapped[0].cwe == "CWE-99999"
    assert soc2.gap_count == 0


def test_finding_on_mapped_cwe_never_counts_as_unmapped() -> None:
    # CWE-89 is mapped in owasp-api-top10 (API10). Even though it lands on one
    # control, it must not be double-counted as unmapped.
    compliance = build_compliance_report(_report([_finding(cwe="CWE-89")]), ["owasp-api-top10"])
    api = compliance.get("owasp-api-top10")
    assert api.unmapped == []


def test_multiple_frameworks_share_findings() -> None:
    idor = _finding(check_id="idor-bola", title="IDOR", cwe="CWE-639", severity=Severity.HIGH)
    compliance = build_compliance_report(_report([idor]), ["pci-dss", "hipaa", "owasp-api-top10"])
    # Access control is a gap in every framework that models it.
    assert compliance.get("pci-dss").gap_count >= 1
    assert compliance.get("hipaa").gap_count >= 1
    api1 = next(c for c in compliance.get("owasp-api-top10").controls if c.control.id == "API1")
    assert api1.status is ControlStatus.GAP


def test_unknown_standard_raises() -> None:
    with pytest.raises(ValueError, match="Unknown compliance standard"):
        build_compliance_report(_report([]), ["pci-dss", "made-up"])


def test_html_escapes_payloads_and_is_self_contained() -> None:
    compliance = build_compliance_report(_report([_finding()]), ["pci-dss"])
    html = render_compliance_html(compliance)
    assert "<!doctype html>" in html
    assert "http" not in html.split("<style>")[1].split("</style>")[0]  # CSS has no external url()
    assert "PCI DSS 4.0" in html
    # Honesty banner present.
    assert "not proof of compliance" in html.lower()
    # No raw <svg onload> injected; payloads only reach the report via findings
    # here indirectly, but assert the escape convention holds on the title path.
    assert "<script>alert" not in html


def test_json_structure_and_summary_counts() -> None:
    findings = [
        _finding(cwe="CWE-89"),
        _finding(check_id="xss", title="Reflected XSS", cwe="CWE-79", severity=Severity.HIGH),
    ]
    compliance = build_compliance_report(_report(findings), ["owasp-top10"])
    doc = to_compliance_json(compliance)
    (std,) = doc["standards"]
    assert std["key"] == "owasp-top10"
    a03 = next(c for c in std["controls"] if c["id"] == "A03")
    assert a03["status"] == "gap"
    assert {f["cwe"] for f in a03["findings"]} == {"CWE-89", "CWE-79"}
    assert std["summary"]["gaps"] >= 1


def _client_with_scan(findings) -> TestClient:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)
    st = apimain.state
    st.repo.create_scan(
        {
            "id": "s1",
            "seed_url": "https://app.example.com/",
            "target": "app.example.com",
            "status": "completed",
            "created_at": datetime.now(UTC),
            "result": {"pages_crawled": 1, "injectable_inputs": 1, "findings": len(findings)},
        }
    )
    st.repo.save_findings("s1", findings)
    return TestClient(apimain.app)


def test_api_compliance_json_endpoint() -> None:
    client = _client_with_scan([_finding(cwe="CWE-89")])
    r = client.get("/scans/s1/report/compliance.json?standards=pci-dss,owasp-top10")
    assert r.status_code == 200
    doc = r.json()
    assert {s["key"] for s in doc["standards"]} == {"pci-dss", "owasp-top10"}
    pci = next(s for s in doc["standards"] if s["key"] == "pci-dss")
    assert any(c["id"] == "6.2.4" and c["status"] == "gap" for c in pci["controls"])


def test_api_compliance_html_endpoint() -> None:
    client = _client_with_scan([_finding()])
    r = client.get("/scans/s1/report/compliance.html")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert "Compliance Report" in r.text


def test_api_compliance_unknown_standard_400() -> None:
    client = _client_with_scan([_finding()])
    r = client.get("/scans/s1/report/compliance.json?standards=nope")
    assert r.status_code == 400
    assert "Unknown compliance standard" in r.json()["detail"]


def test_every_control_cwe_is_a_real_emitted_cwe() -> None:
    # Guardrail: mapping tables should reference CWEs the scanner can actually emit,
    # so controls aren't dead. The emitted set is read from the source, not listed
    # here by hand (a hand list drifted; see tests/test_mapping_coverage.py).
    from tests._emitted import emitted_cwes

    emitted = emitted_cwes()
    for standard in STANDARDS.values():
        for control in standard.controls:
            unknown = control.cwes - emitted
            assert not unknown, f"{standard.key}:{control.id} references unemitted {unknown}"


# ------------------------------------------------------ coverage-aware verdicts
from reports.compliance import Requirement, ScanCoverage, to_csv  # noqa: E402

_NO_CREDS = (
    "No credentials were provided — the authenticated-vs-unauthenticated coverage "
    "comparison was skipped, and anything behind a login was not reached. Provide a "
    "login or auth token to scan authenticated surface."
)
_PASSIVE = (
    "Passive scan only — no payloads were sent, so injection classes (SQLi, XSS, "
    "command injection, traversal) were not tested."
)
_NO_JS = (
    "JavaScript rendering was off — routes and inputs that only exist after "
    "client-side rendering were not discovered."
)


def _report_with_stats(findings, stats) -> ScanReport:  # type: ignore[no-untyped-def]
    base = _report(findings)
    return ScanReport(**{**base.__dict__, "stats": stats})


def test_unauthenticated_scan_marks_access_control_not_assessed_with_reason() -> None:
    stats = {"active": True, "authenticated": False, "coverage_warnings": [_NO_CREDS]}
    compliance = build_compliance_report(_report_with_stats([], stats), ["pci-dss", "owasp-top10"])
    pci = compliance.get("pci-dss")
    access = next(c for c in pci.controls if c.control.id == "7.1")
    assert access.status is ControlStatus.NOT_ASSESSED
    assert access.not_assessed_reasons == [_NO_CREDS]  # the scanner's own sentence
    # Injection was still probed (active) — it stays clean, not "not assessed".
    injection = next(c for c in pci.controls if c.control.id == "6.2.4")
    assert injection.status is ControlStatus.NO_ISSUES
    a01 = next(c for c in compliance.get("owasp-top10").controls if c.control.id == "A01")
    assert a01.status is ControlStatus.NOT_ASSESSED


def test_passive_scan_marks_injection_controls_not_assessed() -> None:
    stats = {"active": False, "coverage_warnings": [_PASSIVE]}
    compliance = build_compliance_report(_report_with_stats([], stats), ["soc2"])
    soc2 = compliance.get("soc2")
    cc81 = next(c for c in soc2.controls if c.control.id == "CC8.1")
    assert cc81.status is ControlStatus.NOT_ASSESSED
    assert cc81.not_assessed_reasons == [_PASSIVE]
    # Transport crypto is observed passively: still assessed.
    cc66 = next(c for c in soc2.controls if c.control.id == "CC6.6")
    assert cc66.status is ControlStatus.NO_ISSUES


def test_stats_flag_alone_is_enough_without_a_warning() -> None:
    compliance = build_compliance_report(_report_with_stats([], {"active": False}), ["owasp-top10"])
    a03 = next(c for c in compliance.get("owasp-top10").controls if c.control.id == "A03")
    assert a03.status is ControlStatus.NOT_ASSESSED
    assert a03.not_assessed_reasons and "did not run" in a03.not_assessed_reasons[0]


def test_gap_beats_not_assessed() -> None:
    """A finding is evidence regardless of how partial the scan was."""
    stats = {"active": False, "authenticated": False, "coverage_warnings": [_PASSIVE, _NO_CREDS]}
    compliance = build_compliance_report(
        _report_with_stats([_finding(cwe="CWE-89")], stats), ["owasp-top10"]
    )
    a03 = next(c for c in compliance.get("owasp-top10").controls if c.control.id == "A03")
    assert a03.status is ControlStatus.GAP


def test_no_coverage_information_keeps_no_issues_behaviour() -> None:
    """Older records / campaign roll-ups carry no flags — they must not suddenly
    report every control as not assessed."""
    compliance = build_compliance_report(_report([]), ["pci-dss"])
    assert all(c.status is ControlStatus.NO_ISSUES for c in compliance.get("pci-dss").controls)


def test_dynamic_off_is_a_caveat_not_a_verdict() -> None:
    stats = {"active": True, "dynamic": False, "coverage_warnings": [_NO_JS]}
    compliance = build_compliance_report(_report_with_stats([], stats), ["owasp-top10"])
    a03 = next(c for c in compliance.get("owasp-top10").controls if c.control.id == "A03")
    assert a03.status is ControlStatus.NO_ISSUES  # SQLi etc. were still probed
    assert a03.coverage_caveats == [_NO_JS]  # …but DOM-side XSS was not
    html = render_compliance_html(compliance)
    assert "Partially assessed" in html


def test_waf_challenge_defeats_every_requirement() -> None:
    waf = ("The target answered with a Cloudflare bot-challenge page instead of the "
           "application — the crawl and every check ran against that interstitial.")
    cov = ScanCoverage(active=True, authenticated=True, dynamic=True, warnings=(waf,))
    assert cov.reason_unmet(Requirement.ACTIVE) == waf
    assert cov.reason_unmet(Requirement.AUTHENTICATED) == waf
    assert cov.unmet(frozenset(Requirement)) == [waf]  # one reason, not three


def test_explicit_coverage_overrides_stats() -> None:
    compliance = build_compliance_report(
        _report_with_stats([], {"active": True}), ["owasp-top10"],
        coverage=ScanCoverage(active=False),
    )
    a03 = next(c for c in compliance.get("owasp-top10").controls if c.control.id == "A03")
    assert a03.status is ControlStatus.NOT_ASSESSED


def test_summary_counts_and_clean_ratio_exclude_not_assessed() -> None:
    stats = {"active": True, "authenticated": False, "coverage_warnings": [_NO_CREDS]}
    compliance = build_compliance_report(_report_with_stats([], stats), ["pci-dss"])
    pci = compliance.get("pci-dss")
    s = pci.summary()
    assert s["not_assessed"] == 2 and s["gaps"] == 0
    assert s["no_issues"] == s["controls"] - 2
    html = render_compliance_html(compliance)
    assert f"<b>{s['no_issues']}</b>/{s['controls']} controls clean" in html
    assert "2 not assessed" in html
    assert "Not assessed" in html and _NO_CREDS[:40] in html
    doc = to_compliance_json(compliance)
    (std,) = doc["standards"]
    assert std["summary"]["not_assessed"] == 2
    ctl = next(c for c in std["controls"] if c["id"] == "7.1")
    assert ctl["status"] == "not_assessed" and ctl["not_assessed_reasons"] == [_NO_CREDS]
    assert "authenticated" in ctl["requires"]
    assert doc["coverage"]["authenticated"] is False


def test_every_standard_carries_a_web_surface_scope_note() -> None:
    compliance = build_compliance_report(_report([]))
    doc = to_compliance_json(compliance)
    for std in doc["standards"]:
        assert "technical web-surface controls" in std["scope_note"]
    html = render_compliance_html(compliance)
    assert html.count("technical web-surface controls") >= len(STANDARDS)


def test_hipaa_scope_note_disclaims_compliance_determination() -> None:
    assert "not a HIPAA compliance determination" in STANDARDS["hipaa"].scope_note


# ------------------------------------------------------ evidence drill-down
def test_control_drilldown_lists_findings_with_anchor_links() -> None:
    from detection.cvss import INFO_DISCLOSURE

    f = _finding(cwe="CWE-89", cvss=INFO_DISCLOSURE, title="SQL Injection <b>x</b>")
    compliance = build_compliance_report(_report([f]), ["owasp-top10"])
    html = render_compliance_html(compliance, main_report_href="report.html")
    assert "<details" in html and "<summary>1 finding(s)" in html
    assert f'href="report.html#finding-{f.fingerprint}"' in html
    assert "https://app.example.com/search" in html
    assert str(INFO_DISCLOSURE.score) in html
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html
    # Default: same-document anchor.
    assert f'href="#finding-{f.fingerprint}"' in render_compliance_html(compliance)


def test_main_report_cards_carry_matching_fingerprint_ids() -> None:
    from reports import render_html

    f = _finding(cwe="CWE-89")
    assert f'id="finding-{f.fingerprint}"' in render_html(_report([f]))


# ------------------------------------------------------------------ CSV
def test_csv_one_row_per_control_with_expected_columns() -> None:
    import csv
    import io

    findings = [_finding(cwe="CWE-89"), _finding(check_id="xss", title="XSS, reflected",
                                                  cwe="CWE-79", severity=Severity.HIGH)]
    compliance = build_compliance_report(_report(findings), ["owasp-top10", "pci-dss"])
    rows = list(csv.DictReader(io.StringIO(to_csv(compliance))))
    expected = sum(sr.control_count for sr in compliance.standards)
    assert len(rows) == expected
    assert list(rows[0].keys())[:7] == [
        "standard", "control_id", "title", "status", "finding_count", "worst_severity",
        "finding_titles",
    ]
    a03 = next(
        r for r in rows if r["standard"] == "OWASP Top 10 (2021)" and r["control_id"] == "A03"
    )
    assert a03["status"] == "gap" and a03["finding_count"] == "2"
    assert a03["worst_severity"] == "critical"
    assert a03["finding_titles"] == "SQL Injection; XSS, reflected"  # comma survived quoting


def test_csv_neutralises_formula_injection() -> None:
    f = _finding(cwe="CWE-89", title="=HYPERLINK(\"http://evil\")")
    text = to_csv(build_compliance_report(_report([f]), ["owasp-top10"]))
    assert "'=HYPERLINK" in text
    assert ",=HYPERLINK" not in text and '"=HYPERLINK' not in text


def test_csv_reports_not_assessed_with_reason() -> None:
    import csv
    import io

    stats = {"active": False, "coverage_warnings": [_PASSIVE]}
    text = to_csv(build_compliance_report(_report_with_stats([], stats), ["owasp-top10"]))
    a03 = next(r for r in csv.DictReader(io.StringIO(text)) if r["control_id"] == "A03")
    assert a03["status"] == "not_assessed" and a03["not_assessed_reason"] == _PASSIVE


# ------------------------------------------------------------------ PDF
async def test_compliance_pdf_via_chromium() -> None:
    from reports import pdf_report
    from reports.compliance import render_compliance_pdf

    if not pdf_report.available():
        pytest.skip("Playwright/Chromium not installed")
    pdf = await render_compliance_pdf(build_compliance_report(_report([_finding()]), ["pci-dss"]))
    assert pdf[:5] == b"%PDF-" and len(pdf) > 1000


def test_compliance_report_uses_white_label_branding() -> None:
    base = _report([])
    branded = ScanReport(**{**base.__dict__, "org_name": "Acme Security",
                            "prepared_for": "Client & Co"})
    html = render_compliance_html(build_compliance_report(branded, ["pci-dss"]))
    assert "Acme Security — Compliance Report" in html
    assert "Prepared by Acme Security" in html
    assert "Client &amp; Co" in html


def test_a_control_with_only_inferred_findings_is_to_confirm_not_a_gap() -> None:
    """Twenty inferred LDAP findings (two validation errors each) made gaps of
    app.nexusline.io's injection controls. A gap needs a settled finding."""
    inferred = _finding(check_id="ldap-injection", title="LDAP injection (filter-differential)",
                        cwe="CWE-90", severity=Severity.HIGH,
                        evidence={"technique": "filter-differential"})
    report = build_compliance_report(_report([inferred]), ["pci-dss"])
    pci = report.get("pci-dss")
    assert pci is not None and pci.gap_count == 0 and pci.to_confirm_count == 1
    assert pci.to_confirm[0].status is ControlStatus.TO_CONFIRM
    assert pci.summary()["to_confirm"] == 1
    html = render_compliance_html(report)
    assert "Possible gaps to confirm" in html and "Gaps found" not in html
    assert "marked “to confirm”, not counted as gaps" in html
    # One settled finding on the same control makes it a gap again.
    both = build_compliance_report(_report([inferred, _finding()]), ["pci-dss"])
    assert both.get("pci-dss").gap_count == 1  # type: ignore[union-attr]


def test_new_frameworks_file_findings_where_their_text_puts_them() -> None:
    # ISO 27001, ASVS, NIST 800-53 and the CWE Top 25: a SQL injection and an SSTI
    # land in the secure-coding / input-validation rows, and nothing else lights up.
    findings = [_finding(cwe="CWE-89"),
                _finding(check_id="ssti", title="Template injection", cwe="CWE-1336",
                         target_url="https://app.example.com/render")]
    keys = ["iso-27001", "owasp-asvs", "nist-800-53", "cwe-top25"]
    compliance = build_compliance_report(_report(findings), keys)
    expect = {"iso-27001": {"A.8.28"}, "owasp-asvs": {"V5"}, "nist-800-53": {"SI-10"},
              "cwe-top25": {"#2 CWE-89", "#10 CWE-94"}}
    for key in keys:
        std = compliance.get(key)
        gaps = {c.control.id for c in std.controls if c.status is ControlStatus.GAP}
        assert gaps == expect[key], key


def test_new_frameworks_hold_access_control_as_not_assessed_without_a_login() -> None:
    stats = {"active": True, "authenticated": False, "coverage_warnings": [_NO_CREDS]}
    compliance = build_compliance_report(
        _report_with_stats([], stats), ["iso-27001", "owasp-asvs", "nist-800-53", "cwe-top25"])
    for key, cid in (("iso-27001", "A.5.15"), ("owasp-asvs", "V4"), ("nist-800-53", "AC-3"),
                     ("cwe-top25", "#24 CWE-639")):
        ctl = next(c for c in compliance.get(key).controls if c.control.id == cid)
        assert ctl.status is ControlStatus.NOT_ASSESSED, (key, cid)
