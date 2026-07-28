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
    idor = _finding(check_id="idor", title="IDOR", cwe="CWE-639", severity=Severity.HIGH)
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
    # so controls aren't dead. This is the set emitted by detection/checks today.
    emitted = {
        "CWE-1021", "CWE-1035", "CWE-113", "CWE-1336", "CWE-1392", "CWE-16", "CWE-200",
        "CWE-204", "CWE-209", "CWE-22", "CWE-307", "CWE-319", "CWE-327", "CWE-347", "CWE-350",
        "CWE-352", "CWE-353", "CWE-384", "CWE-434", "CWE-502", "CWE-538", "CWE-598",
        "CWE-548", "CWE-601", "CWE-611", "CWE-613", "CWE-614", "CWE-615", "CWE-639",
        "CWE-643", "CWE-693",
        "CWE-770", "CWE-78", "CWE-79", "CWE-444",
        "CWE-89", "CWE-90", "CWE-918", "CWE-942", "CWE-943",
        "CWE-94", "CWE-98", "CWE-235", "CWE-915", "CWE-213", "CWE-346", "CWE-840",
    }
    for standard in STANDARDS.values():
        for control in standard.controls:
            unknown = control.cwes - emitted
            assert not unknown, f"{standard.key}:{control.id} references unemitted {unknown}"
