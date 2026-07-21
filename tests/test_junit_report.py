"""JUnit XML report — valid, escaped, correct failure counts."""

from __future__ import annotations

from datetime import UTC, datetime
from xml.etree import ElementTree as ET

from detection import Finding, Severity
from reports import ScanReport, to_junit

XSS_PAYLOAD = '"><svg onload=alert(1)>&dastx'


def _finding(**over) -> Finding:  # type: ignore[no-untyped-def]
    base = dict(
        check_id="reflected-xss", title="Reflected XSS", severity=Severity.HIGH,
        confidence=0.9, cwe="CWE-79", target_url="https://app.example.com/search",
        param="q", location="query", method="GET", owasp="A03:2021 Injection",
        evidence={"payload": XSS_PAYLOAD}, remediation="Encode output.",
    )
    base.update(over)
    return Finding(**base)  # type: ignore[arg-type]


def _report(findings) -> ScanReport:  # type: ignore[no-untyped-def]
    now = datetime(2026, 1, 1, tzinfo=UTC)
    return ScanReport(
        scan_id="s1", target="app.example.com", seed_url="https://app.example.com/",
        status="completed", started_at=now, finished_at=now, generated_at=now,
        findings=findings,
    )


def test_junit_is_valid_xml() -> None:
    xml = to_junit(_report([_finding(), _finding(check_id="sqli", cwe="CWE-89")]))
    root = ET.fromstring(xml)  # raises if malformed → validity assertion
    assert root.tag == "testsuites"
    assert root.attrib["tests"] == "2" and root.attrib["failures"] == "2"


def test_each_finding_is_a_failing_testcase() -> None:
    root = ET.fromstring(to_junit(_report([_finding()])))
    cases = root.findall(".//testcase")
    assert len(cases) == 1
    failure = cases[0].find("failure")
    assert failure is not None
    assert failure.attrib["type"] == "high"
    assert "Encode output." in (failure.text or "")


def test_payload_is_escaped_not_injected() -> None:
    xml = to_junit(_report([_finding()]))
    # Raw payload must not appear unescaped (would break/inject the XML).
    assert "<svg onload=alert(1)>" not in xml
    # But it must round-trip through a parser intact.
    root = ET.fromstring(xml)
    failure = root.find(".//failure")
    assert failure is not None and "svg onload=alert(1)" in (failure.text or "")


def test_clean_scan_is_a_passing_suite() -> None:
    root = ET.fromstring(to_junit(_report([])))
    assert root.attrib["failures"] == "0"
    cases = root.findall(".//testcase")
    assert len(cases) == 1 and cases[0].find("failure") is None  # passing, no failure


def test_failure_count_matches_findings() -> None:
    findings = [_finding(), _finding(check_id="sqli", cwe="CWE-89"),
                _finding(check_id="idor", cwe="CWE-639", severity=Severity.MEDIUM)]
    root = ET.fromstring(to_junit(_report(findings)))
    assert root.attrib["failures"] == "3"
    assert len(root.findall(".//failure")) == 3
