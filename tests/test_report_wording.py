"""Report wording found wrong in a client's report (2026-11-30): a chart group named
after one of its members, a summary sentence that did not parse, and a fix example that
never mentioned the field being fixed."""

from __future__ import annotations

from datetime import UTC, datetime

from detection import Finding, Severity
from reports import ScanReport, render_html
from reports.fixes import fixes_for
from reports.html_report import _by_cwe, _cwe_label
from scanner.stack import detect_stack

NOW = datetime(2026, 11, 30, 10, 0, tzinfo=UTC)


def _header_finding(name: str) -> Finding:
    return Finding(
        check_id="security-headers", title=f"Missing or weak security header: {name}",
        severity=Severity.LOW, confidence=1.0, cwe="CWE-693",
        target_url="https://app.example.com/", location="header",
        evidence={"missing": [name]})


def test_a_group_of_headers_is_not_named_after_one_of_them() -> None:
    names = ["Content-Security-Policy", "Permissions-Policy", "Referrer-Policy"]
    ((label, count),) = _by_cwe([_header_finding(n) for n in names])
    assert count == 3
    assert label == "CWE-693 · Missing or weak security header (3 types)"
    assert "Content-Security-Policy" not in label


def test_a_single_finding_keeps_its_own_title() -> None:
    assert _cwe_label(["SQL injection (time-based blind)"]) == "SQL injection (time-based blind)"
    assert _cwe_label(["A", "B"]) == "2 types"  # nothing shared to name the group by


def _summary(findings: list[Finding]) -> str:
    html = render_html(ScanReport(
        scan_id="s", target="app.example.com", seed_url="https://app.example.com/",
        status="completed", started_at=NOW, finished_at=NOW, generated_at=NOW,
        findings=findings, stats={}))
    start = html.index('class="exec-narr"')
    return html[start:html.index("</div>", start)]


def test_the_summary_sentence_about_evidence_reads_as_a_sentence() -> None:
    text = _summary([_header_finding("Referrer-Policy"), _header_finding("Permissions-Policy")])
    # It was "13 observed directly of the findings carry the evidence that …".
    assert "of the findings carry" not in text
    assert "<b>2</b> of the 2 findings carry the evidence that establishes them" in text
    assert "observed directly" in text


def test_the_sql_fix_names_the_field_being_fixed() -> None:
    finding = Finding(
        check_id="sql-injection", title="SQL injection (time-based blind)",
        severity=Severity.HIGH, confidence=0.9, cwe="CWE-89",
        target_url="https://app.example.com/handlers/auth.php", param="username",
        location="body", method="POST", evidence={})
    stack = [d.to_dict() for d in detect_stack(
        [({"X-Powered-By": "PHP/8.4.1", "Server": "nginx/1.30"}, "")])]
    (fix, *_) = fixes_for(finding, stack)
    assert fix.tech == "php"
    assert "`username`" in fix.note and "POST /handlers/auth.php" in fix.note
    assert "form or body field" in fix.note
