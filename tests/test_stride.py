"""STRIDE classification: the pure CWE→STRIDE map, the Finding property, and reports."""

from __future__ import annotations

from datetime import UTC, datetime

from detection import Finding, Severity, Stride, stride_for_cwe
from detection.stride import _CWE_TO_STRIDE
from reports import ScanReport, render_html, to_json, to_sarif


def _finding(**over) -> Finding:  # type: ignore[no-untyped-def]
    base = dict(
        check_id="sql-injection",
        title="SQL injection",
        severity=Severity.CRITICAL,
        confidence=0.95,
        cwe="CWE-89",
        target_url="https://app.example.com/item",
        param="id",
        location="query",
        method="GET",
        owasp="A03:2021 Injection",
        remediation="Use parameterised queries.",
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
    )


# --- the pure mapping ---------------------------------------------------------------

def test_prefix_and_case_insensitive() -> None:
    assert stride_for_cwe("CWE-89") == stride_for_cwe("cwe-89") == stride_for_cwe("89")
    assert stride_for_cwe("  CWE-89  ") == stride_for_cwe("89")


def test_sqli_maps_to_tampering_and_disclosure() -> None:
    assert stride_for_cwe("CWE-89") == (
        Stride.TAMPERING,
        Stride.INFORMATION_DISCLOSURE,
    )


def test_categories_returned_in_canonical_stride_order() -> None:
    # Regardless of how a mapping is authored, output is S-T-R-I-D-E ordered.
    order = {s: i for i, s in enumerate(Stride)}
    for cwe in _CWE_TO_STRIDE:
        cats = stride_for_cwe(cwe)
        assert list(cats) == sorted(cats, key=lambda s: order[s])


def test_unknown_empty_and_none_are_undetermined() -> None:
    assert stride_for_cwe("CWE-99999") == ()
    assert stride_for_cwe("") == ()
    assert stride_for_cwe(None) == ()


def test_every_mapped_cwe_has_at_least_one_valid_category() -> None:
    for cwe, cats in _CWE_TO_STRIDE.items():
        assert cats, f"{cwe} maps to no categories"
        assert all(isinstance(c, Stride) for c in cats)


# --- the Finding property -----------------------------------------------------------

def test_finding_stride_property_derives_from_cwe() -> None:
    assert _finding(cwe="CWE-89").stride == (
        Stride.TAMPERING,
        Stride.INFORMATION_DISCLOSURE,
    )
    assert _finding(cwe="CWE-99999").stride == ()


# --- report rendering ---------------------------------------------------------------

def test_json_report_carries_stride_labels() -> None:
    doc = to_json(_report([_finding()]))
    assert doc["findings"][0]["stride"] == ["Tampering", "Information Disclosure"]


def test_json_report_stride_empty_when_undetermined() -> None:
    doc = to_json(_report([_finding(cwe="CWE-99999")]))
    assert doc["findings"][0]["stride"] == []


def test_sarif_result_and_rule_carry_stride() -> None:
    doc = to_sarif(_report([_finding()]))
    run = doc["runs"][0]
    assert run["results"][0]["properties"]["stride"] == [
        "Tampering",
        "Information Disclosure",
    ]
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["properties"]["stride"] == ["Tampering", "Information Disclosure"]


def test_html_report_shows_stride_row_and_chart() -> None:
    html = render_html(_report([_finding()]))
    assert "STRIDE category" in html          # per-finding meta table row
    assert "By STRIDE category" in html       # distribution chart heading
    assert "Information Disclosure" in html


def test_html_report_undetermined_finding_renders() -> None:
    html = render_html(_report([_finding(cwe="CWE-99999")]))
    assert "Not determined" in html
