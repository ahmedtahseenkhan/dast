"""MASVS report-section renderer — pure grouping of mobile findings by MASVS category."""

from __future__ import annotations

from detection import Finding, Severity
from mobile.result import MobileScanResult
from reports.mobile_report import masvs_categories, masvs_summary, render_masvs_section


def _finding(check_id: str, cwe: str, sev: Severity, masvs: str | None) -> Finding:
    evidence = {"masvs": masvs} if masvs else {}
    return Finding(
        check_id=check_id, title=f"{check_id} title", severity=sev, confidence=0.9,
        cwe=cwe, target_url="ipa://app.ipa", location="mobile", method="STATIC",
        evidence=evidence,
    )


def _sample_findings() -> list[Finding]:
    return [
        _finding("mobile-aws-access-key", "CWE-798", Severity.HIGH, "MSTG-STORAGE-14"),
        _finding("mobile-ats-arbitrary-loads", "CWE-319", Severity.MEDIUM, "MSTG-NETWORK-2"),
        _finding("mobile-weak-crypto", "CWE-327", Severity.MEDIUM, "MSTG-CRYPTO-4"),
        _finding("mobile-ios-debuggable", "CWE-489", Severity.HIGH, "MSTG-CODE-2"),
    ]


def test_groups_by_masvs_category_in_order() -> None:
    cats = masvs_categories(_sample_findings())
    ids = [c.category_id for c in cats]
    # Standard order: STORAGE, CRYPTO, NETWORK, CODE (ARCH/AUTH/PLATFORM/RESILIENCE empty).
    assert ids == ["MSTG-STORAGE", "MSTG-CRYPTO", "MSTG-NETWORK", "MSTG-CODE"]
    assert all(len(c.findings) == 1 for c in cats)


def test_accepts_mobile_scan_result() -> None:
    result = MobileScanResult(platform="ios", package_ref="ipa://app.ipa",
                              findings=_sample_findings())
    cats = masvs_categories(result)
    assert {c.category_id for c in cats} == {
        "MSTG-STORAGE", "MSTG-CRYPTO", "MSTG-NETWORK", "MSTG-CODE"
    }


def test_falls_back_to_cwe_when_no_tag() -> None:
    # No MASVS tag → routed by CWE (CWE-319 → NETWORK).
    cats = masvs_categories([_finding("x", "CWE-319", Severity.LOW, None)])
    assert [c.category_id for c in cats] == ["MSTG-NETWORK"]


def test_summary_totals() -> None:
    summary = masvs_summary(_sample_findings())
    assert summary["total_findings"] == 4
    assert summary["severity_totals"] == {"high": 2, "medium": 2}
    assert len(summary["categories"]) == 4


def test_render_html_is_self_contained_and_escaped() -> None:
    html = render_masvs_section(_sample_findings(), package_ref="ipa://<app>.ipa")
    assert html.startswith("<section")
    assert "MSTG-NETWORK" in html and "Network Communication" in html
    assert "&lt;app&gt;" in html  # ref is HTML-escaped
    assert "AKIA" not in html  # no raw secrets leak into the section


def test_empty_result_renders_placeholder() -> None:
    html = render_masvs_section([])
    assert "No mobile findings" in html
    assert masvs_categories([]) == []
