"""Report enrichment: metadata panel, partial banner, reference links, CVE rows,
white-label branding, the since-last-scan panel, SARIF invocations and JSON triage."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from detection import Finding, Severity
from detection.cvss import INFO_DISCLOSURE
from reports import ScanReport, compute_diff, render_html, to_json, to_sarif
from reports.references import (
    cve_ids,
    cwe_url,
    evidence_references,
    finding_references,
    owasp_url,
)
from scanner.transport import HttpTransaction

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _finding(**over) -> Finding:  # type: ignore[no-untyped-def]
    base = dict(
        check_id="reflected-xss",
        title="Reflected XSS",
        severity=Severity.HIGH,
        confidence=0.9,
        cwe="CWE-79",
        target_url="https://app.example.com/search",
        param="q",
        location="query",
        method="GET",
        owasp="A03:2021 Injection",
        evidence={"payload": "<x>"},
        remediation="Encode output.",
    )
    base.update(over)
    return Finding(**base)  # type: ignore[arg-type]


def _component_finding() -> Finding:
    """Shaped like detection/checks/known_components.py emits."""
    return _finding(
        check_id="known-vulnerable-component",
        title="Known-vulnerable component: nginx 1.10.0",
        cwe="CWE-1035",
        owasp="A06:2021 Vulnerable and Outdated Components",
        param=None,
        evidence={
            "product": "nginx",
            "version": "1.10.0",
            "cves": [
                {"cve": "CVE-2021-23017", "severity": "high", "summary": "resolver"},
                {"cve": "CVE-2019-20372", "severity": "medium", "summary": "error_page"},
            ],
            "critical_and_high": ["CVE-2021-23017"],
            "references": ["https://nginx.org/en/security_advisories.html"],
        },
    )


def _report(findings, **over) -> ScanReport:  # type: ignore[no-untyped-def]
    base = dict(
        scan_id="scan1",
        target="app.example.com",
        seed_url="https://app.example.com/",
        status="completed",
        started_at=NOW,
        finished_at=NOW,
        generated_at=NOW,
        findings=findings,
        stats={"pages_crawled": 3, "injectable_inputs": 2},
    )
    base.update(over)
    return ScanReport(**base)  # type: ignore[arg-type]


# ------------------------------------------------------------- references
def test_cwe_and_owasp_urls() -> None:
    assert cwe_url("CWE-79") == "https://cwe.mitre.org/data/definitions/79.html"
    assert cwe_url("cwe-89") == "https://cwe.mitre.org/data/definitions/89.html"
    assert cwe_url("") == "" and cwe_url("not-a-cwe") == ""
    assert owasp_url("A03:2021 Injection") == "https://owasp.org/Top10/A03_2021-Injection/"
    assert owasp_url("A10:2021 Server-Side Request Forgery").startswith(
        "https://owasp.org/Top10/A10_2021-"
    )
    assert owasp_url("API1:2023 BOLA").startswith("https://owasp.org/API-Security/editions/2023/")
    assert owasp_url("Something else") == "https://owasp.org/www-project-top-ten/"
    assert owasp_url("") == ""


def test_cve_ids_extracted_from_every_evidence_shape() -> None:
    assert cve_ids({"cves": [{"cve": "CVE-2021-23017"}]}) == ["CVE-2021-23017"]
    assert cve_ids({"cve": "cve-2020-1234"}) == ["CVE-2020-1234"]
    # De-duplicated, first-seen order preserved (known_components sorts worst-first).
    assert cve_ids({"cve_ids": ["CVE-2020-1234", "CVE-2020-1234", "CVE-2021-10001"]}) == [
        "CVE-2020-1234", "CVE-2021-10001",
    ]
    assert cve_ids({"payload": "CVE-2020-9999 mentioned in a payload"}) == []  # wrong key
    assert cve_ids({}) == [] and cve_ids(None) == []


def test_finding_references_are_curated_and_deduplicated() -> None:
    refs = finding_references(_component_finding())
    assert refs[0] == "https://cwe.mitre.org/data/definitions/1035.html"
    assert "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/" in refs
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-23017" in refs
    assert "https://nvd.nist.gov/vuln/detail/CVE-2019-20372" in refs
    assert "https://nginx.org/en/security_advisories.html" in refs
    assert len(refs) == len(set(refs))
    prose = {"references": "see https://a.example/x, and http://b.example/y"}
    assert evidence_references(prose) == ["https://a.example/x", "http://b.example/y"]


# ------------------------------------------------------------ HTML report
def test_html_links_cwe_and_owasp_and_lists_cves_from_evidence() -> None:
    html = render_html(_report([_component_finding()]))
    assert 'href="https://cwe.mitre.org/data/definitions/1035.html"' in html
    assert 'href="https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"' in html
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2021-23017"' in html
    assert "Not Assigned or Unknown" not in html
    assert ">References<" in html
    assert 'href="https://nginx.org/en/security_advisories.html"' in html


def test_html_cve_row_is_honest_when_no_cve_applies() -> None:
    html = render_html(_report([_finding()]))
    assert "Not assigned" in html and "weakness class" in html
    assert "nvd.nist.gov" not in html


def test_html_metadata_panel_shows_scan_facts() -> None:
    stats = {
        "profile": "light", "stop_reason": "max_requests reached", "requests_sent": 4321,
        "authenticated": True, "links_found": 77, "waf_challenge": "Cloudflare",
        "withheld_findings": 3, "pages_crawled": 9, "active": True, "dynamic": False,
    }
    html = render_html(_report([_finding()], stats=stats, status="stopped"))
    for needle in ("Scan profile", ">light<", "Requests sent", ">4321<", "Authenticated",
                   "Links found", ">77<", "WAF challenge", ">Cloudflare<",
                   "Withheld findings", ">3<", "Stop reason", "max_requests reached",
                   "JS rendering", "Active checks"):
        assert needle in html, needle


def test_partial_results_banner_only_when_stopped_early() -> None:
    assert "Partial results" not in render_html(_report([]))
    html = render_html(_report([], stats={"stop_reason": "deadline exceeded"}))
    assert "Partial results" in html
    assert 'role="alert"' in html
    assert "deadline exceeded" in html


def test_metadata_panel_omits_absent_fields() -> None:
    html = render_html(_report([], stats={}))
    assert "Requests sent" not in html and "WAF challenge" not in html
    assert "Stop reason" not in html


def test_finding_cards_and_instances_carry_fingerprint_anchors() -> None:
    a = _finding(target_url="https://app.example.com/a")
    b = _finding(target_url="https://app.example.com/b")
    html = render_html(_report([a, b]))  # same check+title → one grouped card
    assert f'id="finding-{a.fingerprint}"' in html
    assert f'id="finding-{b.fingerprint}"' in html
    assert html.count("finding-" + a.fingerprint) >= 1


# ------------------------------------------------------------ branding
def test_white_label_branding_on_cover_and_footer() -> None:
    html = render_html(_report(
        [_finding()], org_name="Acme Security <Ltd>", org_logo_url="https://acme.example/logo.png",
        report_title="Quarterly Web Assessment", prepared_for="Client & Co",
    ))
    assert "Acme Security &lt;Ltd&gt;" in html and "<Ltd>" not in html
    assert 'src="https://acme.example/logo.png"' in html
    assert "Quarterly Web Assessment" in html
    assert "Prepared for <b>Client &amp; Co</b>" in html
    assert "Prepared by Acme Security" in html
    assert "generated with NovaScan" in html
    assert "<title>Acme Security &lt;Ltd&gt; report" in html


def test_branding_falls_back_to_tool_name() -> None:
    html = render_html(_report([]))
    assert "NovaScan — Application Security Assessment" in html
    assert "Generated by NovaScan" in html
    assert "<img" not in html.split('<div class="cover">')[1].split("</div>")[0]


def test_logo_url_scheme_is_restricted() -> None:
    html = render_html(_report([], org_name="X", org_logo_url="javascript:alert(1)"))
    assert "javascript:" not in html
    assert "<img" not in html


def test_json_carries_branding_block() -> None:
    doc = to_json(_report([], org_name="Acme", prepared_for="Client"))
    assert doc["branding"] == {
        "org_name": "Acme", "org_logo_url": "", "report_title": "", "prepared_for": "Client",
    }


# ------------------------------------------------------ since-last-scan panel
def test_html_renders_since_last_scan_panel_when_diff_present() -> None:
    back = _finding(check_id="sql-injection", title="SQL Injection", cwe="CWE-89")
    diff = compute_diff([], [back, _finding()], current_scan_id="scan1", baseline_scan_id="scan0",
                        previously_fixed={back.fingerprint})
    html = render_html(_report([back, _finding()], diff=diff))
    assert "Since last scan" in html
    assert "Regressed" in html
    assert f'href="#finding-{back.fingerprint}"' in html
    assert f'id="finding-{back.fingerprint}"' in html  # the link resolves
    assert "Since last scan" not in render_html(_report([back]))


def test_json_includes_diff_when_present() -> None:
    f = _finding()
    diff = compute_diff([], [f], current_scan_id="scan1", baseline_scan_id=None)
    doc = to_json(_report([f], diff=diff))
    assert doc["diff"]["summary"]["new"] == 1
    assert "diff" not in to_json(_report([f]))


# ---------------------------------------------------------------- SARIF
def test_sarif_invocations_and_automation_details() -> None:
    stats = {"stop_reason": None, "profile": "deep", "requests_sent": 10,
             "coverage_warnings": ["JavaScript rendering was off."]}
    run = to_sarif(_report([_finding()], stats=stats))["runs"][0]
    (inv,) = run["invocations"]
    assert inv["executionSuccessful"] is True
    assert inv["startTimeUtc"] == "2026-01-01T00:00:00Z"
    assert inv["endTimeUtc"] == "2026-01-01T00:00:00Z"
    assert inv["toolExecutionNotifications"][0]["message"]["text"].startswith("JavaScript")
    assert inv["properties"]["profile"] == "deep"
    assert run["automationDetails"]["id"] == "novascan/app.example.com/scan1"


def test_sarif_stopped_scan_is_not_successful_and_id_without_scan_id() -> None:
    run = to_sarif(_report([], status="stopped", scan_id="",
                           stats={"stop_reason": "budget"}))["runs"][0]
    (inv,) = run["invocations"]
    assert inv["executionSuccessful"] is False
    assert "(budget)" in inv["exitCodeDescription"]
    assert inv["toolExecutionNotifications"][0]["level"] == "error"
    assert run["automationDetails"]["id"] == "novascan/app.example.com"


def test_sarif_times_fall_back_to_stats_strings_and_tolerate_none() -> None:
    run = to_sarif(_report([], started_at=None, finished_at=None,
                           stats={"started_at": "2026-02-02T10:00:00+01:00"}))["runs"][0]
    (inv,) = run["invocations"]
    assert inv["startTimeUtc"] == "2026-02-02T09:00:00Z"
    assert "endTimeUtc" not in inv


def test_sarif_result_carries_curl_reproduction_and_references() -> None:
    tx = HttpTransaction(
        url="https://app.example.com/search?q=%3Cx%3E", method="GET",
        request_headers={"Accept": "*/*"}, request_body=None, status_code=200,
        response_headers={}, text="<x>", elapsed_ms=12.0,
    )
    f = _finding(transaction=tx)
    doc = to_sarif(_report([f, _component_finding()]))
    results = doc["runs"][0]["results"]
    with_tx = next(r for r in results if r["ruleId"] == "reflected-xss")
    assert with_tx["properties"]["reproduction"]["curl"].startswith("curl -i -s -k ")
    assert "codeFlows" not in with_tx
    assert with_tx["properties"]["references"][0].endswith("/79.html")
    assert with_tx["partialFingerprints"]["novascan/v1"] == f.fingerprint
    comp = next(r for r in results if r["ruleId"] == "known-vulnerable-component")
    assert "reproduction" not in comp["properties"]  # no transaction → no command
    assert comp["properties"]["cves"] == ["CVE-2021-23017", "CVE-2019-20372"]
    json.dumps(doc)  # serialisable


# ----------------------------------------------------------------- JSON
def test_json_findings_carry_fingerprint_triage_and_references() -> None:
    f = _finding(cvss=INFO_DISCLOSURE)
    triage = {
        f.fingerprint: {
            "status": "confirmed", "note": "seen in prod", "assignee": "alice",
            "updated_by": "bob", "updated_at": NOW,
            "first_seen": "2025-12-01T00:00:00+00:00", "last_seen": NOW,
            "internal": "not exported",
        }
    }
    doc = to_json(_report([f, _component_finding()], triage=triage))
    row = next(r for r in doc["findings"] if r["check_id"] == "reflected-xss")
    assert row["fingerprint"] == f.fingerprint
    assert row["triage"]["status"] == "confirmed"
    assert row["triage"]["assignee"] == "alice"
    assert row["triage"]["first_seen"] == "2025-12-01T00:00:00+00:00"
    assert row["triage"]["last_seen"] == NOW.isoformat()  # datetimes serialised
    assert "internal" not in row["triage"]
    other = next(r for r in doc["findings"] if r["check_id"] != "reflected-xss")
    assert other["triage"] is None
    assert other["cves"] == ["CVE-2021-23017", "CVE-2019-20372"]
    assert row["references"][0].endswith("/79.html")
    json.dumps(doc)  # nothing un-serialisable leaked through


def test_json_without_triage_map_still_has_fingerprint() -> None:
    doc = to_json(_report([_finding()]))
    assert doc["findings"][0]["fingerprint"]
    assert doc["findings"][0]["triage"] is None
