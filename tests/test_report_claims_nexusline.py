"""What app.nexusline.io's report claimed, and what it should have said.

The GRC team checked the authenticated scan of 2026-11-16 against their code: all 20
High findings (LDAP injection) were two FastAPI validation errors, and the report
built its headline claims on them. It rated the target "High risk", said "These
findings are real", showed "89% verified" and a check mark beside "confirm it by
hand", counted 333 inputs tested beside a banner saying 106 of 273, put PCI DSS and
GDPR at "Gaps found", and filed a Host-header finding under server-side request
forgery. This report has the same shape: twenty inferred High findings whose signal
reproduced, a handful of observed ones, and a scan that ran out of time.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from html import unescape

from detection import Finding, Severity
from detection.provenance import needs_manual_check
from reports import ScanReport, render_html
from reports.executive import build_brief, category_for
from reports.prioritize import prioritize
from scanner.transport import HttpTransaction

HOST = "app.example.com"
T0 = datetime(2026, 11, 16, tzinfo=UTC)


def _ldap(param: str) -> Finding:
    url = f"https://{HOST}/api/v1/{param}s"
    return Finding(
        check_id="ldap-injection", title="LDAP injection (filter-differential)",
        severity=Severity.HIGH, confidence=0.7, cwe="CWE-90", owasp="A03:2021 Injection",
        target_url=url, param=param, location="query", method="GET", verified=True,
        evidence={"technique": "filter-differential"},
        transaction=HttpTransaction("GET", f"{url}?{param}=x*", 422,
                                    {"content-type": "application/json"},
                                    '{"detail":[{"type":"uuid_parsing"}]}', 1.0),
    )


def _plain(check_id: str, sev: Severity, cwe: str, path: str = "/") -> Finding:
    return Finding(check_id=check_id, title=check_id, severity=sev, confidence=0.9,
                   cwe=cwe, target_url=f"https://{HOST}{path}", verified=True)


FINDINGS = [
    *(_ldap(f"p{i}") for i in range(20)),
    _plain("tls-configuration", Severity.MEDIUM, "CWE-327"),
    _plain("csp-unsafe-inline", Severity.LOW, "CWE-693"),
    _plain("email-dmarc-weak", Severity.LOW, "CWE-16"),
    _plain("malformed-input-handling", Severity.LOW, "CWE-388", "/api/v1/search"),
    _plain("security-txt-missing", Severity.INFO, "CWE-200", "/.well-known/security.txt"),
]

STATS = {
    "profile": "deep", "active": True, "authenticated": True, "pages_crawled": 60,
    "injectable_inputs": 333, "inputs_tested": 106, "inputs_total": 273,
    "inputs_capped": 60, "stop_reason": "time limit reached",
    "passes": [{"pass": "active", "state": "cut", "unit": "inputs", "done": 106,
                "total": 273}],
}


def _report() -> ScanReport:
    return ScanReport(scan_id="s1", target=HOST, seed_url=f"https://{HOST}/",
                      status="stopped", started_at=T0, finished_at=T0, generated_at=T0,
                      findings=list(FINDINGS), stats=dict(STATS))


def _text(html: str) -> str:
    html = re.sub(r"<script.*?</script>|<style.*?</style>", "", html, flags=re.S)
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", html)))


def test_the_twenty_are_the_ones_to_check_by_hand() -> None:
    assert sum(needs_manual_check(f) for f in FINDINGS) == 21  # and the 500 error
    assert not needs_manual_check(FINDINGS[20])  # TLS: observed in the handshake


def test_the_html_report_rates_and_counts_what_is_settled() -> None:
    text = _text(render_html(_report()))
    # The posture rests on the TLS finding; the inferred twenty are named beside it.
    assert "Risk posture Elevated + 20 high to confirm" in text
    assert "Aggregated risk posture: Elevated (+ 20 high to confirm)" in text
    assert "These findings are real" not in text
    assert "The findings below are what it reached, not the whole picture." in text
    assert "remediate these first" not in text
    assert "20 high-severity or above were inferred and need a manual check" in text
    # No percentage of "verified": a reproduced difference is not an established finding.
    assert "verified evidence" not in text and "Verified" not in text
    assert "Confirmed or observed 4 of 25" in text
    assert "✓ verified" not in text
    # One card per kind of finding: the LDAP group and the 500 error.
    assert text.count("inferred: confirm by hand") == 2
    assert "observed directly" in text  # the TLS card
    # Inputs: what was tested, of what was to be tested; found is a separate number.
    assert "Inputs tested 106 of 273" in text
    assert "Inputs found 333" in text
    assert "Inputs tested 333" not in text


def test_compliance_gaps_rest_on_settled_findings() -> None:
    text = _text(render_html(_report()))
    # TLS 1.0 is a real PCI DSS gap; GDPR's only "gap" was the inferred twenty.
    assert re.search(r"PCI DSS 4\.0 ✖ Gaps found", text)
    assert re.search(r"GDPR To confirm \(inferred findings only\)", text)
    assert "Control areas to confirm (inferred findings): A03:2021" in text


def test_the_brief_rates_and_heads_with_what_is_settled() -> None:
    brief = build_brief(_report())
    assert brief.posture == "medium"
    assert brief.posture_label == "Moderate risk (20 high findings to confirm)"
    assert "should be fixed now" not in brief.headline
    assert brief.headline.startswith(f"{HOST} has no confirmed critical or high-risk")
    assert "20 high-severity findings were inferred and need a manual check" in brief.headline
    assert "106 of 273 inputs" in brief.overview[0]


def test_a_reproduced_inference_is_not_prioritised_as_verified() -> None:
    issue = {"severity": "high", "cvss_score": 8.2, "verified": True,
             "provenance": "inferred"}
    assert "unverified (needs confirmation)" in prioritize(issue).factors
    confirmed = {**issue, "provenance": "confirmed"}
    assert "verified (reproducible evidence)" in prioritize(confirmed).factors


def test_dns_rebinding_is_a_request_handling_flaw() -> None:
    assert category_for("dns-rebinding").title == "Request handling flaws"
    assert category_for("ssrf").title == "Server-side request forgery"
