"""Report generation: JSON, SARIF, and (escaped) HTML."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from reports import ScanReport, render_html, to_json, to_sarif

XSS_PAYLOAD = '"><svg onload=alert(1)>dastx123'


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
        evidence={"detection_payload": XSS_PAYLOAD, "reflection": f"<div>{XSS_PAYLOAD}</div>"},
        remediation="Contextually encode output.",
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
        stats={"pages_crawled": 3, "injectable_inputs": 2},
    )


def test_json_report_structure() -> None:
    doc = to_json(_report([_finding(), _finding(check_id="sql-injection", cwe="CWE-89")]))
    assert doc["summary"]["total"] == 2
    assert doc["summary"]["high"] == 2
    assert {f["cwe"] for f in doc["findings"]} == {"CWE-79", "CWE-89"}
    assert doc["tool"]["name"] == "NovaScan"


def test_sarif_report_levels_and_rules() -> None:
    doc = to_sarif(
        _report(
            [
                _finding(),  # high → error
                _finding(check_id="security-headers", severity=Severity.MEDIUM, cwe="CWE-693"),
            ]
        )
    )
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["reflected-xss"] == "error"
    assert levels["security-headers"] == "warning"
    # Cross-run alert identity for GitHub/Azure code scanning, and real help text.
    for r in run["results"]:
        assert r["partialFingerprints"]["novascan/v1"]
    rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "reflected-xss")
    assert rule["helpUri"] == "https://cwe.mitre.org/data/definitions/79.html"
    assert rule["help"]["text"]
    assert "example.com" not in run["tool"]["driver"]["informationUri"]
    # Rules are de-duplicated by check id.
    assert len(run["tool"]["driver"]["rules"]) == 2


def test_html_report_escapes_payloads() -> None:
    """The report must never render live payloads unescaped (self-XSS guard)."""
    html = render_html(_report([_finding()]))
    assert "<svg onload=alert(1)>" not in html  # raw payload must not appear
    assert "&lt;svg onload=alert(1)&gt;" in html  # it appears escaped
    assert "Reflected XSS" in html
    assert "Contextually encode output." in html


def test_html_report_handles_zero_findings() -> None:
    html = render_html(_report([]))
    assert "No verified findings." in html


def test_by_type_panel_itemizes_grouped_findings() -> None:
    """A single grouped 'security-headers' finding must fan out into per-header rows
    in the By-type panel, while remaining ONE finding card / one severity pill."""
    headers = _finding(
        check_id="security-headers",
        title="Missing or weak security headers",
        severity=Severity.LOW,
        cwe="CWE-693",
        owasp="A05:2021 Security Misconfiguration",
        evidence={"missing": ["Content-Security-Policy", "X-Frame-Options / CSP frame-ancestors"]},
    )
    html = render_html(_report([headers]))
    assert "No Content-Security-Policy header" in html
    assert "No X-Frame-Options header" in html
    # The grouped card title still appears once (the finding itself is not split).
    assert html.count("Missing or weak security headers") >= 1


# ------------------------------------------------------------------ API routes
def _client_with_scan(findings) -> TestClient:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)
    st = apimain.state
    # Persist the scan (reads now go through the DB, the source of truth).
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


def test_report_endpoints_serve_all_formats() -> None:
    client = _client_with_scan([_finding()])

    rj = client.get("/scans/s1/report.json")
    assert rj.status_code == 200 and rj.json()["summary"]["total"] == 1

    rs = client.get("/scans/s1/report.sarif")
    assert rs.status_code == 200 and rs.json()["version"] == "2.1.0"

    rh = client.get("/scans/s1/report.html")
    assert rh.status_code == 200
    assert rh.headers["content-type"].startswith("text/html")
    assert "<svg onload=alert(1)>" not in rh.text  # escaped in the served HTML too


def test_report_404_for_unknown_scan() -> None:
    client = _client_with_scan([])
    assert client.get("/scans/nope/report.json").status_code == 404


# ------------------------------------------------------------------ PDF export
async def test_pdf_export_produces_valid_pdf() -> None:
    """HTML→PDF via Chromium. Skipped where Playwright/Chromium isn't installed."""
    import pytest

    from reports import pdf_report

    if not pdf_report.available():
        pytest.skip("Playwright/Chromium not installed")
    pdf = await pdf_report.render_pdf(_report([_finding()]))
    assert pdf[:5] == b"%PDF-" and len(pdf) > 1000


def test_report_attests_only_its_own_target() -> None:
    """A report must not leak every scanned host's authorization/scope — only its own."""
    import api.main as apimain
    from scanner.scope import ScopeConfig, ScopeRule

    apimain.state = AppState(audit_path=None)
    st = apimain.state
    st.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host="a.example.com", schemes=frozenset({"https"})),
        ScopeRule(host="b.example.com", schemes=frozenset({"https"})),
    )))
    st.authorize("a.example.com", authorized_by="alice@x")
    st.authorize("b.example.com", authorized_by="bob@x")
    st.repo.create_scan({
        "id": "sa", "seed_url": "https://a.example.com/", "target": "a.example.com",
        "status": "completed", "created_at": datetime.now(UTC), "result": {},
    })

    report = apimain._build_report(st.load_scan("sa"))
    assert [a["target"] for a in report.authorizations] == ["a.example.com"]
    assert [a["authorized_by"] for a in report.authorizations] == ["alice@x"]
    assert all("a.example.com" in r for r in report.scope_rules)
    assert not any("b.example.com" in r for r in report.scope_rules)  # other target hidden
