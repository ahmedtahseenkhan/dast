"""Report building over the API: triage + diff + branding on the ScanReport, the
diff's regression inputs, and the compliance CSV/PDF and diff HTML routes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _f(check: str = "reflected-xss", url: str = "https://app.example.com/s") -> Finding:
    return Finding(check_id=check, title=f"F {check}", severity=Severity.HIGH, confidence=0.9,
                   cwe="CWE-79", target_url=url, param="q", location="query", method="GET",
                   evidence={}, remediation="fix")


def _scan(st: AppState, sid: str, findings: list[Finding], at: datetime) -> None:
    st.repo.create_scan({"id": sid, "seed_url": "https://app.example.com/",
                         "target": "app.example.com", "status": "completed",
                         "created_at": at, "started_at": at, "finished_at": at + timedelta(1),
                         "result": {"profile": "deep", "authenticated": None}})
    st.repo.save_findings(sid, findings, seen_at=at)


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def test_build_report_carries_triage_diff_branding_and_times(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REPORT_ORG_NAME", "Acme Security")
    monkeypatch.setenv("DAST_REPORT_LOGO_URL", "https://acme.example/logo.png")
    monkeypatch.setenv("DAST_REPORT_TITLE", "Quarterly Assessment")
    monkeypatch.setenv("DAST_REPORT_PREPARED_FOR", "Client Co")
    st = apimain.state
    f = _f()
    _scan(st, "s1", [f], T0)
    _scan(st, "s2", [f, _f("sqli")], T0 + timedelta(days=2))
    st.set_triage(f.fingerprint, "confirmed", note="real", updated_by="me")

    report = apimain._build_report(st.load_scan("s2"))
    assert report.org_name == "Acme Security" and report.report_title == "Quarterly Assessment"
    assert report.org_logo_url == "https://acme.example/logo.png"
    assert report.prepared_for == "Client Co"
    assert report.triage[f.fingerprint]["status"] == "confirmed"
    assert report.diff is not None and report.diff.baseline_scan_id == "s1"
    assert [x.check_id for x in report.diff.new] == ["sqli"]
    assert report.stats["started_at"] == (T0 + timedelta(days=2)).isoformat()
    assert report.stats["finished_at"] == (T0 + timedelta(days=3)).isoformat()
    assert report.stats["active"] is True and report.stats["dynamic"] is False


def test_diff_uses_previously_fixed_and_known_fingerprints(client) -> None:  # type: ignore[no-untyped-def]
    st = apimain.state
    back, fixed_then_back = _f("came-back"), _f("fixed-then-back")
    _scan(st, "a", [back], T0)
    _scan(st, "b", [fixed_then_back], T0 + timedelta(days=1))  # baseline for c
    st.repo.set_triage(fixed_then_back.fingerprint, "fixed", "", "me", T0 + timedelta(days=2))
    _scan(st, "c", [back, fixed_then_back], T0 + timedelta(days=3))
    diff = st.compute_scan_diff("c")
    assert diff.baseline_scan_id == "b"
    # "came-back" is absent from the baseline but was in scan a → regressed, not new;
    # "fixed-then-back" was closed as fixed before c ran → regressed.
    assert {x.check_id for x in diff.regressed} == {"came-back", "fixed-then-back"}
    assert diff.new == []
    # A fixed verdict written AFTER the scan does not retroactively regress it.
    st.repo.set_triage(back.fingerprint, "fixed", "", "me", T0 + timedelta(days=30))
    assert "came-back" in {x.check_id for x in st.compute_scan_diff("c").regressed}  # known
    _scan(st, "solo", [_f("x", "https://other.example.com/")], T0)
    st.repo.update_scan("solo", target="other.example.com")
    st.repo.set_triage(_f("x", "https://other.example.com/").fingerprint, "fixed", "", "me",
                       T0 + timedelta(days=9))
    assert st.compute_scan_diff("solo").regressed == []


def test_campaign_report_prepared_for_is_the_client(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REPORT_PREPARED_FOR", "env value")
    st = apimain.state
    _scan(st, "s1", [_f()], T0)
    campaign = st.create_campaign("Q3", "Globex", "t", ["s1"])
    report = apimain._build_campaign_report(campaign["id"])
    assert report.prepared_for == "Globex"
    assert report.stats["started_at"] == T0.isoformat()


def test_compliance_csv_pdf_and_diff_html_routes(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from reports import pdf_report

    st = apimain.state
    _scan(st, "s1", [_f()], T0)
    _scan(st, "s2", [_f("sqli")], T0 + timedelta(days=2))

    r = client.get("/scans/s2/report/compliance.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert r.headers["content-disposition"] == (
        'attachment; filename="novascan-app.example.com-compliance-2026-01-03-0000.csv"')
    assert r.text.strip()
    assert client.get("/scans/s2/report/compliance.csv?standards=nope").status_code == 400
    assert client.get("/scans/nope/report/compliance.csv").status_code == 404

    monkeypatch.setattr(pdf_report, "available", lambda: False)
    r = client.get("/scans/s2/report/compliance.pdf")
    assert r.status_code == 503 and "Chromium" in r.json()["detail"]

    captured: dict = {}

    async def fake_pdf(report, *, main_report_href=""):  # type: ignore[no-untyped-def]
        captured["href"] = main_report_href
        return b"%PDF-1.7 fake"

    import reports

    monkeypatch.setattr(pdf_report, "available", lambda: True)
    monkeypatch.setattr(reports, "render_compliance_pdf", fake_pdf)
    r = client.get("/scans/s2/report/compliance.pdf")
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF") and captured["href"] == "report.html"

    r = client.get("/scans/s2/report/diff.html")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "sqli" in r.text or "F sqli" in r.text
    assert client.get("/scans/s2/report/diff.html?baseline=nope").status_code == 404

    html = client.get("/scans/s2/report/compliance.html")
    assert html.status_code == 200 and "report.html" in html.text


def test_a_second_scan_after_one_that_stopped_does_not_call_anything_regressed(client) -> None:  # type: ignore[no-untyped-def]
    """A site's first scan stopped at its time limit; the second completed with the same
    14 findings and 3 more. The report said "14 regressed" beside "no earlier scan to
    compare against": the stopped scan was no baseline, and every finding it shared
    counted as having come back. Nothing went away in between."""
    st = apimain.state
    shared = [_f(f"shared-{i}") for i in range(14)]
    _scan(st, "first", shared, T0)
    st.repo.update_scan("first", status="stopped")
    _scan(st, "second", [*shared, *(_f(f"null-byte-{i}") for i in range(3))],
          T0 + timedelta(days=1))
    diff = st.compute_scan_diff("second")
    assert diff.regressed == []
    # The stopped scan is the comparison, labelled as unfinished.
    assert diff.baseline_scan_id == "first" and diff.baseline_partial
    assert len(diff.unchanged) == 14 and len(diff.new) == 3
    from reports import render_diff_html
    assert "it did not finish" in render_diff_html(diff)
