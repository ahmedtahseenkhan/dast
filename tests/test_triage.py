"""Finding lifecycle / triage: stable fingerprints, persistent status, issues view."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity


def _finding(check: str = "reflected-xss", param: str = "q") -> Finding:
    return Finding(
        check_id=check,
        title="Reflected XSS",
        severity=Severity.HIGH,
        confidence=0.9,
        cwe="CWE-79",
        target_url="https://app.example.com/search",
        param=param,
        location="query",
        method="GET",
        evidence={},
        remediation="encode output",
    )


def _client_with_findings(findings, scan_ids=("s1",)) -> TestClient:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)
    st = apimain.state
    for sid in scan_ids:
        st.repo.create_scan(
            {"id": sid, "seed_url": "https://app.example.com/", "target": "app.example.com",
             "status": "completed", "created_at": datetime.now(UTC), "result": {}}
        )
        st.repo.save_findings(sid, findings)
    return TestClient(apimain.app)


def test_fingerprint_is_stable_and_discriminating() -> None:
    assert _finding().fingerprint == _finding().fingerprint
    assert _finding(param="other").fingerprint != _finding().fingerprint
    assert _finding(check="sql-injection").fingerprint != _finding().fingerprint


def test_findings_default_to_status_new() -> None:
    f = _finding()
    client = _client_with_findings([f])
    data = client.get("/scans/s1/findings").json()
    assert data[0]["fingerprint"] == f.fingerprint
    assert data[0]["status"] == "new"


def test_triage_status_persists_onto_findings() -> None:
    f = _finding()
    client = _client_with_findings([f])
    r = client.post(
        f"/findings/{f.fingerprint}/triage",
        json={"status": "false_positive", "note": "auto-escaped template"},
    )
    assert r.status_code == 200 and r.json()["status"] == "false_positive"
    # the verdict now rides on the scan's findings
    assert client.get("/scans/s1/findings").json()[0]["status"] == "false_positive"


def test_issues_view_dedupes_across_scans_with_counts() -> None:
    f = _finding()
    client = _client_with_findings([f], scan_ids=("s1", "s2"))
    apimain.state.set_triage(f.fingerprint, "confirmed")
    issues = client.get("/findings").json()
    match = next(i for i in issues if i["fingerprint"] == f.fingerprint)
    assert match["occurrences"] == 2  # same vuln seen in two scans → one issue
    assert match["status"] == "confirmed"


def test_invalid_status_rejected() -> None:
    f = _finding()
    client = _client_with_findings([f])
    r = client.post(f"/findings/{f.fingerprint}/triage", json={"status": "bogus"})
    assert r.status_code == 422
