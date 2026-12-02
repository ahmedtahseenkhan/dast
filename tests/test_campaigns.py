"""Multi-target campaigns: one engagement over many hosts, one rolled-up report."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def _campaign_body(targets: list[str], **over) -> dict:  # type: ignore[no-untyped-def]
    body = {
        "name": "ACME Q3 external",
        "client": "ACME Corp",
        "targets": targets,
        "authorized_by": "tester@acme.example",
        "confirm": True,
        "max_depth": 0,
        "max_pages": 1,
        "active": False,  # passive only — no payloads at unreachable hosts
    }
    body.update(over)
    return body


def test_campaign_creates_one_scan_per_target(client: TestClient) -> None:
    targets = ["https://a.example.com/", "https://b.example.com/", "https://c.example.com/"]
    resp = client.post("/campaigns", json=_campaign_body(targets))
    assert resp.status_code == 201
    body = resp.json()
    assert body["client"] == "ACME Corp"
    assert len(body["scan_ids"]) == 3
    assert body["rollup"]["targets"] == 3
    # every target became its own scan
    assert {s["target"] for s in body["scans"]} == {"a.example.com", "b.example.com",
                                                    "c.example.com"}


def test_campaign_requires_authorization_attestation(client: TestClient) -> None:
    resp = client.post("/campaigns", json=_campaign_body(["https://a.example.com/"],
                                                         confirm=False))
    assert resp.status_code == 400
    # nothing was created
    assert client.get("/campaigns").json() == []


def test_campaign_authorizes_every_target(client: TestClient) -> None:
    targets = ["https://a.example.com/", "https://b.example.com/"]
    client.post("/campaigns", json=_campaign_body(targets))
    authorized = {a["target"] for a in client.get("/authorizations").json()}
    assert {"a.example.com", "b.example.com"} <= authorized


def test_campaign_is_listable_and_fetchable(client: TestClient) -> None:
    created = client.post("/campaigns", json=_campaign_body(["https://a.example.com/"])).json()
    assert len(client.get("/campaigns").json()) == 1
    fetched = client.get(f"/campaigns/{created['id']}").json()
    assert fetched["id"] == created["id"] and fetched["name"] == "ACME Q3 external"
    assert client.get("/campaigns/does-not-exist").status_code == 404


def test_campaign_rollup_report_merges_all_targets(client: TestClient) -> None:
    targets = ["https://a.example.com/", "https://b.example.com/"]
    created = client.post("/campaigns", json=_campaign_body(targets)).json()

    html = client.get(f"/campaigns/{created['id']}/report.html")
    assert html.status_code == 200
    assert html.headers["content-type"].startswith("text/html")
    assert "ACME Corp" in html.text  # client-level, not per-app

    doc = client.get(f"/campaigns/{created['id']}/report.json").json()
    assert doc["scan"]["target"] == "ACME Corp"
    # both hosts are attested in the one report
    assert "a.example.com" in doc["scan"]["seed_url"]
    assert "b.example.com" in doc["scan"]["seed_url"]


def test_campaign_delete(client: TestClient) -> None:
    created = client.post("/campaigns", json=_campaign_body(["https://a.example.com/"])).json()
    assert client.delete(f"/campaigns/{created['id']}").status_code == 204
    assert client.get(f"/campaigns/{created['id']}").status_code == 404
    assert client.delete(f"/campaigns/{created['id']}").status_code == 404


def test_rollup_counts_severities_across_scans() -> None:
    from detection import Finding, Severity

    state = AppState(audit_path=None)
    a = state.create_scan("https://a.example.com/")
    b = state.create_scan("https://b.example.com/")
    a.status = b.status = "completed"

    def _f(sev: Severity, cid: str) -> Finding:
        return Finding(check_id=cid, title=cid, severity=sev, confidence=0.9,
                       cwe="CWE-1", target_url="https://a.example.com/")

    a.findings = [_f(Severity.HIGH, "x"), _f(Severity.LOW, "y")]
    b.findings = [_f(Severity.HIGH, "z")]

    rollup = state.campaign_rollup([a, b])
    assert rollup["targets"] == 2
    assert rollup["findings"] == 3
    assert rollup["findings_by_severity"]["high"] == 2
    assert rollup["findings_by_severity"]["low"] == 1
    assert rollup["running"] == 0


def test_one_refused_target_stops_the_campaign_before_any_scan_starts(client: TestClient) -> None:
    # The metadata address is refused by the egress policy. Checked target by target
    # inside the dispatch loop, the first target was already scanning when the
    # second was refused, though the docstring promised a check before any traffic.
    targets = ["https://a.example.com/", "http://169.254.169.254/"]
    resp = client.post("/campaigns", json=_campaign_body(targets))
    assert resp.status_code == 422 and "169.254.169.254" in resp.json()["detail"]
    assert client.get("/scans").json() == []
    assert client.get("/campaigns").json() == []
    assert "a.example.com" not in {a["target"] for a in client.get("/authorizations").json()}
