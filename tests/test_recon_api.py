"""Recon API endpoints — discovery reporting and the port-scan authorization gate."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState


@pytest.fixture
def client(monkeypatch) -> TestClient:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)
    # Never touch the network from tests: stub the scanner itself.
    async def _no_scan(hosts, **kw):  # type: ignore[no-untyped-def]
        from recon import HostScan, OpenPort

        return [
            HostScan(host=h, backend="stub", open_ports=[OpenPort(port=3306, service="mysql")])
            for h in hosts
        ]

    monkeypatch.setattr(apimain, "scan_hosts", _no_scan)
    return TestClient(apimain.app)


def _in_scope(client: TestClient, host: str) -> None:
    client.put("/scope", json={"rules": [{"host": host, "schemes": ["https"]}]})


def test_port_scan_requires_the_authorization_attestation(client: TestClient) -> None:
    _in_scope(client, "app.acme.example")
    resp = client.post("/recon/scan", json={
        "hosts": ["app.acme.example"], "authorized_by": "tester", "confirm": False,
    })
    assert resp.status_code == 400


def test_out_of_scope_host_is_refused_not_scanned(client: TestClient) -> None:
    _in_scope(client, "app.acme.example")
    body = client.post("/recon/scan", json={
        "hosts": ["evil.example"], "authorized_by": "tester", "confirm": True,
    }).json()
    assert body["refused"] == ["evil.example"]
    assert body["scanned"] == []          # nothing was probed
    assert body["findings"] == []


def test_in_scope_host_is_scanned_and_yields_findings(client: TestClient) -> None:
    _in_scope(client, "app.acme.example")
    body = client.post("/recon/scan", json={
        "hosts": ["app.acme.example"], "authorized_by": "tester", "confirm": True,
    }).json()
    assert body["refused"] == []
    assert [s["host"] for s in body["scanned"]] == ["app.acme.example"]
    # the stubbed open MySQL port becomes a real finding
    titles = [f["title"] for f in body["findings"]]
    assert any("MySQL" in t for t in titles)
    assert body["findings"][0]["severity"] == "high"


def test_mixed_batch_scans_only_the_authorized_hosts(client: TestClient) -> None:
    _in_scope(client, "app.acme.example")
    body = client.post("/recon/scan", json={
        "hosts": ["app.acme.example", "evil.example"],
        "authorized_by": "tester", "confirm": True,
    }).json()
    assert [s["host"] for s in body["scanned"]] == ["app.acme.example"]
    assert body["refused"] == ["evil.example"]


def test_refusals_are_audited(client: TestClient) -> None:
    _in_scope(client, "app.acme.example")
    client.post("/recon/scan", json={
        "hosts": ["evil.example"], "authorized_by": "tester", "confirm": True,
    })
    events = [e["event"] for e in client.get("/audit").json()]
    assert "recon.refused" in events


def test_discovery_reports_scope_status_without_scanning(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from recon.discovery import DiscoveredHost, DiscoveryResult

    async def _fake_discover(root, **kw):  # type: ignore[no-untyped-def]
        return DiscoveryResult(
            root=root,
            hosts=[
                DiscoveredHost("app.acme.example", "ct", ("192.0.2.1",), True),
                DiscoveredHost("old.acme.example", "ct", (), False),
            ],
            sources_used=["certificate-transparency"],
        )

    monkeypatch.setattr(apimain, "discover", _fake_discover)
    _in_scope(client, "app.acme.example")

    body = client.post("/recon/discover", json={"root": "acme.example"}).json()
    assert body["total"] == 2 and body["live"] == 1
    by_host = {h["host"]: h for h in body["hosts"]}
    # discovery states scope/authorization status so the operator chooses what to scan
    assert by_host["app.acme.example"]["in_scope"] is True
    assert by_host["app.acme.example"]["authorized"] is False
    assert by_host["old.acme.example"]["in_scope"] is False
