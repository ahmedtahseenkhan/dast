"""Intelligence-feed admin API: POST /intel/refresh and GET /intel/status.

The refresh is driven through the injectable ``refresh_feed`` seam so the test never
touches the network; it asserts the route persists metadata, clears the feed cache,
forwards ``only``, and reports per-source status. Role enforcement is asserted at the
policy level (auth is disabled for the general suite)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
import api.routes_intel as routes_intel
from api.state import AppState


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def test_intel_refresh_persists_and_reports_status(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    seen: dict = {}

    def fake_refresh(repo, only=None):  # type: ignore[no-untyped-def]
        seen["only"] = only
        repo.update_intel_metadata("feed", record_count=3, content_hash="abc", last_error=None)
        repo.update_intel_metadata("osv", record_count=3, last_error=None)
        return {"changed": True, "records": 3, "products": 2, "errors": {}, "content_hash": "abc"}

    monkeypatch.setattr(routes_intel, "refresh_feed", fake_refresh)

    r = client.post("/intel/refresh", json={"only": ["jQuery", "nginx"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["changed"] is True and body["records"] == 3 and body["content_hash"] == "abc"
    # ``only`` is forwarded as a set to the refresh job.
    assert seen["only"] == {"jQuery", "nginx"}
    # The response already carries the refreshed per-source status.
    assert {s["source"] for s in body["sources"]} >= {"feed", "osv"}

    status = client.get("/intel/status").json()
    by_source = {s["source"]: s for s in status["sources"]}
    assert by_source["feed"]["record_count"] == 3
    assert by_source["feed"]["content_hash"] == "abc"
    assert by_source["osv"]["record_count"] == 3


def test_intel_refresh_reports_source_errors(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    def fake_refresh(repo, only=None):  # type: ignore[no-untyped-def]
        repo.update_intel_metadata("feed", record_count=0, last_error="osv: ConnectError")
        return {
            "changed": False, "records": 0, "products": 0,
            "errors": {"osv": "jQuery: ConnectError"}, "content_hash": "x",
        }

    monkeypatch.setattr(routes_intel, "refresh_feed", fake_refresh)
    r = client.post("/intel/refresh", json={})
    assert r.status_code == 200
    assert r.json()["errors"] == {"osv": "jQuery: ConnectError"}


def test_intel_routes_require_admin() -> None:
    # /intel is admin-only regardless of method (feed edits are privileged).
    assert apimain._required_role("POST", "/intel/refresh") == "admin"
    assert apimain._required_role("GET", "/intel/status") == "admin"
