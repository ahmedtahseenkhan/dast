"""Scan lifecycle endpoints: delete, clear-failed, and re-run's authorization gate."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState


def _fresh() -> AppState:
    apimain.state = AppState(audit_path=None)
    return apimain.state


def _add_scan(st: AppState, scan_id: str, status: str, target: str = "app.example.com") -> None:
    st.repo.create_scan({
        "id": scan_id, "seed_url": f"https://{target}/", "target": target,
        "status": status, "created_at": datetime.now(UTC),
    })


def test_delete_scan_removes_it() -> None:
    st = _fresh()
    _add_scan(st, "s1", "completed")
    client = TestClient(apimain.app)
    assert client.get("/scans/s1").status_code == 200
    assert client.delete("/scans/s1").status_code == 204
    assert client.get("/scans/s1").status_code == 404


def test_delete_unknown_scan_404() -> None:
    _fresh()
    assert TestClient(apimain.app).delete("/scans/nope").status_code == 404


def test_clear_failed_removes_only_failed() -> None:
    st = _fresh()
    _add_scan(st, "ok", "completed")
    _add_scan(st, "bad", "failed")
    _add_scan(st, "stopped1", "stopped")
    client = TestClient(apimain.app)
    body = client.post("/scans/clear-failed").json()
    assert body["deleted"] == 2  # failed + stopped
    assert client.get("/scans/ok").status_code == 200
    assert client.get("/scans/bad").status_code == 404
    assert client.get("/scans/stopped1").status_code == 404


def test_rerun_blocked_when_target_not_authorized() -> None:
    st = _fresh()
    _add_scan(st, "s1", "completed")  # host never authorized on this fresh state
    r = TestClient(apimain.app).post("/scans/s1/rerun")
    assert r.status_code == 403


def test_scan_out_exposes_config_for_cloning() -> None:
    st = _fresh()
    st.repo.create_scan({
        "id": "cfg", "seed_url": "https://app.example.com/", "target": "app.example.com",
        "status": "completed", "created_at": datetime.now(UTC),
        "max_depth": 4, "max_pages": 120, "active": False,
    })
    body = TestClient(apimain.app).get("/scans/cfg").json()
    assert body["max_depth"] == 4 and body["max_pages"] == 120 and body["active"] is False
