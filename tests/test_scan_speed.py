"""A scan's own speed and limits: how many tests run at once, and how long it may run.

They were deployment-wide environment settings. A scan, saved target, schedule or
group scan now carries its own; the deployment's values are the defaults and, for the
time limit and request budget, the ceilings. The scan records what it ran with, and
the progress estimate never promises a finish past the scan's own deadline.
"""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import (
    AppState,
    _estimate,
    _utcnow,
    crawl_seconds,
    request_budget,
    scan_limits,
    speed_problems,
    time_limit_seconds,
)
from detection.checks._browser import SCAN_BROWSER_CONCURRENCY, browser_concurrency
from detection.wire import SCAN_ACTIVE_CONCURRENCY, active_concurrency
from scanner.scope import ScopeConfig, ScopeRule


@pytest.fixture(autouse=True)
def _defaults(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    for name in ("DAST_SCAN_TIMEOUT_SECONDS", "DAST_SCAN_REQUEST_BUDGET",
                 "DAST_SCAN_REQUEST_BUDGET_MAX", "DAST_ACTIVE_CONCURRENCY",
                 "DAST_BROWSER_CONCURRENCY", "DAST_CRAWL_TIMEOUT_SECONDS"):
        monkeypatch.delenv(name, raising=False)


def test_the_deployment_defaults_are_the_limits() -> None:
    assert scan_limits() == {
        "concurrency_default": 5, "browser_concurrency_default": 3, "concurrency_max": 8,
        "time_limit_minutes_default": 30, "time_limit_minutes_max": 30,
        "request_budget_default": 25000, "request_budget_max": 250000,
    }


def test_a_scan_may_be_shorter_than_the_deployment_never_longer(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    assert time_limit_seconds(None) == 1800
    assert time_limit_seconds({"time_limit_minutes": 10}) == 600
    assert time_limit_seconds({"time_limit_minutes": 90}) == 1800  # a schedule saved earlier
    assert crawl_seconds({"time_limit_minutes": 9}) == 180
    assert crawl_seconds(None) == 600
    assert speed_problems({"time_limit_minutes": 31})
    assert speed_problems({"time_limit_minutes": 30, "request_budget": 250000}) == []
    monkeypatch.setenv("DAST_SCAN_TIMEOUT_SECONDS", "7200")
    assert scan_limits()["time_limit_minutes_max"] == 120
    assert speed_problems({"time_limit_minutes": 90}) == []


def test_the_request_budget_has_its_own_ceiling(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    assert request_budget(None) == 25000
    assert request_budget({"request_budget": 500}) == 500
    assert speed_problems({"request_budget": 250001})
    monkeypatch.setenv("DAST_SCAN_REQUEST_BUDGET", "500")
    monkeypatch.setenv("DAST_SCAN_REQUEST_BUDGET_MAX", "1000")
    assert request_budget({"request_budget": 5000}) == 1000  # lowered since it was saved
    assert request_budget(None) == 500


def test_a_scans_concurrency_overrides_the_environment_only_while_set(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_ACTIVE_CONCURRENCY", "4")
    assert active_concurrency() == 4
    token = SCAN_ACTIVE_CONCURRENCY.set(1)
    browser = SCAN_BROWSER_CONCURRENCY.set(6)
    try:
        assert active_concurrency() == 1 and browser_concurrency() == 6
    finally:
        SCAN_BROWSER_CONCURRENCY.reset(browser)
        SCAN_ACTIVE_CONCURRENCY.reset(token)
    assert active_concurrency() == 4 and browser_concurrency() == 3


def test_the_estimate_waits_for_evidence_and_never_passes_the_deadline() -> None:
    state = AppState(audit_path=None)
    record = state.create_scan("https://app.example.com/")
    record.deadline_at = _utcnow() + timedelta(seconds=300)
    early = _estimate(record, 2, 100, 60.0)
    assert "eta_seconds" not in early and "deadline_at" in early
    assert _estimate(record, 20, 100, 60.0)["eta_seconds"] == 240
    assert _estimate(record, 10, 100, 120.0)["eta_seconds"] <= 300  # 1080 s, held to the deadline
    assert "eta_seconds" not in _estimate(record, 100, 100, 600.0)


# --------------------------------------------------------------------- API
@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def test_the_limits_are_published(client: TestClient) -> None:
    assert client.get("/scan-limits").json()["time_limit_minutes_max"] == 30


def test_a_speed_past_the_ceiling_is_refused_before_anything_is_authorized(
    client: TestClient,
) -> None:
    resp = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "speed": {"time_limit_minutes": 600}})
    assert resp.status_code == 422 and "time_limit_minutes" in resp.json()["detail"]
    assert not apimain.state.scope.is_authorized("app.example.com")
    low = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "speed": {"concurrency": 0}})
    assert low.status_code == 422


def test_scans_targets_and_schedules_keep_their_speed(client: TestClient) -> None:
    target = client.post("/targets", json={
        "name": "app", "seed_url": "https://app.example.com/", "authorized_by": "t",
        "confirm": True, "speed": {"concurrency": 2, "time_limit_minutes": 20}})
    assert target.status_code == 201, target.text
    assert target.json()["speed"] == {"concurrency": 2, "time_limit_minutes": 20}

    # A per-scan override replaces the fields it names and keeps the rest.
    scan = client.post(f"/targets/{target.json()['id']}/scan",
                       json={"speed": {"time_limit_minutes": 10}})
    assert scan.status_code == 201, scan.text
    assert scan.json()["speed"] == {"concurrency": 2, "time_limit_minutes": 10}
    reloaded = apimain.state.load_scan_for_run(scan.json()["id"])
    assert reloaded is not None and reloaded.speed == {"concurrency": 2, "time_limit_minutes": 10}

    cleared = client.patch(f"/targets/{target.json()['id']}", json={"speed": None})
    assert cleared.status_code == 200 and cleared.json()["speed"] is None

    sched = client.post("/schedules", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "cron": "0 3 * * *", "speed": {"request_budget": 5000}})
    assert sched.status_code == 201 and sched.json()["speed"] == {"request_budget": 5000}
    patched = client.patch(f"/schedules/{sched.json()['id']}",
                           json={"speed": {"concurrency": 1}})
    assert patched.json()["speed"] == {"concurrency": 1}


# --------------------------------------------------------------- whole scan
@respx.mock
async def test_a_scan_runs_with_its_own_speed_and_records_it(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REVERIFY", "0")
    respx.route(host="app.example.com").mock(return_value=httpx.Response(
        200, text="<html><body><a href='/a?q=1'>a</a></body></html>",
        headers={"content-type": "text/html"}))
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="tester@corp")
    for attr in ("_tls_finding", "_tls_config_findings", "_smuggling_findings",
                 "_email_security_findings", "_cloud_storage_findings"):
        async def none(*a, _attr=attr, **k):  # type: ignore[no-untyped-def]
            return None if _attr == "_tls_finding" else []
        monkeypatch.setattr(state, attr, none)
    record = state.create_scan(
        "https://app.example.com/", max_pages=2, profile="xss",
        speed={"concurrency": 1, "browser_concurrency": 2, "time_limit_minutes": 5,
               "request_budget": 400})
    await state.run_scan(record)
    assert record.status == "completed", record.error
    assert record.result["speed"] == {
        "concurrency": 1, "browser_concurrency": 2, "time_limit_seconds": 300,
        "request_budget": 400, "rate_limit_rps": None,
        "set": {"concurrency": 1, "browser_concurrency": 2, "time_limit_minutes": 5,
                "request_budget": 400},
    }
    # The run's own settings ended with it.
    assert active_concurrency() == 5 and browser_concurrency() == 3
