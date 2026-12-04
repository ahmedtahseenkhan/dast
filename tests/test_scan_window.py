"""Scan windows: a scan waits for its window, stops when it closes, and carries on.

A production target scanned only overnight: a scan started in the day waits; one still
running at the closing time stops and says the window closed; the inputs it did not
reach are tested by a continuation in the next window.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
import api.state as apistate
from api.state import AppState
from scanner.scope import ScopeConfig, ScopeRule
from scheduling.window import ScanWindow

HOST = "https://app.example.com"
NIGHTS = {"days": [0, 1, 2, 3, 4], "start": "22:00", "end": "06:00", "timezone": "Asia/Dubai"}


# ----------------------------------------------------------- window arithmetic
def test_an_overnight_window_in_another_time_zone() -> None:
    w = ScanWindow.from_dict(NIGHTS)
    monday_noon = datetime(2026, 12, 7, 8, 0, tzinfo=UTC)  # 12:00 in Dubai
    assert not w.is_open(monday_noon)
    assert w.next_open(monday_noon) == datetime(2026, 12, 7, 18, 0, tzinfo=UTC)
    late = datetime(2026, 12, 7, 23, 0, tzinfo=UTC)  # 03:00 Tuesday in Dubai
    assert w.closes_at(late) == datetime(2026, 12, 8, 2, 0, tzinfo=UTC)
    # Friday night runs into Saturday morning; Saturday night is closed.
    assert w.is_open(datetime(2026, 12, 12, 0, 30, tzinfo=UTC))
    saturday = datetime(2026, 12, 12, 19, 0, tzinfo=UTC)
    assert not w.is_open(saturday)
    assert w.next_open(saturday) == datetime(2026, 12, 14, 18, 0, tzinfo=UTC)
    assert "overnight" in w.describe()


def _closed_now(now: datetime | None = None) -> dict:
    """A window that is closed at ``now``: an hour that starts two hours from now."""
    now = now or datetime.now(UTC)
    start = (now + timedelta(hours=2)).strftime("%H:%M")
    end = (now + timedelta(hours=3)).strftime("%H:%M")
    return {"days": list(range(7)), "start": start, "end": end, "timezone": "UTC",
            "continue_next": True}


# ------------------------------------------------------------------ waiting
@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def test_a_scan_outside_its_window_waits_and_is_released_when_it_opens(
    client: TestClient,
) -> None:
    resp = client.post("/quickscan", json={
        "target_url": f"{HOST}/", "authorized_by": "t", "confirm": True,
        "window": _closed_now()})
    assert resp.status_code == 201, resp.text
    scan_id = resp.json()["id"]
    row = apimain.state.repo.get_scan(scan_id)
    assert row["status"] == "waiting" and row["result"]["phase"] == "waiting"
    not_before = datetime.fromisoformat(row["result"]["not_before"])
    assert not apimain.state.release_waiting_scans(not_before - timedelta(seconds=1))
    released: list = []
    apimain.state.scheduler_tick("t", now=not_before, dispatch=released.append)
    assert [r.id for r in released] == [scan_id]
    assert apimain.state.repo.get_scan(scan_id)["status"] == "queued"


def test_a_waiting_scan_is_cancelled_at_once(client: TestClient) -> None:
    scan_id = client.post("/quickscan", json={
        "target_url": f"{HOST}/", "authorized_by": "t", "confirm": True,
        "window": _closed_now()}).json()["id"]
    assert client.post(f"/scans/{scan_id}/cancel").json()["status"] == "cancelled"


def test_a_bad_window_is_refused(client: TestClient) -> None:
    for window in ({"start": "22:00", "end": "22:00"},
                   {"start": "22:00", "end": "06:00", "timezone": "Mars/Olympus"},
                   {"start": "22:00", "end": "06:00", "days": [7]},
                   {"start": "25:00", "end": "06:00"}):
        resp = client.post("/quickscan", json={
            "target_url": f"{HOST}/", "authorized_by": "t", "confirm": True, "window": window})
        assert resp.status_code == 422, window


def test_targets_and_schedules_keep_their_window(client: TestClient) -> None:
    target = client.post("/targets", json={
        "name": "prod", "seed_url": f"{HOST}/", "authorized_by": "t", "confirm": True,
        "window": NIGHTS})
    assert target.status_code == 201 and target.json()["window"]["timezone"] == "Asia/Dubai"
    sched = client.post("/schedules", json={
        "target_url": f"{HOST}/", "authorized_by": "t", "confirm": True,
        "cron": "0 3 * * *", "window": NIGHTS})
    assert sched.status_code == 201 and sched.json()["window"]["start"] == "22:00"
    cleared = client.patch(f"/targets/{target.json()['id']}", json={"window": None})
    assert cleared.json()["window"] is None


# ------------------------------------------- stopping at close, carrying on
def _slow_app() -> None:
    page = "".join(f'<a href="/item?id={i}">i</a>' for i in range(6))

    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.15)
        return httpx.Response(200, text=f"<html>{page} {request.url.params.get('id', '')}</html>",
                              headers={"content-type": "text/html"})

    respx.route(host="app.example.com").mock(side_effect=slow)


def _scan_state(monkeypatch) -> AppState:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REVERIFY", "0")
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="tester@corp")
    for attr in ("_tls_finding", "_tls_config_findings", "_smuggling_findings",
                 "_email_security_findings", "_cloud_storage_findings"):
        async def none(*a, _attr=attr, **k):  # type: ignore[no-untyped-def]
            return None if _attr == "_tls_finding" else []
        monkeypatch.setattr(state, attr, none)
    return state


@respx.mock
async def test_a_scan_the_window_closes_on_stops_and_continues_in_the_next(
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    _slow_app()
    state = _scan_state(monkeypatch)
    window = _closed_now()
    first_run = {"done": False}
    real_hold = AppState.hold_for_window

    def hold(self, record, now=None):  # type: ignore[no-untyped-def]
        if record.continues is None and not first_run["done"]:
            return False  # the first scan starts inside its window
        return real_hold(self, record, now)

    def closing(self, record, reserve=apistate._WINDOW_RESERVE_S):  # type: ignore[no-untyped-def]
        record.window_closes_at = apistate._utcnow() + timedelta(seconds=1)
        return 1.0  # the window closes a second into the run

    monkeypatch.setattr(AppState, "hold_for_window", hold)
    monkeypatch.setattr(AppState, "_window_left", closing)
    record = state.create_scan(f"{HOST}/", max_pages=4, profile="xss", window=window)
    await state.run_scan(record)
    first_run["done"] = True

    assert record.status == "stopped", record.error
    assert record.result["stop_reason"].startswith("the scan window closed")
    follow = [d for d in state.repo.list_scans() if d.get("continues") == record.id]
    assert len(follow) == 1 and follow[0]["status"] == "waiting"
    assert follow[0]["window"]["start"] == window["start"]


def test_a_continuation_tests_only_what_was_left(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from scanner.inputs import InjectableInput, InputLocation

    state = AppState(audit_path=None)
    done = InjectableInput(url=f"{HOST}/a", method="GET", location=InputLocation.QUERY,
                           name="q", example_value="1")
    left = InjectableInput(url=f"{HOST}/b", method="GET", location=InputLocation.QUERY,
                           name="id", example_value="2")
    state.repo.create_scan({
        "id": "s1", "seed_url": f"{HOST}/", "target": "app.example.com", "status": "stopped",
        "created_at": datetime.now(UTC), "result": {
            "endpoints_tested": [f"{HOST}/a", f"{HOST}/b"],
            "inputs_untested": [[f"{HOST}/b", "query", "id"]],
            "passes": [{"pass": "active", "state": "cut"}]}})
    state.repo.save_inputs("s1", [done, left])
    follow = state.create_continuation("s1", None)
    assert follow.continues == "s1"
    assert state._continue_plan(follow)
    assert [i.name for i in follow.imported_inputs] == ["id"]
    assert follow.continue_summary["mode"] == "rest"
    # Stopped during the crawl: scanned again in full.
    state.repo.create_scan({"id": "s2", "seed_url": f"{HOST}/", "target": "app.example.com",
                            "status": "stopped", "created_at": datetime.now(UTC),
                            "result": {"passes": []}})
    again = state.create_continuation("s2", None)
    assert state._continue_plan(again) and again.imported_inputs is None


def test_only_a_stopped_scan_with_work_left_continues(client: TestClient) -> None:
    apimain.state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    apimain.state.authorize("app.example.com", authorized_by="t")
    for scan_id, status, result in (
            ("done", "completed", {"passes": [{"pass": "active", "state": "done"}]}),
            ("whole", "stopped", {"passes": [{"pass": "active", "state": "done"}]})):
        apimain.state.repo.create_scan({
            "id": scan_id, "seed_url": f"{HOST}/", "target": "app.example.com",
            "status": status, "created_at": datetime.now(UTC), "result": result})
        assert client.post(f"/scans/{scan_id}/continue").status_code == 409
