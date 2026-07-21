"""Recurring-scan scheduling — cron/interval engine, due firing, API CRUD."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from scheduling import Schedule, ScheduleSpec, cron_next_after


def _dt(y=2026, mo=1, d=1, h=0, mi=0) -> datetime:
    return datetime(y, mo, d, h, mi, tzinfo=UTC)


# ------------------------------------------------------------------ cron engine
def test_daily_cron_next() -> None:
    # 03:00 every day; from 01:00 → same day 03:00.
    assert cron_next_after("0 3 * * *", _dt(h=1)) == _dt(h=3)
    # From 04:00 → next day 03:00.
    assert cron_next_after("0 3 * * *", _dt(h=4)) == _dt(d=2, h=3)


def test_step_cron_every_15_min() -> None:
    assert cron_next_after("*/15 * * * *", _dt(h=10, mi=7)) == _dt(h=10, mi=15)
    assert cron_next_after("*/15 * * * *", _dt(h=10, mi=15)) == _dt(h=10, mi=30)


def test_day_of_week_cron() -> None:
    # Mondays (dow=1) at 00:00. 2026-01-01 is a Thursday → next Monday is 2026-01-05.
    assert cron_next_after("0 0 * * 1", _dt(d=1)) == _dt(d=5)


def test_list_and_range_fields() -> None:
    nxt = cron_next_after("0 9-17 * * *", _dt(h=8))  # business hours, top of hour
    assert nxt == _dt(h=9)
    nxt2 = cron_next_after("30 0 1,15 * *", _dt(d=2))  # 1st & 15th at 00:30
    assert nxt2 == _dt(d=15, mi=30)


def test_invalid_cron_rejected() -> None:
    with pytest.raises(ValueError):
        ScheduleSpec(cron="0 3 * *")  # only 4 fields
    with pytest.raises(ValueError):
        ScheduleSpec(cron="99 3 * * *")  # minute out of range


def test_spec_requires_exactly_one_mode() -> None:
    with pytest.raises(ValueError):
        ScheduleSpec()  # neither
    with pytest.raises(ValueError):
        ScheduleSpec(cron="0 3 * * *", interval_seconds=60)  # both


def test_interval_next_after() -> None:
    spec = ScheduleSpec(interval_seconds=3600)
    assert spec.next_after(_dt(h=1)) == _dt(h=2)


# ------------------------------------------------------------------ Schedule model
def test_schedule_due_and_advance() -> None:
    s = Schedule(id="1", seed_url="https://app/", spec=ScheduleSpec(interval_seconds=3600))
    s.schedule_from(_dt(h=0))
    assert s.next_run_at == _dt(h=1)
    assert not s.due(_dt(h=0, mi=30))  # not yet
    assert s.due(_dt(h=1, mi=1))       # past next_run
    s.mark_fired(_dt(h=1, mi=1))
    assert s.last_run_at == _dt(h=1, mi=1)
    assert s.next_run_at == _dt(h=2, mi=1)  # advanced


def test_disabled_schedule_never_due() -> None:
    s = Schedule(id="1", seed_url="https://app/", spec=ScheduleSpec(interval_seconds=60),
                 enabled=False)
    s.schedule_from(_dt())
    assert not s.due(_dt(h=5))


# ------------------------------------------------------------- run_due_schedules
def test_run_due_fires_and_advances(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    st = AppState(audit_path=None)
    launched: list[str] = []
    monkeypatch.setattr(st, "launch", lambda rec: launched.append(rec.id))

    s = st.add_schedule("https://app.example.com/", ScheduleSpec(interval_seconds=3600),
                        now=_dt(h=0))
    assert s.next_run_at == _dt(h=1)

    # Not due yet.
    assert st.run_due_schedules(now=_dt(h=0, mi=30)) == []
    assert launched == []

    # Due → one scan fired, schedule advanced.
    fired = st.run_due_schedules(now=_dt(h=1, mi=5))
    assert len(fired) == 1 and launched == fired
    assert s.next_run_at == _dt(h=2, mi=5)
    assert s.last_run_at == _dt(h=1, mi=5)


# --------------------------------------------------------------------- API CRUD
def _client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def test_schedule_crud_endpoints() -> None:
    client = _client()
    r = client.post("/schedules", json={
        "target_url": "https://app.example.com/", "authorized_by": "tester",
        "confirm": True, "cron": "0 3 * * *",
    })
    assert r.status_code == 201
    sched = r.json()
    assert sched["cron"] == "0 3 * * *" and sched["next_run_at"] is not None
    assert sched["target"] == "app.example.com"

    listed = client.get("/schedules").json()
    assert len(listed) == 1 and listed[0]["id"] == sched["id"]

    assert client.delete(f"/schedules/{sched['id']}").status_code == 204
    assert client.get("/schedules").json() == []


def test_schedule_requires_authorization() -> None:
    client = _client()
    r = client.post("/schedules", json={
        "target_url": "https://app.example.com/", "authorized_by": "", "confirm": False,
        "interval_seconds": 3600,
    })
    assert r.status_code == 400


def test_schedule_invalid_spec_rejected() -> None:
    client = _client()
    r = client.post("/schedules", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
    })  # neither cron nor interval
    assert r.status_code == 422
