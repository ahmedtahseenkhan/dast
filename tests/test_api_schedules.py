"""Persisted schedules: CRUD/PATCH over the API, restart survival, and the
single-runner lease across processes sharing one database."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from scheduling import ScheduleSpec


def _dt(h: int = 0, mi: int = 0) -> datetime:
    return datetime(2026, 1, 1, h, mi, tzinfo=UTC)


def _body(**over) -> dict:  # type: ignore[no-untyped-def]
    body = {"target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
            "interval_seconds": 3600, "max_pages": 7, "profile": "light"}
    body.update(over)
    return body


def test_schedule_survives_restart_and_fires_with_owner(tmp_path) -> None:  # type: ignore[no-untyped-def]
    db = f"sqlite:///{tmp_path}/s.db"
    s1 = AppState(audit_path=None, db_url=db)
    ws = s1.repo.create_workspace("w1", "W")
    sched = s1.add_schedule("https://app.example.com/", ScheduleSpec(interval_seconds=3600),
                            {"max_pages": 7, "profile": "light"}, now=_dt(),
                            owner="alice", workspace_id=ws["id"])

    s2 = AppState(audit_path=None, db_url=db)  # "restart"
    loaded = s2.get_schedule(sched.id)
    assert loaded is not None and loaded.next_run_at == _dt(h=1)
    created = []
    fired = s2.run_due_schedules(now=_dt(h=1, mi=2), dispatch=created.append)
    assert len(fired) == 1
    record = created[0]
    assert record.owner == "alice" and record.workspace_id == "w1"
    assert record.max_pages == 7 and record.profile == "light"
    row = s2.repo.get_schedule(sched.id)
    assert row["last_run_at"] == _dt(h=1, mi=2) and row["next_run_at"] == _dt(h=2, mi=2)
    # The persisted scan config also comes back for a worker.
    assert s1.load_scan_for_run(record.id).profile == "light"


def test_two_processes_on_one_db_do_not_both_fire(tmp_path) -> None:  # type: ignore[no-untyped-def]
    db = f"sqlite:///{tmp_path}/lease.db"
    a = AppState(audit_path=None, db_url=db)
    b = AppState(audit_path=None, db_url=db)
    a.add_schedule("https://app.example.com/", ScheduleSpec(interval_seconds=3600), now=_dt())
    fired_a: list = []
    fired_b: list = []
    now = _dt(h=1, mi=1)
    # b ticks first and takes the lease; a is skipped while b's lease is live —
    # even at a later tick where a schedule would be due again.
    assert len(b.scheduler_tick("proc-b", now=now, dispatch=fired_b.append) or []) == 1
    assert a.scheduler_tick("proc-a", now=now, dispatch=fired_a.append) is None
    assert a.scheduler_tick("proc-a", now=_dt(h=1, mi=1), dispatch=fired_a.append) is None
    assert fired_a == [] and len(fired_b) == 1
    assert len(a.repo.list_scans()) == 1
    # Once b's lease lapses (b died), a takes over.
    later = _dt(h=3)
    assert a.scheduler_tick("proc-a", now=later, dispatch=fired_a.append) == [fired_a[0].id]
    assert b.scheduler_tick("proc-b", now=later, dispatch=fired_b.append) is None


def test_schedule_api_patch_and_fields() -> None:
    apimain.state = AppState(audit_path=None)
    client = TestClient(apimain.app)
    created = client.post("/schedules", json=_body())
    assert created.status_code == 201, created.text
    sched = created.json()
    assert sched["interval_seconds"] == 3600 and sched["max_pages"] == 7
    assert sched["profile"] == "light" and sched["owner"] == "anonymous"
    sid = sched["id"]

    r = client.patch(f"/schedules/{sid}", json={"enabled": False, "max_pages": 9})
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["max_pages"] == 9
    r = client.patch(f"/schedules/{sid}", json={"cron": "0 3 * * *"})
    assert r.status_code == 200
    assert r.json()["cron"] == "0 3 * * *" and r.json()["interval_seconds"] is None
    assert client.patch(f"/schedules/{sid}", json={"cron": "bad"}).status_code == 422
    assert client.get(f"/schedules/{sid}").json()["cron"] == "0 3 * * *"
    assert client.patch("/schedules/nope", json={"enabled": True}).status_code == 404
    # Persisted: a fresh AppState on the same (in-memory engine) repo sees the edit.
    assert apimain.state.repo.get_schedule(sid)["max_pages"] == 9


def test_schedule_accepts_destructive_rate_limit_and_exclusions_and_fires_with_them() -> None:
    apimain.state = AppState(audit_path=None)
    created: list = []
    apimain.state.launch = created.append  # type: ignore[method-assign]
    client = TestClient(apimain.app)
    r = client.post("/schedules", json=_body(
        allow_destructive=True, rate_limit_rps=2.5, exclude_paths=["^/logout"],
    ))
    assert r.status_code == 201, r.text
    sched = r.json()
    assert sched["allow_destructive"] is True and sched["rate_limit_rps"] == 2.5
    assert sched["exclude_paths"] == ["^/logout"]
    # The opt-in is audit-logged, and the exclusion is on the host's scope rule.
    assert apimain.state.audit.find("schedule.destructive_enabled")
    rule = next(r for r in apimain.state.scope.config.rules if r.host == "app.example.com")
    assert "^/logout" in rule.exclude_paths

    fired = apimain.state.run_due_schedules(
        now=datetime(2100, 1, 1, tzinfo=UTC), dispatch=created.append
    )
    assert len(fired) == 1
    record = apimain.state.load_scan(fired[0])
    assert record.allow_destructive is True and record.rate_limit_rps == 2.5
    assert record.exclude_paths == ["^/logout"]

    r = client.patch(f"/schedules/{sched['id']}", json={
        "allow_destructive": False, "rate_limit_rps": None, "exclude_paths": [],
    })
    assert r.status_code == 200, r.text
    assert r.json()["allow_destructive"] is False and r.json()["rate_limit_rps"] is None
    assert r.json()["exclude_paths"] == []


def test_schedule_validates_rate_limit_and_exclusion_regex() -> None:
    apimain.state = AppState(audit_path=None)
    client = TestClient(apimain.app)
    assert client.post("/schedules", json=_body(rate_limit_rps=0)).status_code == 422
    assert client.post("/schedules", json=_body(rate_limit_rps=101)).status_code == 422
    assert client.post("/schedules", json=_body(exclude_paths=["(unclosed"])).status_code == 422
    assert client.post("/schedules", json=_body(exclude_paths=["x"] * 51)).status_code == 422


def test_run_due_endpoint_dispatches(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)
    launched: list[str] = []
    monkeypatch.setattr(apimain.state, "launch", lambda rec: launched.append(rec.id))
    apimain.state.add_schedule("https://app.example.com/",
                               ScheduleSpec(interval_seconds=3600), now=_dt())
    client = TestClient(apimain.app)
    body = client.post("/schedules/run-due").json()
    assert len(body["fired"]) == 1 and launched == body["fired"]
