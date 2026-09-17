"""Persisted schedules and the scheduler lease (one loop across many replicas)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from storage import Database, Repository

T0 = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)


@pytest.fixture
def repo(tmp_path) -> Repository:  # type: ignore[no-untyped-def]
    return Repository(Database(f"sqlite:///{tmp_path}/s.db"))


def test_schedule_crud(repo: Repository) -> None:
    created = repo.create_schedule(
        "sch1", "https://app.example.com/", "0 2 * * *", kind="cron", max_depth=3,
        max_pages=200, dynamic=True, profile="deep", authorized_by="alice",
        next_run_at=T0, owner="u1", workspace_id="ws1",
    )
    assert created["id"] == "sch1" and created["enabled"] is True
    assert created["last_run_at"] is None and created["next_run_at"] == T0
    got = repo.get_schedule("sch1")
    assert got["spec"] == "0 2 * * *" and got["dynamic"] is True and got["profile"] == "deep"
    assert got["owner"] == "u1" and got["workspace_id"] == "ws1"
    assert repo.get_schedule("nope") is None

    repo.create_schedule("sch2", "https://b/", "every 6h", kind="interval", enabled=False)
    assert [s["id"] for s in repo.list_schedules()] == ["sch1", "sch2"]
    assert [s["id"] for s in repo.list_schedules(enabled=True)] == ["sch1"]
    assert [s["id"] for s in repo.list_schedules(workspace_id="ws1")] == ["sch1"]
    assert [s["id"] for s in repo.list_schedules(owner="u1")] == ["sch1"]

    ran = T0 + timedelta(minutes=1)
    assert repo.update_schedule("sch1", last_run_at=ran, next_run_at=T0 + timedelta(days=1),
                                id="ignored", created_at="ignored") is True
    got = repo.get_schedule("sch1")
    assert got["last_run_at"] == ran and got["next_run_at"] == T0 + timedelta(days=1)
    assert got["id"] == "sch1"
    assert repo.update_schedule("nope", enabled=False) is False
    with pytest.raises(ValueError):
        repo.update_schedule("sch1", colour="red")
    assert repo.delete_schedule("sch1") is True
    assert repo.delete_schedule("sch1") is False


def test_due_schedules(repo: Repository) -> None:
    repo.create_schedule("late", "https://a/", "*", next_run_at=T0 - timedelta(hours=2))
    repo.create_schedule("now", "https://b/", "*", next_run_at=T0)
    repo.create_schedule("future", "https://c/", "*", next_run_at=T0 + timedelta(minutes=1))
    repo.create_schedule("off", "https://d/", "*", next_run_at=T0 - timedelta(hours=1),
                         enabled=False)
    repo.create_schedule("unplanned", "https://e/", "*")  # next_run_at None: never due
    assert [s["id"] for s in repo.due_schedules(T0)] == ["late", "now"]
    assert [s["id"] for s in repo.due_schedules(T0 + timedelta(minutes=1))] == [
        "late", "now", "future"
    ]


# -------------------------------------------------------------------- leases
def test_lease_is_exclusive_until_it_expires(repo: Repository) -> None:
    assert repo.acquire_lease("scheduler", "api-1", 30, now=T0) is True
    assert repo.acquire_lease("scheduler", "api-2", 30, now=T0 + timedelta(seconds=10)) is False
    lease = repo.get_lease("scheduler")
    assert lease["holder"] == "api-1" and lease["expires_at"] == T0 + timedelta(seconds=30)
    # The holder renews and pushes the expiry out.
    assert repo.acquire_lease("scheduler", "api-1", 30, now=T0 + timedelta(seconds=20)) is True
    assert repo.get_lease("scheduler")["expires_at"] == T0 + timedelta(seconds=50)
    assert repo.acquire_lease("scheduler", "api-2", 30, now=T0 + timedelta(seconds=45)) is False
    # The holder dies; once the lease lapses another replica takes over.
    assert repo.acquire_lease("scheduler", "api-2", 30, now=T0 + timedelta(seconds=50)) is True
    assert repo.get_lease("scheduler")["holder"] == "api-2"
    assert repo.acquire_lease("scheduler", "api-1", 30, now=T0 + timedelta(seconds=51)) is False


def test_lease_names_are_independent_and_release_is_holder_only(repo: Repository) -> None:
    assert repo.acquire_lease("scheduler", "api-1", 30, now=T0) is True
    assert repo.acquire_lease("reaper", "api-2", 30, now=T0) is True
    assert repo.release_lease("scheduler", "api-2") is False
    assert repo.get_lease("scheduler")["holder"] == "api-1"
    assert repo.release_lease("scheduler", "api-1") is True
    assert repo.get_lease("scheduler") is None
    assert repo.acquire_lease("scheduler", "api-2", 30, now=T0) is True
