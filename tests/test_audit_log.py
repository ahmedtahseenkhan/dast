"""The audit log reads back from disk: history survives a restart and a worker
process's events are visible to the API."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta

from scanner.scope.audit import AuditEvent, AuditLog


def test_in_memory_only_when_no_path() -> None:
    log = AuditLog()
    log.record("scan.started", target="a", scan_id="1")
    log.record("scan.finished", target="a", scan_id="1")
    assert [e.event for e in log.events()] == ["scan.started", "scan.finished"]
    assert log.find("scan.finished")[0].detail == {"scan_id": "1"}
    assert [e.event for e in log.events(limit=1)] == ["scan.finished"]
    assert log.events(limit=0) == []


def test_events_survive_a_restart(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "audit.jsonl"
    first = AuditLog(path)
    first.record("authorization.granted", target="app.example.com", by="alice")
    first.record("scan.started", target="app.example.com", scan_id="s1")

    restarted = AuditLog(path)  # fresh process: empty in-memory list
    events = restarted.events()
    assert [e.event for e in events] == ["authorization.granted", "scan.started"]
    assert events[0].target == "app.example.com" and events[0].detail == {"by": "alice"}
    assert events[0].timestamp.tzinfo is not None


def test_worker_events_visible_to_api_without_duplicating_own(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "audit.jsonl"
    api = AuditLog(path)
    worker = AuditLog(path)
    api.record("scan.queued", target="a", scan_id="s1")
    worker.record("scan.started", target="a", scan_id="s1")
    worker.record("scan.finished", target="a", scan_id="s1")
    api.record("scan.deleted", target="a", scan_id="s1")

    # Each process holds only its own events in memory, but sees all four —
    # each exactly once, oldest first / newest last.
    for log in (api, worker):
        assert [e.event for e in log.events()] == [
            "scan.queued", "scan.started", "scan.finished", "scan.deleted"
        ]
    assert [e.event for e in api.events(limit=2)] == ["scan.finished", "scan.deleted"]


def test_since_filters_and_accepts_naive_utc(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "audit.jsonl"
    old = AuditEvent("old.event", datetime(2026, 1, 1, tzinfo=UTC), None, {})
    path.write_text(old.to_json() + "\n")
    log = AuditLog(path)
    log.record("new.event")
    cutoff = datetime.now(UTC) - timedelta(minutes=1)
    assert [e.event for e in log.events(since=cutoff)] == ["new.event"]
    assert [e.event for e in log.events(since=cutoff.replace(tzinfo=None))] == ["new.event"]
    assert [e.event for e in log.events(since=datetime(2025, 1, 1, tzinfo=UTC))] == [
        "old.event", "new.event"
    ]


def test_malformed_lines_are_skipped_not_fatal(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "audit.jsonl"
    good = AuditEvent("ok", datetime(2026, 1, 1, tzinfo=UTC), "t", {"k": 1})
    path.write_text(
        good.to_json() + "\n"
        + "not json at all\n"
        + "\n"
        + json.dumps({"event": "no-timestamp"}) + "\n"
        + json.dumps({"event": "bad-ts", "timestamp": "yesterday"}) + "\n"
        + json.dumps(["a", "list"]) + "\n"
        + json.dumps({"event": 42, "timestamp": "2026-01-01T00:00:00+00:00"}) + "\n"
        + good.to_json()[:-5]  # truncated last line (process killed mid-write)
    )
    log = AuditLog(path)
    events = log.events()
    assert [e.event for e in events] == ["ok"]
    assert events[0].detail == {"k": 1}
    assert AuditEvent.from_json("{") is None


def test_missing_or_unreadable_file_yields_memory_only(tmp_path) -> None:  # type: ignore[no-untyped-def]
    log = AuditLog(tmp_path / "sub" / "audit.jsonl")
    assert log.events() == []  # file not created until the first record
    log.record("before.rotate")
    log.path.unlink()  # someone rotated the file away
    log.record("after.rotate")
    # The rotated-away event is still in this process's memory; the new one is
    # both in memory and in the freshly re-created file.
    assert [e.event for e in log.events()] == ["before.rotate", "after.rotate"]
    assert [e.event for e in AuditLog(log.path).events()] == ["after.rotate"]


def test_concurrent_records_all_land(tmp_path) -> None:  # type: ignore[no-untyped-def]
    log = AuditLog(tmp_path / "audit.jsonl")

    def worker(n: int) -> None:
        for i in range(50):
            log.record("tick", thread=n, i=i)
            log.events(limit=5)  # interleave reads with writes

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    events = log.events()
    assert len(events) == 200
    assert len(AuditLog(log.path).events()) == 200
    stamps = [e.timestamp for e in events]
    assert stamps == sorted(stamps), "newest last"
