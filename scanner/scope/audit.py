"""Append-only audit log.

Every target contacted, every authorization granted, and every scan start/stop is
recorded here with a UTC timestamp. This is a product safeguard, not a debug aid:
it is the evidence that the scanner only touched what it was authorized to touch.

Phase 1 implementation is a JSON-lines file plus an in-memory mirror. It is
*append-only by contract* — there is no update or delete API. A later phase moves
this to an immutable, tamper-evident store (hash-chained rows in Postgres).

Reads go back to the file when one is configured. The in-memory list only ever
holds what *this process* recorded since it started, so on its own it would make
``GET /audit`` forget everything at each restart and never show the events a
worker process wrote to the same file. The file is the durable record; memory is
just the fast path for a process with no file.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class AuditEvent:
    event: str
    timestamp: datetime
    target: str | None
    detail: Mapping[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        payload = asdict(self)
        payload["timestamp"] = self.timestamp.isoformat()
        payload["detail"] = dict(self.detail)
        return json.dumps(payload, sort_keys=True)

    @classmethod
    def from_json(cls, line: str) -> AuditEvent | None:
        """Parse one JSONL line; ``None`` for anything malformed. A truncated last
        line (process killed mid-write) or a stray edit must not make the whole
        log unreadable — that would defeat its purpose as evidence."""
        try:
            payload = json.loads(line)
            if not isinstance(payload, dict):
                return None
            event = payload["event"]
            ts = datetime.fromisoformat(payload["timestamp"])
            if not isinstance(event, str):
                return None
        except (ValueError, KeyError, TypeError):
            return None
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        target = payload.get("target")
        detail = payload.get("detail")
        return cls(
            event=event,
            timestamp=ts,
            target=target if isinstance(target, str) else None,
            detail=dict(detail) if isinstance(detail, dict) else {},
        )

    def _key(self) -> str:
        return self.to_json()


class AuditLog:
    """Thread-safe append-only sink for audit events."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path else None
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
        self._events: list[AuditEvent] = []
        self._lock = threading.Lock()

    @property
    def path(self) -> Path | None:
        return self._path

    def record(
        self,
        event: str,
        target: str | None = None,
        **detail: Any,
    ) -> AuditEvent:
        entry = AuditEvent(event=event, timestamp=_utcnow(), target=target, detail=detail)
        with self._lock:
            self._events.append(entry)
            if self._path is not None:
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(entry.to_json() + "\n")
        return entry

    def _read_file(self) -> list[AuditEvent]:
        """Caller holds the lock. Returns file events in file order."""
        if self._path is None:
            return []
        try:
            with self._path.open("r", encoding="utf-8") as fh:
                lines = fh.readlines()
        except OSError:
            return []
        out: list[AuditEvent] = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            parsed = AuditEvent.from_json(line)
            if parsed is not None:
                out.append(parsed)
        return out

    def events(
        self, limit: int | None = None, since: datetime | None = None
    ) -> list[AuditEvent]:
        """Return a snapshot copy — callers cannot mutate the log through it.

        With a file configured, the result is the union of what is on disk (every
        process that shares the file, across restarts) and what this process holds
        in memory, de-duplicated, oldest first / newest last. ``since`` keeps only
        events at or after that instant; ``limit`` keeps the newest N. Both are
        applied after the merge, so ``limit`` never hides a worker's event behind
        this process's own.
        """
        with self._lock:
            merged = self._read_file()
            seen = {e._key() for e in merged}
            for e in self._events:
                k = e._key()
                if k not in seen:
                    seen.add(k)
                    merged.append(e)
        # Stable sort: file order (and record order) breaks ties for equal stamps.
        merged.sort(key=lambda e: e.timestamp)
        if since is not None:
            cutoff = since if since.tzinfo is not None else since.replace(tzinfo=UTC)
            merged = [e for e in merged if e.timestamp >= cutoff]
        if limit is not None and limit >= 0:
            merged = merged[-limit:] if limit else []
        return merged

    def find(self, event: str) -> list[AuditEvent]:
        return [e for e in self.events() if e.event == event]
