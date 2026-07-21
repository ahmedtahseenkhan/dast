"""Append-only audit log.

Every target contacted, every authorization granted, and every scan start/stop is
recorded here with a UTC timestamp. This is a product safeguard, not a debug aid:
it is the evidence that the scanner only touched what it was authorized to touch.

Phase 1 implementation is a JSON-lines file plus an in-memory mirror. It is
*append-only by contract* — there is no update or delete API. A later phase moves
this to an immutable, tamper-evident store (hash-chained rows in Postgres).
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


class AuditLog:
    """Thread-safe append-only sink for audit events."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path else None
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
        self._events: list[AuditEvent] = []
        self._lock = threading.Lock()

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

    def events(self) -> list[AuditEvent]:
        """Return a snapshot copy — callers cannot mutate the log through it."""
        with self._lock:
            return list(self._events)

    def find(self, event: str) -> list[AuditEvent]:
        return [e for e in self.events() if e.event == event]
