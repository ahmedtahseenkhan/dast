"""Out-of-band Application Security Testing (OAST) collaborator.

Blind vulnerabilities (blind SSRF, blind SQLi/RCE/XXE) leave no in-band signal —
the only proof is a *callback* the target makes to infrastructure we control. This
is that infrastructure, in-process form: a per-probe token maps to a URL; when the
target fetches the URL server-side, the interaction is recorded against the token,
and a check polls for it.

Phase note: this is HTTP-callback OOB with path-based tokens, co-located with the
control plane. DNS-based OOB and a standalone multi-region collaborator (real
``interactsh``) are later — see PLAN.md §5. Payloads only ever point at *our*
collaborator, never a third party.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class Interaction:
    token: str
    method: str
    path: str
    remote_addr: str
    timestamp: datetime
    headers: dict[str, str] = field(default_factory=dict)


@runtime_checkable
class Oast(Protocol):
    """What a check needs from the collaborator."""

    def new_probe(self) -> tuple[str, str]:
        """Return (token, callback_url) unique to this probe."""
        ...

    def poll(self, token: str) -> list[Interaction]:
        """Interactions observed against this token so far."""
        ...


class InMemoryCollaborator:
    """A single-process collaborator. Records are held in memory and shared with
    whatever HTTP surface routes callbacks into :meth:`record` (the API mounts
    ``/oast/{token}`` for exactly this)."""

    def __init__(self, base_url: str) -> None:
        self._base = base_url.rstrip("/")
        self._store: dict[str, list[Interaction]] = {}
        self._lock = threading.Lock()

    def new_probe(self) -> tuple[str, str]:
        token = uuid.uuid4().hex[:16]
        return token, f"{self._base}/{token}"

    def record(
        self,
        token: str,
        *,
        method: str = "GET",
        path: str = "/",
        remote_addr: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        interaction = Interaction(
            token=token,
            method=method,
            path=path,
            remote_addr=remote_addr,
            timestamp=datetime.now(UTC),
            headers=dict(headers or {}),
        )
        with self._lock:
            self._store.setdefault(token, []).append(interaction)

    def poll(self, token: str) -> list[Interaction]:
        with self._lock:
            return list(self._store.get(token, []))


class DbCollaborator:
    """Collaborator whose interactions live in the shared database, so a callback
    recorded by one process (the API's ``/oast`` route) is visible to another (a
    worker polling for it). This is what makes OOB detection work behind the queue.

    Takes any object with ``save_oast_interaction`` / ``load_oast_interactions``
    (the storage Repository), so this module stays free of a storage import.
    """

    def __init__(self, base_url: str, repo: object) -> None:
        self._base = base_url.rstrip("/")
        self._repo = repo

    def new_probe(self) -> tuple[str, str]:
        token = uuid.uuid4().hex[:16]
        return token, f"{self._base}/{token}"

    def record(
        self,
        token: str,
        *,
        method: str = "GET",
        path: str = "/",
        remote_addr: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        self._repo.save_oast_interaction(  # type: ignore[attr-defined]
            token, method, path, remote_addr, dict(headers or {}), datetime.now(UTC)
        )

    def poll(self, token: str) -> list[Interaction]:
        return [
            Interaction(
                token=d["token"],
                method=d["method"],
                path=d["path"],
                remote_addr=d["remote_addr"],
                timestamp=d["timestamp"],
                headers=d["headers"],
            )
            for d in self._repo.load_oast_interactions(token)  # type: ignore[attr-defined]
        ]
