"""Scans carrying non-persisted runtime state must NOT be handed to the worker.

The worker rehydrates a scan from the DB by id, but the DB row does not store
auth_headers (a credential), dynamic, or allow_destructive. Routing such a scan to
the worker silently drops those fields — the exact bug behind "JS/SPA and token auth
do nothing in the Docker deployment": every queued scan fell back to the static,
unauthenticated crawler and returned one page. These tests pin the routing so a
future refactor can't quietly reintroduce it.
"""

from __future__ import annotations

import api.main as apimain
from api.state import AppState, ScanRecord


class _SpyPool:
    """Stands in for the arq queue; records anything enqueued."""

    def __init__(self) -> None:
        self.enqueued: list[str] = []

    async def enqueue_job(self, name: str, scan_id: str) -> None:
        self.enqueued.append(scan_id)


def _record(**kw) -> ScanRecord:  # type: ignore[no-untyped-def]
    base = dict(id="s1", seed_url="https://app.example.com/", target="app.example.com")
    base.update(kw)
    return ScanRecord(**base)


def _setup(monkeypatch) -> tuple[AppState, _SpyPool, list[str]]:  # type: ignore[no-untyped-def]
    st = AppState(audit_path=None)
    apimain.state = st
    pool = _SpyPool()
    st.queue_pool = pool
    launched: list[str] = []
    monkeypatch.setattr(st, "launch", lambda rec: launched.append(rec.id))
    return st, pool, launched


async def test_plain_scan_goes_to_the_worker(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _st, pool, launched = _setup(monkeypatch)
    await apimain._dispatch(_record(), login=None)
    assert pool.enqueued == ["s1"] and launched == []


async def test_token_scan_runs_in_process(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _st, pool, launched = _setup(monkeypatch)
    await apimain._dispatch(
        _record(auth_headers={"Authorization": "Bearer x"}), login=None
    )
    # NOT enqueued — the worker would lose the token and scan unauthenticated.
    assert pool.enqueued == [] and launched == ["s1"]


async def test_dynamic_scan_runs_in_process(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _st, pool, launched = _setup(monkeypatch)
    await apimain._dispatch(_record(dynamic=True), login=None)
    # NOT enqueued — the worker would lose `dynamic` and use the static crawler.
    assert pool.enqueued == [] and launched == ["s1"]


async def test_destructive_scan_runs_in_process(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _st, pool, launched = _setup(monkeypatch)
    await apimain._dispatch(_record(allow_destructive=True), login=None)
    assert pool.enqueued == [] and launched == ["s1"]


async def test_without_a_queue_everything_runs_in_process(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    st = AppState(audit_path=None)
    apimain.state = st
    st.queue_pool = None
    launched: list[str] = []
    monkeypatch.setattr(st, "launch", lambda rec: launched.append(rec.id))
    await apimain._dispatch(_record(), login=None)
    assert launched == ["s1"]
