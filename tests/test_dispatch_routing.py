"""With a queue configured, every scan type goes to the worker.

This used to pin the opposite: auth-header / OAuth / dynamic / destructive scans
ran in-process because the worker could not rehydrate them. They are now persisted
(config in the scan row, credentials encrypted per scan — see
tests/test_api_credentials.py), so routing them in-process would only pin them to
the API process for no reason.
"""

from __future__ import annotations

import pytest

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


@pytest.mark.parametrize(
    "extra",
    [
        {},
        {"auth_headers": {"Authorization": "Bearer x"}},
        {"dynamic": True},
        {"allow_destructive": True},
    ],
)
async def test_every_scan_type_goes_to_the_worker(monkeypatch, extra) -> None:  # type: ignore[no-untyped-def]
    st = AppState(audit_path=None)
    apimain.state = st
    pool = _SpyPool()
    st.queue_pool = pool
    launched: list[str] = []
    monkeypatch.setattr(st, "launch", lambda rec: launched.append(rec.id))
    await apimain._dispatch(_record(**extra), login=None)
    assert pool.enqueued == ["s1"] and launched == []


async def test_without_a_queue_everything_runs_in_process(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    st = AppState(audit_path=None)
    apimain.state = st
    st.queue_pool = None
    launched: list[str] = []
    monkeypatch.setattr(st, "launch", lambda rec: launched.append(rec.id))
    await apimain._dispatch(_record(dynamic=True), login=None)
    assert launched == ["s1"]
