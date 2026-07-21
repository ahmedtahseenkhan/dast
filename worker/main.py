"""Arq worker — runs queued scans in a separate process (or many).

Run it with:  arq worker.main.WorkerSettings

The worker shares nothing with the API except the database and Redis: the API
persists a scan and enqueues its id; the worker loads it from the DB, runs it, and
persists the results. That's the real split from the in-process asyncio worker —
scans now survive an API restart and can be processed by multiple workers.

Requires DAST_REDIS_URL and a *shared* DAST_DATABASE_URL (a shared SQLite volume or,
in production, Postgres).
"""

from __future__ import annotations

import os

from arq.connections import RedisSettings

from api.state import AppState


async def run_scan_job(ctx: dict, scan_id: str) -> str:
    state: AppState = ctx["state"]
    await state.run_scan_by_id(scan_id)
    record = state.load_scan(scan_id)
    return record.status if record else "unknown"


async def _startup(ctx: dict) -> None:
    ctx["state"] = AppState(
        audit_path=os.environ.get("DAST_AUDIT_LOG"),
        db_url=os.environ.get("DAST_DATABASE_URL"),
        oast_base_url=os.environ.get("DAST_OAST_BASE_URL", "http://localhost:48000/oast"),
    )


def redis_settings() -> RedisSettings:
    return RedisSettings.from_dsn(os.environ.get("DAST_REDIS_URL", "redis://localhost:6379"))


class WorkerSettings:
    functions = [run_scan_job]
    on_startup = _startup
    redis_settings = redis_settings()
    max_jobs = int(os.environ.get("DAST_WORKER_CONCURRENCY", "4"))
