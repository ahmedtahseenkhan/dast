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

from arq import cron
from arq.connections import RedisSettings

from api.state import AppState, _env_int, job_timeout_seconds


async def run_scan_job(ctx: dict, scan_id: str) -> str:
    state: AppState = ctx["state"]
    await state.run_scan_by_id(scan_id)
    record = state.load_scan(scan_id)
    return record.status if record else "unknown"


async def reap_stale_scans_job(ctx: dict) -> int:
    """Close out scans orphaned by a killed worker (see AppState.reap_stale_scans).

    Runs on a schedule rather than only at startup, so a scan orphaned by one worker
    in a multi-worker deployment gets cleaned up without waiting for a restart.
    """
    state: AppState = ctx["state"]
    reaped = state.reap_stale_scans()
    if reaped:
        print(f"[dast] reaped {len(reaped)} orphaned scan(s): {', '.join(reaped)}", flush=True)
    return len(reaped)


async def _startup(ctx: dict) -> None:
    state = AppState(
        audit_path=os.environ.get("DAST_AUDIT_LOG"),
        db_url=os.environ.get("DAST_DATABASE_URL"),
        oast_base_url=os.environ.get("DAST_OAST_BASE_URL", "http://localhost:27311/oast"),
    )
    ctx["state"] = state
    # Register the DB-backed intelligence feed for this worker (and seed an empty
    # table), so scans it runs correlate components against the persisted CVE feed.
    state.install_intel_feed()
    # Sweep first thing rather than waiting up to five minutes for the cron tick:
    # a restart is the most common way scans get orphaned in the first place.
    for scan_id in state.reap_stale_scans():
        print(f"[dast] reaped orphaned scan on startup: {scan_id}", flush=True)


def redis_settings() -> RedisSettings:
    return RedisSettings.from_dsn(os.environ.get("DAST_REDIS_URL", "redis://localhost:6379"))


def worker_concurrency() -> int:
    """How many scans one worker runs at once (``DAST_WORKER_CONCURRENCY``).

    Compose passes the variable through blank when .env leaves it unset, and a bare
    ``int()`` on that crash-looped the worker before it ever reached Redis.
    """
    return max(1, _env_int("DAST_WORKER_CONCURRENCY", 4))


class WorkerSettings:
    functions = [run_scan_job]
    cron_jobs = [cron(reap_stale_scans_job, minute=set(range(0, 60, 5)), run_at_startup=False)]
    on_startup = _startup
    redis_settings = redis_settings()
    max_jobs = worker_concurrency()
    # Arq's default job_timeout is 300s, far below a real scan: the active pass walks
    # the whole check catalog over every discovered input, serially, at up to 15s per
    # request. Left at the default, arq cancels the job around the five-minute mark
    # and the scan is stranded mid-pass.
    job_timeout = job_timeout_seconds()
    # A scan is expensive and re-probes the target from scratch on every attempt, so
    # arq's default of 5 tries turns one failure into five full scans against a
    # client's app. Fail once, visibly.
    max_tries = 1
