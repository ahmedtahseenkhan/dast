"""Progress reporting, orphan reaping, and the bounds that stop a scan hanging.

These cover the failure the client hit: a scan whose worker was killed sat at
status "running" forever while the dashboard polled it with a frozen progress bar,
and the bar had nothing to move on even when the scan was healthy.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx

from api.state import (
    AppState,
    ScanRecord,
    job_timeout_seconds,
    scan_timeout_seconds,
    stale_scan_age_seconds,
)
from detection.orchestrator import LocalDetectionEngine
from scanner.crawler import CrawlConfig, Crawler
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeConfig, ScopeManager, ScopeRule
from worker.main import WorkerSettings, worker_concurrency

# --------------------------------------------------------------- queue bounds


def test_job_timeout_outlives_the_scans_own_hard_stop() -> None:
    """Arq's 300s default killed scans mid-pass. The queue must outlast the scan's
    internal backstop (scan timeout + 120s), or nothing ever writes a terminal
    status and the row is stranded at "running"."""
    assert WorkerSettings.job_timeout > scan_timeout_seconds() + 120
    assert WorkerSettings.job_timeout == job_timeout_seconds()


def test_scans_are_not_retried() -> None:
    """Arq defaults to 5 tries; a scan re-probes the client's target from scratch on
    each one, so one failure would mean five full scans."""
    assert WorkerSettings.max_tries == 1


@pytest.mark.parametrize("raw", ["", "four", "0"])
def test_a_blank_or_bad_concurrency_falls_back_instead_of_crashing(
    raw: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """docker-compose passes DAST_WORKER_CONCURRENCY through as "" when .env leaves
    it unset; a bare int() on that crash-looped the worker at import."""
    monkeypatch.setenv("DAST_WORKER_CONCURRENCY", raw)
    assert worker_concurrency() == (1 if raw == "0" else 4)


def test_concurrency_override_is_honoured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAST_WORKER_CONCURRENCY", "6")
    assert worker_concurrency() == 6


# -------------------------------------------------------------- orphan reaping


def _add_scan(st: AppState, scan_id: str, status: str, started: datetime | None) -> None:
    st.repo.create_scan({
        "id": scan_id, "seed_url": "https://app.example.com/", "target": "app.example.com",
        "status": status, "created_at": started or datetime.now(UTC), "started_at": started,
    })


def test_reaper_closes_a_scan_whose_process_died() -> None:
    st = AppState(audit_path=None)
    old = datetime.now(UTC) - timedelta(seconds=stale_scan_age_seconds() + 60)
    _add_scan(st, "orphan", "running", old)

    assert st.reap_stale_scans() == ["orphan"]

    row = st.repo.get_scan("orphan")
    assert row is not None
    assert row["status"] == "failed"
    assert "stop_reason" in (row["result"] or {})
    assert row["finished_at"] is not None


def test_reaper_leaves_a_scan_that_is_still_running() -> None:
    """Age-based, not blanket — otherwise a second worker's live scan gets killed."""
    st = AppState(audit_path=None)
    _add_scan(st, "live", "running", datetime.now(UTC) - timedelta(seconds=30))

    assert st.reap_stale_scans() == []
    assert (st.repo.get_scan("live") or {})["status"] == "running"


def test_reaper_ignores_terminal_scans() -> None:
    st = AppState(audit_path=None)
    old = datetime.now(UTC) - timedelta(days=7)
    for status in ("completed", "failed", "cancelled", "stopped", "refused"):
        _add_scan(st, status, status, old)

    assert st.reap_stale_scans() == []


def test_reaper_also_closes_a_stuck_cancelling_scan() -> None:
    st = AppState(audit_path=None)
    old = datetime.now(UTC) - timedelta(seconds=stale_scan_age_seconds() + 60)
    _add_scan(st, "wedged", "cancelling", old)

    assert st.reap_stale_scans() == ["wedged"]


# -------------------------------------------------- interrupted scans terminate


async def test_a_killed_scan_lands_on_a_terminal_status() -> None:
    """CancelledError is a BaseException, so it used to slip past `except Exception`
    and the finally block wrote back the untouched status="running"."""
    st = AppState(audit_path=None)
    record = ScanRecord(id="s1", seed_url="https://app.example.com/", target="app.example.com")
    st.repo.create_scan({
        "id": "s1", "seed_url": record.seed_url, "target": record.target,
        "status": "queued", "created_at": datetime.now(UTC),
    })

    async def _boom(_url: str):  # the first await inside run_scan's try block
        raise asyncio.CancelledError

    st._tls_finding = _boom  # type: ignore[method-assign]

    with pytest.raises(asyncio.CancelledError):
        await st.run_scan(record)

    row = st.repo.get_scan("s1")
    assert row is not None
    assert row["status"] == "stopped"  # terminal — the dashboard stops polling
    assert "interrupted" in (row["error"] or "")
    assert (row["result"] or {}).get("stop_reason")


# ------------------------------------------------------------- crawl reporting

_PAGE = """<html><body>
  <a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>
</body></html>"""


def _mock_site() -> None:
    respx.get(host="app.example.com").mock(
        return_value=httpx.Response(
            200, text=_PAGE, headers={"content-type": "text/html; charset=utf-8"}
        )
    )


@respx.mock
async def test_crawl_reports_each_page(manager: ScopeManager) -> None:
    _mock_site()
    manager.authorize("app.example.com", authorized_by="tester@corp")
    seen: list[tuple[int, int]] = []

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=2, max_pages=5)).crawl(
            "https://app.example.com/",
            on_page=lambda done, total: seen.append((done, total)),
        )

    assert len(seen) == result.pages_crawled
    assert [d for d, _ in seen] == list(range(1, result.pages_crawled + 1))
    assert all(total == 5 for _, total in seen)


@respx.mock
async def test_crawl_stops_when_asked(manager: ScopeManager) -> None:
    """The crawl runs before the governed prober exists, so cancel and the wall
    clock have to reach it through should_stop or it runs to the page budget."""
    _mock_site()
    manager.authorize("app.example.com", authorized_by="tester@corp")

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=3, max_pages=50)).crawl(
            "https://app.example.com/",
            should_stop=lambda: True,
        )

    assert result.pages_crawled == 0


@respx.mock
async def test_crawl_stops_partway(manager: ScopeManager) -> None:
    _mock_site()
    manager.authorize("app.example.com", authorized_by="tester@corp")
    calls = {"n": 0}

    def stop_after_two() -> bool:
        calls["n"] += 1
        return calls["n"] > 2

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=3, max_pages=50)).crawl(
            "https://app.example.com/", should_stop=stop_after_two
        )

    assert result.pages_crawled == 2
    assert result.inputs is not None  # partial results are kept, not discarded


# ---------------------------------------------------------- detection progress


class _CountingCheck:
    """Minimal active check: applies to everything, finds nothing."""

    def applies_to(self, _inp: InjectableInput) -> bool:
        return True

    async def run(self, _inp: InjectableInput, _prober) -> list:  # type: ignore[no-untyped-def]
        return []


class _SilentProber:
    async def send(self, _req):  # type: ignore[no-untyped-def]
        class _R:
            ok = False
            transaction = None
        return _R()


def _inputs(n: int) -> list[InjectableInput]:
    # Distinct routes (``/page0``, ``/page1``…), not ``/0``, ``/1``: a numeric segment
    # with the same parameter is one route, and with DAST_ROUTE_INPUT_SAMPLES set the
    # active pass tests only that many instances of a route (detection/orchestrator.py
    # ``_budget``), so six of those would be two ticks, not six.
    return [
        InjectableInput(
            url=f"https://app.example.com/page{i}", method="GET",
            location=InputLocation.QUERY, name="q", example_value="1",
        )
        for i in range(n)
    ]


async def test_engine_reports_progress_over_the_active_pass() -> None:
    """The active pass is the longest stretch of a scan; with no ticks the bar sat
    at its phase's start value for the whole thing."""
    engine = LocalDetectionEngine(active_checks=[_CountingCheck()], passive_checks=[])
    inputs = _inputs(6)
    endpoints = [f"https://app.example.com/{i}" for i in range(3)]
    ticks: list[tuple[int, int]] = []

    await engine.run(
        _SilentProber(), inputs, endpoints,
        on_progress=lambda done, total: ticks.append((done, total)),
    )

    expected_total = engine.work_units(inputs, endpoints)
    assert expected_total == 9  # 3 endpoints baselined + 6 inputs probed
    assert [d for d, _ in ticks] == list(range(1, expected_total + 1))
    assert ticks[-1] == (expected_total, expected_total)


async def test_engine_progress_is_optional_and_cannot_break_a_scan() -> None:
    engine = LocalDetectionEngine(active_checks=[_CountingCheck()], passive_checks=[])

    def explode(_done: int, _total: int) -> None:
        raise RuntimeError("progress sink is down")

    # No callback at all, and a callback that throws: both complete normally.
    assert await engine.run(_SilentProber(), _inputs(2), []) == []
    assert await engine.run(_SilentProber(), _inputs(2), [], on_progress=explode) == []


# ---------------------------------------------------------- throttled reporting


def test_phase_reporter_throttles_but_always_lands_the_last_tick() -> None:
    """A scan can have thousands of work units; one DB write each would cost more
    than the checks do."""
    st = AppState(audit_path=None)
    record = ScanRecord(id="s1", seed_url="https://app.example.com/", target="app.example.com")
    st.repo.create_scan({
        "id": "s1", "seed_url": record.seed_url, "target": record.target,
        "status": "running", "created_at": datetime.now(UTC),
    })

    report = st._phase_reporter(record, "testing", pages_crawled=4)
    for done in range(1, 101):
        report(done, 100)

    # First tick lands immediately, the rest are throttled, and the final one is
    # never dropped — so the bar always reaches the end of its band.
    assert record.result is not None
    assert record.result["phase"] == "testing"
    assert record.result["phase_done"] == 100
    assert record.result["phase_total"] == 100
    assert record.result["pages_crawled"] == 4


# ------------------------------------------------------------- cancel while queued


async def test_cancel_requested_while_queued_is_honoured_by_the_worker() -> None:
    """Cancel set "cancelling"; the worker then picked the job up, saw a non-terminal
    status, and run_scan overwrote it with "running". The cancel was silently lost."""
    st = AppState(audit_path=None)
    st.set_scope_config(ScopeConfig(rules=(ScopeRule(host="app.example.com"),)))
    st.authorize("app.example.com", authorized_by="tester@corp")
    record = st.create_scan("https://app.example.com/", max_pages=2, active=False)
    assert st.request_cancel(record.id, actor="tester") == "cancelling"

    await st.run_scan_by_id(record.id)

    row = st.repo.get_scan(record.id)
    assert row["status"] == "cancelled" and row["finished_at"] is not None
    assert "before it started" in row["result"]["stop_reason"]
