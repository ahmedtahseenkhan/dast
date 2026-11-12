"""Adaptive backoff: a 429/503 or a Retry-After slows the pacing for that host
only, exponentially (1 s → 30 s) unless the server says how long, decaying again
after successes. Events are counted so a scan can say "rate-limited N times"."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx

from scanner.http_engine import GuardedHttpEngine, parse_retry_after
from scanner.scope import ScopeManager

HOST = "app.example.com"
URL = f"https://{HOST}/api"


@pytest.fixture
def engine(manager: ScopeManager) -> GuardedHttpEngine:
    manager.authorize(HOST, authorized_by="tester@corp")
    manager.authorize("other.example.com", authorized_by="tester@corp")
    eng = GuardedHttpEngine(manager, per_host_interval_seconds=0.0)
    eng.sleeps = []  # type: ignore[attr-defined]

    async def fake_sleep(seconds: float) -> None:
        eng.sleeps.append(seconds)  # type: ignore[attr-defined]

    eng._sleep = fake_sleep
    return eng


def _responses(*items: httpx.Response) -> respx.Route:
    return respx.get(URL).mock(side_effect=list(items))


@respx.mock
async def test_429_backs_off_exponentially_and_is_counted(engine: GuardedHttpEngine) -> None:
    _responses(*(httpx.Response(429) for _ in range(6)))
    async with engine:
        await engine.get(URL)
        assert engine.backoff_events == {HOST: 1}
        assert engine.rate_limited_hosts == {HOST}
        assert engine.current_backoff(HOST) == 1.0
        assert engine.pending_delay(HOST) == pytest.approx(1.0, abs=0.05)
        for expected in (2.0, 4.0, 8.0, 16.0, 30.0):
            await engine.get(URL)
            assert engine.current_backoff(HOST) == expected
        assert engine.backoff_events[HOST] == 6
    # The throttle actually waited the backoff before each subsequent send.
    waited = [s for s in engine.sleeps if s > 0.5]  # type: ignore[attr-defined]
    assert [round(w) for w in waited] == [1, 2, 4, 8, 16]


@respx.mock
async def test_503_backs_off_and_honours_its_retry_after(engine: GuardedHttpEngine) -> None:
    _responses(httpx.Response(503), httpx.Response(503, headers={"Retry-After": "3"}))
    async with engine:
        await engine.get(URL)
        assert engine.backoff_events[HOST] == 1
        await engine.get(URL)
        assert engine.backoff_events[HOST] == 2
        assert engine.pending_delay(HOST) == pytest.approx(3.0, abs=0.05)


@respx.mock
async def test_retry_after_on_a_success_is_not_throttling(engine: GuardedHttpEngine) -> None:
    # Retry-After is defined for 429/503. On a 200 it is not a refusal, so it must not
    # pause the scan or be counted as rate limiting.
    _responses(httpx.Response(200, headers={"Retry-After": "3"}))
    async with engine:
        await engine.get(URL)
        assert engine.backoff_events.get(HOST, 0) == 0
        assert engine.rate_limited_hosts == set()
        assert engine.pending_delay(HOST) == pytest.approx(0.0, abs=0.05)


@respx.mock
async def test_cdn_520_with_retry_after_does_not_pause_the_scan(engine: GuardedHttpEngine) -> None:
    # The NexusLine failure: Cloudflare answered the scanner's oversized probes with its
    # own 520 page carrying Retry-After: 60, and the engine slept 60 s each time. A 520
    # is the origin failing on our probe, not the target throttling us.
    _responses(*(httpx.Response(520, headers={"Retry-After": "60", "Server": "cloudflare"})
                 for _ in range(3)))
    async with engine:
        for _ in range(3):
            await engine.get(URL)
        assert engine.backoff_events.get(HOST, 0) == 0
        assert engine.rate_limited_hosts == set()
        assert engine.edge_error_events == {HOST: 3}
    assert not [s for s in engine.sleeps if s > 0.5]  # type: ignore[attr-defined]


@respx.mock
async def test_retry_after_seconds_is_honoured_and_capped(engine: GuardedHttpEngine) -> None:
    _responses(
        httpx.Response(429, headers={"Retry-After": "7"}),
        httpx.Response(429, headers={"Retry-After": "600"}),
    )
    async with engine:
        await engine.get(URL)
        assert engine.pending_delay(HOST) == pytest.approx(7.0, abs=0.05)
        await engine.get(URL)
        assert engine.pending_delay(HOST) == pytest.approx(60.0, abs=0.05)
    assert round(engine.sleeps[-1]) == 7  # type: ignore[attr-defined]


@respx.mock
async def test_retry_after_http_date_is_honoured(engine: GuardedHttpEngine) -> None:
    when = datetime.now(UTC) + timedelta(seconds=20)
    stamp = when.strftime("%a, %d %b %Y %H:%M:%S GMT")
    _responses(httpx.Response(503, headers={"Retry-After": stamp}))
    async with engine:
        await engine.get(URL)
        assert 18.0 <= engine.pending_delay(HOST) <= 20.5


@respx.mock
async def test_backoff_decays_after_successes(engine: GuardedHttpEngine) -> None:
    _responses(
        httpx.Response(429), httpx.Response(429),
        httpx.Response(200), httpx.Response(200), httpx.Response(200), httpx.Response(200),
    )
    async with engine:
        await engine.get(URL)
        await engine.get(URL)
        assert engine.current_backoff(HOST) == 2.0
        await engine.get(URL)
        assert engine.current_backoff(HOST) == 1.0
        await engine.get(URL)
        assert engine.current_backoff(HOST) == 0.5
        await engine.get(URL)
        assert engine.current_backoff(HOST) == 0.0
        await engine.get(URL)
        assert engine.pending_delay(HOST) == 0.0
    assert engine.backoff_events == {HOST: 2}  # history survives the decay


@respx.mock
async def test_backoff_is_per_host(engine: GuardedHttpEngine) -> None:
    _responses(httpx.Response(429))
    other = respx.get("https://other.example.com/").mock(return_value=httpx.Response(200))
    async with engine:
        await engine.get(URL)
        await engine.get("https://other.example.com/")
    assert other.called
    assert engine.pending_delay("other.example.com") == 0.0
    assert engine.backoff_events == {HOST: 1}
    assert engine.rate_limited_hosts == {HOST}


def test_parse_retry_after() -> None:
    now = datetime(2026, 9, 17, 12, 0, 0, tzinfo=UTC)
    assert parse_retry_after(None) is None
    assert parse_retry_after("") is None
    assert parse_retry_after("garbage") is None
    assert parse_retry_after("5") == 5.0
    assert parse_retry_after(" 12 ") == 12.0
    assert parse_retry_after("3600") == 60.0
    assert parse_retry_after("Thu, 17 Sep 2026 12:00:30 GMT", now=now) == 30.0
    assert parse_retry_after("Thu, 17 Sep 2026 11:00:00 GMT", now=now) == 0.0
    assert parse_retry_after("Thu, 17 Sep 2026 13:00:00 GMT", now=now) == 60.0
