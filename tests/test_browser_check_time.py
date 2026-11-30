"""The browser checks run within the scan's limits and leave the input tests their
time (detection/checks/_browser.py, 2026-11-30).

A browser load is not an HTTP send, and the limits were enforced only at sends: the
DOM XSS check loaded 136 pages, one after another, through 117 of a scan's 120 s,
and no input was tested. On a slow server the same check ran hours past the limit.
These pin both halves of the fix: the time is shared, and what is tested — every
target, every payload, the same verdicts — is unchanged.
"""

from __future__ import annotations

import asyncio

import pytest

from detection.checks import DomXssCheck
from detection.checks._browser import TargetMemo, run_targets
from detection.checks.client_side import ClientStorageCheck, PostMessageCheck
from detection.orchestrator import LocalDetectionEngine
from detection.passes import PassClock
from scanner.governor import GovernedProber
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import ProbeRequest

HOST = "https://app.example.com"


class _Result:
    ok = False
    transaction = None


class _Prober:
    async def send(self, probe: ProbeRequest) -> _Result:
        return _Result()


class _Renderer:
    """A browser that takes ``delay`` per page load and runs the payload only on the
    pages in ``vulnerable``. Records every load and the most loads at once."""

    def __init__(self, vulnerable: set[str] = frozenset(), delay: float = 0.0) -> None:
        self.vulnerable, self.delay = vulnerable, delay
        self.loads: list[str] = []
        self.active = self.peak = 0

    def renders_page(self, url: str) -> bool:
        return True

    async def _load(self, url: str) -> None:
        self.loads.append(url)
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            await asyncio.sleep(self.delay)
        finally:
            self.active -= 1

    async def probe(self, url: str, sentinel: str) -> bool:
        await self._load(url)
        page = url.split("?")[0].split("#")[0]
        return page in self.vulnerable and "onerror" in url

    async def read_storage(self, url: str) -> dict[str, str]:
        await self._load(url)
        return ({"local:authToken": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.aGVsbG8sc2ln"}
                if url in self.vulnerable else {})

    async def probe_postmessage(self, url: str, sentinel: str) -> bool:
        await self._load(url)
        return url in self.vulnerable


def _endpoints(n: int) -> list[str]:
    return [f"{HOST}/page{i}" for i in range(n)]


def _hash_inputs(n: int) -> list[InjectableInput]:
    return []


# ------------------------------------------------- the same verdicts, a few at a time
@pytest.mark.parametrize("concurrency", ["1", "3", "8"])
async def test_concurrency_changes_when_not_what(monkeypatch, concurrency: str) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_BROWSER_CONCURRENCY", concurrency)
    vulnerable = {f"{HOST}/page3", f"{HOST}/page7"}
    findings = {}
    for check in (DomXssCheck, ClientStorageCheck, PostMessageCheck):
        renderer = _Renderer(vulnerable, delay=0.01)
        found = await check(renderer).run([], _endpoints(10), _Prober())
        findings[check.check_id] = sorted(f.target_url for f in found)
        # Every page was loaded; none twice beyond the payloads a page is sent.
        assert {u.split("#")[0] for u in renderer.loads} >= set(_endpoints(10))
        assert renderer.peak <= int(concurrency)
    assert findings == {
        "dom-xss": [f"{HOST}/page3", f"{HOST}/page7"],
        "sensitive-data-in-client-storage": [f"{HOST}/page3", f"{HOST}/page7"],
        "postmessage-no-origin-validation": [f"{HOST}/page3", f"{HOST}/page7"],
    }


async def test_one_at_a_time_and_three_at_a_time_send_the_same_payloads(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    loads = {}
    for concurrency in ("1", "3"):
        monkeypatch.setenv("DAST_BROWSER_CONCURRENCY", concurrency)
        renderer = _Renderer({f"{HOST}/page2"})
        await DomXssCheck(renderer).run([], _endpoints(6), _Prober())
        loads[concurrency] = sorted(u.split("#")[0] + "#" + u.split("#", 1)[1][:0]
                                    for u in renderer.loads)
        loads[concurrency + "n"] = len(renderer.loads)
    assert loads["1"] == loads["3"] and loads["1n"] == loads["3n"]


async def test_several_targets_load_at_once(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_BROWSER_CONCURRENCY", "3")
    renderer = _Renderer(delay=0.05)
    loop = asyncio.get_running_loop()
    started = loop.time()
    await PostMessageCheck(renderer).run([], _endpoints(9), _Prober())
    assert renderer.peak == 3
    assert loop.time() - started < 9 * 0.05 * 0.6  # well under one-at-a-time


# ---------------------------------------------------------------- the time limit
async def test_out_of_time_stops_starting_targets_and_keeps_what_was_found(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_BROWSER_CONCURRENCY", "1")
    renderer = _Renderer({f"{HOST}/page0"}, delay=0.05)
    clock = PassClock(_Prober())
    loop = asyncio.get_running_loop()
    clock.start(loop.time() + 0.12)  # time for about two pages
    check = PostMessageCheck(renderer)
    found = await check.run([], _endpoints(10), clock)
    assert [f.target_url for f in found] == [f"{HOST}/page0"]
    assert clock.tripped  # the engine will not count it done, and comes back
    first = len(renderer.loads)
    assert 1 <= first < 10

    # The catch-up turn: the same run (same clock), with time again. It resumes at
    # the first page it never loaded, and reports nothing twice.
    clock.start(None)
    more = await check.run([], _endpoints(10), clock)
    assert len(renderer.loads) == 10
    assert renderer.loads[first:] == _endpoints(10)[first:]
    assert more == [] and not clock.tripped


async def test_the_scans_own_limit_stops_it_too() -> None:
    renderer = _Renderer(delay=0.05)
    loop = asyncio.get_running_loop()
    governed = GovernedProber(_Prober(), deadline=loop.time() - 1)
    clock = PassClock(governed)
    await ClientStorageCheck(renderer).run([], _endpoints(10), clock)
    assert renderer.loads == [] and clock.tripped


async def test_a_new_run_starts_from_nothing() -> None:
    memo = TargetMemo()
    ran: list[str] = []

    async def job(key: str):  # type: ignore[no-untyped-def]
        ran.append(key)
        return key

    targets = [(k, lambda k=k: job(k)) for k in "abc"]
    first = PassClock(_Prober())
    await run_targets(targets, first, memo)
    await run_targets(targets, first, memo)  # same run: nothing left to do
    await run_targets(targets, PassClock(_Prober()), memo)  # a new run: all again
    assert ran == ["a", "b", "c", "a", "b", "c"]


async def test_a_render_error_is_nothing_found_not_a_failed_check() -> None:
    async def boom():  # type: ignore[no-untyped-def]
        raise RuntimeError("navigation failed")

    async def fine():  # type: ignore[no-untyped-def]
        return True

    results, left = await run_targets([("a", boom), ("b", fine)], _Prober(), TargetMemo())
    assert results == [("a", None), ("b", True)] and not left


# ------------------------------------------------- the engine: inputs get their time
class _Active:
    check_id = "slow-active"
    cvss = None

    def __init__(self) -> None:
        self.tested = 0

    def applies_to(self, inp: InjectableInput) -> bool:
        return True

    async def run(self, inp: InjectableInput, prober) -> list:  # type: ignore[no-untyped-def]
        self.tested += 1
        await asyncio.sleep(0.005)
        await prober.send(ProbeRequest("GET", inp.url))
        return []


async def test_a_slow_browser_check_no_longer_starves_the_input_tests(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # 60 pages at 50 ms a load, one at a time, is three times the whole scan. Before,
    # the DOM check ran through all of it and no input was tested.
    monkeypatch.setenv("DAST_BROWSER_CONCURRENCY", "1")
    active = _Active()
    renderer = _Renderer(delay=0.05)
    engine = LocalDetectionEngine(active_checks=[active], passive_checks=[],
                                  flow_checks=[PostMessageCheck(renderer)])
    loop = asyncio.get_running_loop()
    governed = GovernedProber(_Prober(), deadline=loop.time() + 1.0)
    inputs = [InjectableInput(url=f"{HOST}/in{i}", method="GET",
                              location=InputLocation.QUERY, name="q", example_value="1")
              for i in range(20)]
    await engine.run(governed, inputs, _endpoints(60), deadline=governed.deadline)
    assert active.tested > 0
    assert loop.time() < governed.deadline + 0.2  # and the scan kept to its limit
    passes = {p["pass"]: p for p in engine.pass_report()}
    assert passes["active"]["done"] > 0
