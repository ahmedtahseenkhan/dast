"""The active pass runs several (input, check) units at once
(``LocalDetectionEngine._turn_wide``), inside the HTTP engine's own pacing and
concurrency caps (detection/wire.py).

One unit at a time, each check sending its probes one after another, left about one
request in flight: on a target answering in ~1 s, a 3,091-unit pass ran at two units
a minute — towards a day — while the engine's cap of 5 requests in flight and its
pacing were never reached (2026-12-03). These pin what must not change with the
speed-up: every unit still runs once, a check that reads response times has the wire
to itself, the findings come out in unit order, a deadline mid-window loses no work
and reruns only what was cut, a stop or a cancel leaves no unit running, and a
session several probes find gone at once costs one login.
"""

from __future__ import annotations

import asyncio

import pytest

from detection import Finding, Severity
from detection.orchestrator import LocalDetectionEngine, _Progress
from detection.passes import ACTIVE, PassClock, PassRecord, now
from detection.retry import RetryingProber, ThrottleStats
from detection.wire import active_concurrency
from scanner.governor import GovernedProber
from scanner.http_engine.session import SessionKeeper
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

HOST = "https://app.example.com"
TIMED = "timed"  # the marker a check that reads response times puts on its probes


class _Wire:
    """The target's side of the wire: how many probes are in flight, the most there
    ever were, and — for each probe marked TIMED — whether it was alone."""

    def __init__(self, send_s: float = 0.02) -> None:
        self.send_s = send_s
        self.inflight = 0
        self.peak = 0
        self.alone: list[bool] = []
        self.sent = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.inflight += 1
        self.sent += 1
        self.peak = max(self.peak, self.inflight)
        try:
            if probe.marker == TIMED:
                self.alone.append(self.inflight == 1)
            await asyncio.sleep(self.send_s)
            if probe.marker == TIMED:
                self.alone.append(self.inflight == 1)
        finally:
            self.inflight -= 1
        return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, "ok", 1.0))


def _inputs(n: int) -> list[InjectableInput]:
    return [InjectableInput(url=f"{HOST}/p{i:03d}", method="GET", location=InputLocation.QUERY,
                            name="q", example_value="1") for i in range(n)]


def _finding(check: str, url: str) -> Finding:
    return Finding(check_id=check, title=check, severity=Severity.MEDIUM, confidence=0.9,
                   cwe="CWE-200", target_url=url, verified=True)


class _Check:
    """Waits ``delay(inp)``, then sends ``probes`` probes one after another and
    reports one finding for the input."""

    cvss = None
    serial = False
    marker = ""

    def __init__(self, check_id: str, *, delay=lambda inp: 0.0, probes: int = 1) -> None:  # type: ignore[no-untyped-def]
        self.check_id, self.delay, self.probes = check_id, delay, probes
        self.runs: dict[str, int] = {}
        self.active = 0
        self.peak = 0

    def applies_to(self, inp: InjectableInput) -> bool:
        return True

    async def run(self, inp: InjectableInput, prober) -> list[Finding]:  # type: ignore[no-untyped-def]
        self.runs[inp.url] = self.runs.get(inp.url, 0) + 1
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            await asyncio.sleep(self.delay(inp))
            for _ in range(self.probes):
                await prober.send(ProbeRequest("GET", inp.url, marker=self.marker))
        finally:
            self.active -= 1
        return [_finding(self.check_id, inp.url)]


class _Timed(_Check):
    """A check whose verdict reads response times."""

    serial = True
    marker = TIMED


def _engine(*checks: _Check) -> LocalDetectionEngine:
    return LocalDetectionEngine(active_checks=list(checks), passive_checks=[])


def _urls(findings: list[Finding]) -> list[str]:
    return [f.target_url for f in findings]


# ------------------------------------------------------------------ the knob


@pytest.mark.parametrize(("raw", "expected"), [("", 5), ("four", 5), ("0", 1), ("3", 3),
                                               ("20", 8)])
def test_the_width_comes_from_the_environment_within_bounds(
        raw: str, expected: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAST_ACTIVE_CONCURRENCY", raw)
    assert active_concurrency() == expected


# ------------------------------------------------------------- side by side


async def test_units_run_side_by_side_and_report_in_unit_order(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """Five units in flight fill the engine's five slots. The findings still come
    out in unit order — the same report the one-at-a-time pass gave — even though
    here the earlier units are the slower ones and finish last."""
    inputs = _inputs(20)

    async def run(width: str) -> tuple[_Wire, _Check, list[Finding], list[tuple[int, int]]]:
        monkeypatch.setenv("DAST_ACTIVE_CONCURRENCY", width)
        wire = _Wire(send_s=0.03)
        check = _Check("fast", delay=lambda inp: 0.005 - 0.00025 * int(inp.url[-3:]))
        ticks: list[tuple[int, int]] = []
        found = await _engine(check).run(wire, inputs, [f"{HOST}/"],
                                         on_progress=lambda d, t: ticks.append((d, t)))
        return wire, check, found, ticks

    wire, check, wide, ticks = await run("")
    assert wire.peak == check.peak == 5
    assert len(check.runs) == 20 and all(n == 1 for n in check.runs.values())
    assert _urls(wide) == [i.url for i in inputs]
    # One tick per unit, plus the passive baseline of the one endpoint, each once.
    assert [d for d, _ in ticks] == list(range(1, 22)) and ticks[-1] == (21, 21)

    _, _, narrow, _ = await run("1")
    assert _urls(narrow) == _urls(wide)


async def test_a_check_that_reads_response_times_has_the_wire_to_itself() -> None:
    """Its probes go out with nothing else in flight; between them the other checks
    carry on side by side."""
    wire = _Wire(send_s=0.01)
    fast, timed = _Check("fast", probes=2), _Timed("timed", probes=2)
    await _engine(fast, timed).run(wire, _inputs(12), [f"{HOST}/"])
    assert len(wire.alone) == 12 * 2 * 2 and all(wire.alone)
    assert wire.peak > 1 and fast.peak > 1
    assert len(timed.runs) == len(fast.runs) == 12


async def test_the_report_says_which_inputs_are_whole() -> None:
    wire = _Wire(send_s=0.01)
    engine = _engine(_Check("a"), _Check("b"))
    await engine.run(wire, _inputs(7), [f"{HOST}/"])
    active = next(p for p in engine.pass_report() if p["pass"] == ACTIVE)
    assert active == {"pass": ACTIVE, "state": "done", "unit": "inputs", "done": 7, "total": 7}


# ------------------------------------------------------------ cut and resume


async def test_a_cut_mid_window_keeps_whole_units_and_reruns_only_the_rest() -> None:
    """The pass clock ends the turn while five units are in flight. The ones that
    had finished whole are kept and never run again; the ones cut run again on the
    next turn, their findings kept; every unit is counted exactly once."""
    wire = _Wire(send_s=0.02)
    check = _Check("slow", probes=2)
    engine = _engine(check)
    inputs = _inputs(20)
    clock = PassClock(wire)
    units = engine._units(RetryingProber(clock, ThrottleStats()), inputs, [f"{HOST}/"])[ACTIVE]
    record = PassRecord(ACTIVE, len(units))
    engine._records = {ACTIVE: record}
    ticks: list[int] = []
    tick = _Progress(lambda d, t: ticks.append(d), len(units))
    findings: list[Finding] = []

    await engine._turn(ACTIVE, units, clock, now() + 0.05, clock, findings, tick)

    whole = {inputs[i].url for i in range(record.done)} | {inputs[i].url for i in record.early}
    assert 0 < len(whole) < 20, "the deadline should fall mid-pass"
    cut = [u for u in check.runs if u not in whole]
    assert 0 < len(cut) <= 5, "only the units in flight at the deadline are cut"
    assert all(n == 1 for n in check.runs.values())
    assert sorted(ticks) == ticks == list(range(1, len(whole) + 1))

    await engine._turn(ACTIVE, units, clock, None, clock, findings, tick)

    assert record.done == 20 and not record.early
    assert all(check.runs[u] == 1 for u in whole), "a whole unit never runs again"
    assert all(check.runs[u] == 2 for u in cut), "a cut unit runs again, once"
    assert ticks == list(range(1, 21)), "each unit counted once"
    assert set(_urls(findings)) == {i.url for i in inputs}
    assert len(_urls(engine._finalize(findings))) == 20, "a rerun's duplicate collapses"


async def test_a_scan_stop_is_raised_after_the_units_in_flight_have_ended() -> None:
    wire = _Wire(send_s=0.01)
    check = _Check("budgeted", probes=2)
    governed = GovernedProber(wire, max_requests=12)
    engine = _engine(check)

    await engine.run(governed, _inputs(30), [f"{HOST}/"])

    assert engine.stopped_reason == "request budget reached (12 requests)"
    assert wire.inflight == 0 and check.active == 0
    active = next(p for p in engine.pass_report() if p["pass"] == ACTIVE)
    assert active["state"] == "cut" and 0 < active["done"] < 30


async def test_a_cancelled_scan_takes_its_units_down_with_it() -> None:
    wire = _Wire(send_s=0.05)
    check = _Check("long", probes=3)
    task = asyncio.create_task(_engine(check).run(wire, _inputs(50), [f"{HOST}/"]))
    for _ in range(200):  # the passive baseline runs first; wait for the window to fill
        if check.active == 5:
            break
        await asyncio.sleep(0.005)
    assert check.active == 5
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0.01)
    assert check.active == 0 and wire.inflight == 0


async def test_a_checks_own_error_still_fails_the_run_once_the_others_have_ended() -> None:
    class _Broken(_Check):
        async def run(self, inp, prober):  # type: ignore[no-untyped-def]
            if inp.url.endswith("003"):
                raise RuntimeError("boom")
            return await super().run(inp, prober)

    wire = _Wire(send_s=0.01)
    check = _Broken("broken", probes=2)
    with pytest.raises(RuntimeError, match="boom"):
        await _engine(check).run(wire, _inputs(20), [f"{HOST}/"])
    assert wire.inflight == 0 and check.active == 0


# --------------------------------------------------------------- the session


class _Expiring:
    """An app whose session has expired: every probe is answered 401 until a login,
    and the login takes long enough that probes already in flight all see the old
    session go."""

    def __init__(self) -> None:
        self.valid = False
        self.logins = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        await asyncio.sleep(0.01)
        status = 200 if self.valid else 401
        return ProbeResult(probe, HttpTransaction("GET", probe.url, status, {}, "", 1.0))

    async def reauthenticate(self, engine) -> bool:  # type: ignore[no-untyped-def]
        self.logins += 1
        await asyncio.sleep(0.01)
        self.valid = True
        return True


async def test_probes_that_find_the_session_gone_together_cost_one_login() -> None:
    """Five probes in flight all come back signed out. One logs in again; the others
    retry on the new session. Before, each logged in, the third renewal within the
    window tripped ``max_reauths``, and a live session was declared lost."""
    app = _Expiring()
    keeper = SessionKeeper(app, engine=None, reauthenticator=app)

    results = await asyncio.gather(
        *(keeper.send(ProbeRequest("GET", f"{HOST}/api/items/{i}")) for i in range(5)))

    assert app.logins == 1
    assert [r.transaction.status_code for r in results] == [200] * 5
    assert not keeper.session_lost
