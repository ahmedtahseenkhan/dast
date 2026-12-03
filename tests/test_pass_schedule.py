"""A deadline never silently skips a detection pass (scan-reproducibility V3, V7, V9, V10).

The passes ran passive, active, flow, site, and a stop anywhere ended the scan, so a
time-limited scan never ran stored XSS, IDOR, authorization, sensitive files, CORS or
server configuration: the hour-long NexusLine scan found fewer issue types than a
two-minute one. A hard stop threw every finding away, and so did a queue-level kill.
detection/passes.py now orders the passes and shares the time between them.
"""

from __future__ import annotations

import asyncio
import random

import httpx
import pytest
import respx

import api.state as apistate
from api.state import AppState, crawl_timeout_seconds, job_timeout_seconds
from api.state import scan_timeout_seconds as scan_timeout
from detection import Finding, Severity
from detection.engine import RiskClass
from detection.orchestrator import LocalDetectionEngine, _budgeted_inputs
from detection.passes import ordered_endpoints, ordered_inputs
from reports.completeness import scan_completeness
from scanner.governor import GovernedProber
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeConfig, ScopeRule
from scanner.transport import ProbeRequest
from tests._fake_engine import FixedFindingsEngine

HOST = "https://app.example.com"


class _Result:
    ok = False
    transaction = None


class _Prober:
    """Answers instantly, records nothing: the network is not under test."""

    async def send(self, probe: ProbeRequest) -> _Result:
        return _Result()


def _finding(check: str, path: str = "/") -> Finding:
    return Finding(check_id=check, title=check, severity=Severity.MEDIUM, confidence=0.9,
                   cwe="CWE-200", target_url=f"{HOST}{path}", verified=True)


class _Active:
    """Slow enough that a short deadline cuts the active pass."""

    check_id = "slow-active"
    cvss = None

    def __init__(self, log: list[str], delay: float = 0.02) -> None:
        self.log, self.delay = log, delay

    def applies_to(self, inp: InjectableInput) -> bool:
        return True

    async def run(self, inp: InjectableInput, prober) -> list[Finding]:  # type: ignore[no-untyped-def]
        self.log.append("active")
        await asyncio.sleep(self.delay)
        await prober.send(ProbeRequest("GET", inp.url))
        return []


class _Site:
    cvss = None

    def __init__(self, check_id: str, log: list[str], *, account: bool = False) -> None:
        self.check_id, self.log = check_id, log
        if account:
            self.observes_throttling = True

    async def scan(self, host_root: str, endpoints: list[str], prober) -> list[Finding]:  # type: ignore[no-untyped-def]
        self.log.append(self.check_id)
        await prober.send(ProbeRequest("GET", host_root))
        return [_finding(self.check_id)]


class _Destructive(_Site):
    risk_class = RiskClass.DESTRUCTIVE


class _Flow:
    cvss = None

    def __init__(self, check_id: str, log: list[str], probes: int = 1,
                 delay: float = 0.0) -> None:
        self.check_id, self.log, self.probes, self.delay = check_id, log, probes, delay
        self.runs = 0

    async def run(self, inputs, endpoints, prober) -> list[Finding]:  # type: ignore[no-untyped-def]
        self.runs += 1
        self.log.append(self.check_id)
        for _ in range(self.probes):
            await asyncio.sleep(self.delay)
            await prober.send(ProbeRequest("GET", f"{HOST}/flow"))
        return [_finding(self.check_id, "/flow")]


def _inputs(n: int) -> list[InjectableInput]:
    return [InjectableInput(url=f"{HOST}/p{i}", method="GET", location=InputLocation.QUERY,
                            name="q", example_value="1") for i in range(n)]


def _engine(log: list[str], *, flow: _Flow | None = None,
            active_delay: float = 0.02) -> LocalDetectionEngine:
    return LocalDetectionEngine(
        active_checks=[_Active(log, active_delay)],
        passive_checks=[],
        site_checks=[_Site("sensitive-files", log), _Site("weak-lockout", log, account=True),
                     _Destructive("registration-weaknesses", log), _Site("cors", log)],
        flow_checks=[flow or _Flow("stored-xss", log)],
    )


def _passes(engine: LocalDetectionEngine) -> dict[str, dict]:
    return {p["pass"]: p for p in engine.pass_report()}


# ------------------------------------------------------------------------ order
async def test_passes_run_site_flow_active_then_the_account_checks() -> None:
    log: list[str] = []
    engine = _engine(log, active_delay=0)
    await engine.run(_Prober(), _inputs(3), [f"{HOST}/"])
    assert log == ["sensitive-files", "cors", "stored-xss", "active", "active", "active",
                   "weak-lockout", "registration-weaknesses"]
    assert all(p["state"] == "done" for p in engine.pass_report())
    assert engine.stopped_reason is None


# ------------------------------------------------------------------ the deadline
async def test_a_deadline_in_the_active_pass_still_runs_site_flow_and_account() -> None:
    """The NexusLine case: the active sweep outlasts the budget."""
    log: list[str] = []
    engine = _engine(log)
    loop = asyncio.get_running_loop()
    governed = GovernedProber(_Prober(), deadline=loop.time() + 0.6)
    findings = await engine.run(governed, _inputs(200), [f"{HOST}/"],
                                deadline=governed.deadline)

    ran = {f.check_id for f in findings}
    assert {"sensitive-files", "cors", "stored-xss", "weak-lockout",
            "registration-weaknesses"} <= ran
    passes = _passes(engine)
    assert passes["site"]["state"] == passes["flow"]["state"] == "done"
    assert passes["account"]["state"] == "done"
    active = passes["active"]
    assert active["state"] == "cut" and 0 < active["done"] < active["total"] == 200
    assert engine.stopped_reason == "time limit reached"
    # The engine stops short of the scan deadline, leaving time to re-verify.
    assert loop.time() < governed.deadline


async def test_a_pass_that_used_its_share_resumes_when_time_is_left() -> None:
    """Shares only matter when time runs out: a slow flow pass on a scan with time
    to spare yields, then finishes, and the scan is complete."""
    log: list[str] = []
    slow = _Flow("idor-bola", log, probes=12, delay=0.03)  # ~0.36 s, share ~0.27 s
    engine = _engine(log, flow=slow, active_delay=0)
    loop = asyncio.get_running_loop()
    governed = GovernedProber(_Prober(), deadline=loop.time() + 1.2)
    findings = await engine.run(governed, _inputs(2), [f"{HOST}/"],
                                deadline=governed.deadline)
    assert slow.runs == 2  # cut on its first turn, rerun in the catch-up round
    assert all(p["state"] == "done" for p in engine.pass_report())
    assert engine.stopped_reason is None
    assert [f.check_id for f in findings].count("idor-bola") == 1


async def test_the_scans_own_stop_still_ends_every_pass() -> None:
    log: list[str] = []
    engine = _engine(log)
    governed = GovernedProber(_Prober(), max_requests=2)
    await engine.run(governed, _inputs(5), [f"{HOST}/"])
    assert engine.stopped_reason and "request budget" in engine.stopped_reason
    assert _passes(engine)["active"]["state"] == "not_run"


async def test_a_check_that_swallows_the_stop_is_not_counted_done() -> None:
    """A unit whose send was refused by the stop, and which caught that and returned
    normally, is not counted done — nor is any unit still in flight when the stop
    came (the active pass runs several at once)."""
    class _Swallows(_Active):
        async def run(self, inp, prober):  # type: ignore[no-untyped-def]
            self.log.append("active")
            try:
                await asyncio.sleep(self.delay)
                await prober.send(ProbeRequest("GET", inp.url))
            except Exception:  # noqa: BLE001 — the behaviour under test
                self.log.append("swallowed")
            return []

    log: list[str] = []
    engine = LocalDetectionEngine(active_checks=[_Swallows(log, 0.05)], passive_checks=[])
    loop = asyncio.get_running_loop()
    governed = GovernedProber(_Prober(), deadline=loop.time() + 0.3)
    await engine.run(governed, _inputs(50), [], deadline=governed.deadline)
    active = _passes(engine)["active"]
    runs, swallowed = log.count("active"), log.count("swallowed")
    assert swallowed >= 1, "the stop should have been refused to a unit in flight"
    assert active["state"] == "cut" and active["done"] <= runs - swallowed < 50


# ------------------------------------------------------------- partial findings
async def test_a_hard_stop_keeps_what_was_found() -> None:
    class _Hangs(_Flow):
        async def run(self, inputs, endpoints, prober):  # type: ignore[no-untyped-def]
            await asyncio.sleep(30)
            return []

    log: list[str] = []
    engine = LocalDetectionEngine(active_checks=[], passive_checks=[],
                                  site_checks=[_Site("sensitive-files", log)],
                                  flow_checks=[_Hangs("stored-xss", log)])
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(engine.run(_Prober(), [], [f"{HOST}/"]), timeout=0.2)
    assert [f.check_id for f in engine.collected()] == ["sensitive-files"]
    assert _passes(engine)["flow"]["state"] == "cut"


@respx.mock
async def test_a_killed_scan_saves_its_partial_findings(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """The queue cancels the job mid-detection: what the passes found is saved."""
    monkeypatch.setenv("DAST_REVERIFY", "0")
    respx.get(host="app.example.com").mock(return_value=httpx.Response(
        200, text="<html>hi</html>", headers={"content-type": "text/html"}))

    class _KilledMidRun(FixedFindingsEngine):
        async def run(self, prober, inputs, endpoints, on_progress=None, *, deadline=None):  # type: ignore[no-untyped-def]
            self._collected = [_finding("sensitive-files")]
            raise asyncio.CancelledError

    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _KilledMidRun([]))
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="tester@corp")
    record = state.create_scan(f"{HOST}/", max_pages=1)
    with pytest.raises(asyncio.CancelledError):
        await state.run_scan(record)
    assert record.status == "stopped"
    assert [f.check_id for f in state.repo.get_findings(record.id)] == ["sensitive-files"]
    assert record.result is not None and record.result["findings"] == 1


def test_the_job_timeout_covers_crawl_and_probing() -> None:
    """scan + 600 was shorter than a scan that spent its crawl budget."""
    assert job_timeout_seconds() > scan_timeout() + crawl_timeout_seconds() + 120


# ------------------------------------------------------------------- reporting
def test_a_stopped_scans_reason_names_what_it_did_not_finish() -> None:
    stats = {"stop_reason": "time limit reached", "passes": [
        {"pass": "passive", "state": "done", "unit": "pages", "done": 26, "total": 26},
        {"pass": "active", "state": "cut", "unit": "inputs", "done": 27, "total": 153},
        {"pass": "account", "state": "not_run", "unit": "checks", "done": 0, "total": 3},
    ]}
    reason = scan_completeness("stopped", stats).reason
    assert "input tests 27 of 153 inputs" in reason
    assert "login and account checks not run" in reason
    assert "passive" not in reason


# --------------------------------------------------------------- canonical order
def test_inputs_are_tested_breadth_first_in_the_same_order_every_run() -> None:
    inputs = [InjectableInput(url=f"{HOST}/{e}", method="GET", location=loc, name=n)
              for e in ("b", "a", "a/deep")
              for loc, n in ((InputLocation.HEADER, "User-Agent"),
                             (InputLocation.QUERY, "id"), (InputLocation.QUERY, "q"))]
    order = ordered_inputs(inputs)
    for _ in range(5):
        shuffled = inputs[:]
        random.shuffle(shuffled)
        assert ordered_inputs(shuffled) == order
    # Every endpoint's first input before any endpoint's second; headers last.
    first_layer = order[:3]
    assert [i.url.rsplit("/", 1)[-1] for i in first_layer] == ["a", "b", "deep"]
    assert all(i.name == "id" for i in first_layer)
    assert all(i.location == InputLocation.HEADER for i in order[-3:])
    assert ordered_endpoints([f"{HOST}/z/y", f"{HOST}/b", f"{HOST}/"]) == [
        f"{HOST}/", f"{HOST}/b", f"{HOST}/z/y"]


def test_the_header_budget_keeps_the_same_endpoints_whatever_the_order(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_MAX_HEADER_INPUT_ENDPOINTS", "2")
    headers = [InjectableInput(url=f"{HOST}/e{i}", method="GET",
                               location=InputLocation.HEADER, name="Referer")
               for i in range(5)]
    forward = {i.url for i in _budgeted_inputs(headers)}
    backward = {i.url for i in _budgeted_inputs(list(reversed(headers)))}
    assert forward == backward == {f"{HOST}/e0", f"{HOST}/e1"}
