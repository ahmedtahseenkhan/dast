"""Every probe built to make the target wait or reach out is marked ``expecting_delay``.

Such a probe often gets no answer by design: an out-of-band payload makes the server
fetch the collaborator (and hang when it cannot), a time-based one makes it sleep. An
unmarked one is sent again with the patient wait (detection/retry.py), which doubles
the hang, triggers a second fetch, and counts a test that worked as one that was lost.
The class is pinned by what the probes carry, not by which checks exist today: any
check that puts the collaborator's address or a sleep into a probe is held to it."""

from __future__ import annotations

import re

import pytest

from detection.checks import SqlInjectionCheck
from detection.orchestrator import build_default_engine
from oast.collaborator import InMemoryCollaborator
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult, merge_query

BASE = "http://collab.test"

_SLEEP = re.compile(r"SLEEP\((\d+)\)|pg_sleep\((\d+)\)|WAITFOR DELAY '0:0:(\d+)'", re.IGNORECASE)


def _carried(probe) -> str:  # type: ignore[no-untyped-def]
    """Everything a probe sends that a payload can sit in."""
    return " ".join([
        probe.url, *probe.params.values(), *probe.data.values(), *probe.headers.values(),
        *probe.cookies.values(), probe.content or "",
    ])


class _Recorder:
    """Answers every probe at once with a plain page, and keeps them."""

    def __init__(self, elapsed=None) -> None:  # type: ignore[no-untyped-def]
        self.probes: list = []
        self._elapsed = elapsed or (lambda _probe: 20.0)

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        self.probes.append(probe)
        url = merge_query(probe.url, probe.params)
        return ProbeResult(probe, HttpTransaction(probe.method, url, 200, {}, "<p>ok</p>",
                                                  self._elapsed(probe)))


def _inputs() -> list[InjectableInput]:
    return [
        InjectableInput(url="http://app.test/page", method="GET", location=InputLocation.QUERY,
                        name="q", example_value="1"),
        InjectableInput(url="http://app.test/form", method="POST", location=InputLocation.BODY,
                        name="url", example_value="http://example.test/"),
    ]


def _no_wait(check) -> None:  # type: ignore[no-untyped-def]
    """Don't poll the collaborator for real: nothing will call back."""
    if hasattr(check, "_delay"):
        check._delay = 0


async def test_every_probe_carrying_the_collaborator_address_expects_a_delay() -> None:
    engine = build_default_engine(oast=InMemoryCollaborator(BASE), profile="deep")
    prober = _Recorder()
    ran = 0
    for check in engine.active_checks:
        _no_wait(check)
        for inp in _inputs():
            if check.applies_to(inp):
                await check.run(inp, prober)
                ran += 1
    xxe = [c for c in engine.flow_checks if type(c).__name__ == "XxeCheck"]
    assert xxe
    for check in xxe:
        _no_wait(check)
        await check.run(_inputs(), ["http://app.test/form"], prober)
    out_of_band = [p for p in prober.probes if BASE.split("//", 1)[1] in _carried(p)]
    assert ran and out_of_band  # the collaborator checks did run
    assert any("<!DOCTYPE" in (p.content or "") for p in out_of_band)  # XXE's too
    unmarked = sorted({p.url + " " + _carried(p)[:120] for p in out_of_band
                       if not p.meta.get("expects_delay")})
    assert not unmarked, unmarked


async def test_the_time_based_confirmation_sleep_expects_a_delay() -> None:
    # A server that sleeps as told, so the check gets as far as its shorter confirming
    # sleep: that one makes the server wait too.
    def elapsed(probe) -> float:  # type: ignore[no-untyped-def]
        m = _SLEEP.search(_carried(probe))
        return 20.0 + (int(next(g for g in m.groups() if g)) * 1000 if m else 0)

    prober = _Recorder(elapsed)
    inp = _inputs()[0]
    findings = await SqlInjectionCheck().run(inp, prober)
    assert any("time" in f.title.lower() for f in findings)
    sleeps = [p for p in prober.probes if _SLEEP.search(_carried(p))]
    assert len({_SLEEP.search(_carried(p)).group(0) for p in sleeps}) >= 2  # n and the shorter n
    unmarked = [_carried(p) for p in sleeps
                if int(next(g for g in _SLEEP.search(_carried(p)).groups() if g)) > 0
                and not p.meta.get("expects_delay")]
    assert not unmarked, unmarked


@pytest.mark.parametrize("name", ["rfi", "ssrf", "xxe"])
def test_out_of_band_checks_import_the_marker(name: str) -> None:
    # A cheap tripwire beside the behavioural test above.
    import importlib
    import inspect

    source = inspect.getsource(importlib.import_module(f"detection.checks.{name}"))
    assert "expecting_delay(" in source
