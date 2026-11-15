"""SQLi UNION-based and time-based blind techniques (fake-prober, deterministic)."""

from __future__ import annotations

import re

from detection.checks import SqlInjectionCheck
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult

INP = InjectableInput(
    url="https://app/vuln", method="GET", location=InputLocation.QUERY, name="id", example_value="1"
)

_SLEEP = re.compile(r"SLEEP\((\d+)\)|pg_sleep\((\d+)\)|WAITFOR DELAY '0:0:(\d+)'", re.IGNORECASE)


def _value(probe) -> str:
    return next(iter(probe.params.values()), "") if probe.params else ""


def _tx(url, text="clean page", elapsed_ms=50.0):
    return HttpTransaction("GET", url, 200, {}, text, elapsed_ms)


_CONCAT = re.compile(
    r"CONCAT\('([^']+)','([^']+)'\)|'([^']+)'\|\|'([^']+)'|'([^']+)'\+'([^']+)'"
)


class _UnionServer:
    """Executes the UNION: concatenates the two markers like a real DB would."""

    async def send(self, probe) -> ProbeResult:
        m = _CONCAT.search(_value(probe))
        if m:
            halves = [g for g in m.groups() if g is not None]
            return ProbeResult(probe, _tx(probe.url, f"<td>{halves[0]}{halves[1]}</td>"))
        return ProbeResult(probe, _tx(probe.url))


class _ReflectingServer:
    """Reflects the input with quotes HTML-escaped (a SAFE app) — must NOT be flagged
    as UNION even though the marker halves appear in the reflected input."""

    async def send(self, probe) -> ProbeResult:
        from html import escape

        return ProbeResult(probe, _tx(probe.url, f"<p>{escape(_value(probe))}</p>"))


class _TimeServer:
    """Delays the response by the injected SLEEP amount (vulnerable)."""

    async def send(self, probe) -> ProbeResult:
        v = _value(probe)
        m = _SLEEP.search(v)
        seconds = int(next(g for g in m.groups() if g)) if m else 0
        return ProbeResult(probe, _tx(probe.url, elapsed_ms=50.0 + seconds * 1000))


class _SlowButSafeServer:
    """Uniformly slow (600ms) but NOT injectable — must not be flagged as time-based."""

    async def send(self, probe) -> ProbeResult:
        return ProbeResult(probe, _tx(probe.url, elapsed_ms=600.0))


async def test_union_based_detected() -> None:
    findings = await SqlInjectionCheck().run(INP, _UnionServer())
    assert findings and findings[0].title == "SQL injection (UNION-based)"
    # Critical, as the out-of-band route rates the same flaw (severity-calibration.md).
    assert findings[0].severity == "critical"


async def test_union_not_flagged_on_reflecting_safe_app() -> None:
    # The concatenated needle never appears unless the DB executes the UNION.
    assert await SqlInjectionCheck().run(INP, _ReflectingServer()) == []


async def test_time_based_detected() -> None:
    findings = await SqlInjectionCheck().run(INP, _TimeServer())
    assert findings and findings[0].title == "SQL injection (time-based blind)"


async def test_uniformly_slow_endpoint_not_flagged() -> None:
    # No SLEEP effect, just a constant lag → zero-delay control is equally slow,
    # so the differential fails and nothing is reported.
    findings = await SqlInjectionCheck().run(INP, _SlowButSafeServer())
    assert findings == []
