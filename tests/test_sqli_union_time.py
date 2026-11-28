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


class _LoginWhereServer:
    """Models a blind SQLi in a login query ``... WHERE user='<inj>'``. A bare
    ``AND SLEEP(n)`` only delays when the username matches a real row — and here the
    injected value matches none (the quote closes it to empty), so a scanner that sends
    only ``AND SLEEP`` sees no delay and misses it. A derived-table/subquery SLEEP runs
    once while the FROM clause resolves, regardless of matches, so it still fires."""

    USERS = {"admin"}

    async def send(self, probe) -> ProbeResult:
        v = _value(probe)
        m = _SLEEP.search(v)
        if not m:
            return ProbeResult(probe, _tx(probe.url))
        seconds = int(next(g for g in m.groups() if g))
        in_subquery = re.search(r"(?i)select[^)]*sleep\(", v) is not None
        username = v.split("'", 1)[0]  # the text before the string-closing quote
        fires = in_subquery or username in self.USERS
        return ProbeResult(
            probe, _tx(probe.url, elapsed_ms=50.0 + (seconds * 1000 if fires else 0))
        )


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


async def test_time_based_detected_on_no_match_login_field() -> None:
    # Regression (client engagement, 2026-11-28): a blind SQLi on a username that
    # matches no row. Only the row-independent derived-table payloads delay here; the
    # earlier payload set — bare ``AND SLEEP`` first — missed it entirely.
    findings = await SqlInjectionCheck().run(INP, _LoginWhereServer())
    assert findings and findings[0].title == "SQL injection (time-based blind)"
    # The detecting payload must be a row-independent one, not a bare AND SLEEP.
    assert "SELECT" in findings[0].evidence["payload"].upper()


def test_bare_and_sleep_alone_would_miss_no_match_field() -> None:
    # Proves the trap the derived-table forms close: against a no-match username, a
    # bare `AND SLEEP` produces no delay, so it can never have been enough on its own.
    import asyncio

    from scanner.transport import mutate

    bare = mutate(INP, "' AND SLEEP(4)-- -")
    result = asyncio.run(_LoginWhereServer().send(bare))
    assert result.transaction.elapsed_ms < 1000


async def test_uniformly_slow_endpoint_not_flagged() -> None:
    # No SLEEP effect, just a constant lag → zero-delay control is equally slow,
    # so the differential fails and nothing is reported.
    findings = await SqlInjectionCheck().run(INP, _SlowButSafeServer())
    assert findings == []
