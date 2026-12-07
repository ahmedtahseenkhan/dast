"""SQLi UNION-based and time-based blind techniques (fake-prober, deterministic)."""

from __future__ import annotations

import re

from detection.checks import SqlInjectionCheck
from detection.provenance import gate_by_evidence, needs_manual_check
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


#: A statement a database will run: UNION followed by SELECT, spelt right.
_RUNNABLE = re.compile(r"UNION(?:\s|/\*\*/)+SELECT\b", re.IGNORECASE)


def _executed(value: str) -> str:
    """What a database returns for ``value``: the joined markers when the UNION is
    runnable SQL, nothing when it is not (``SELEKT`` is a syntax error everywhere)."""
    m = _CONCAT.search(value) if _RUNNABLE.search(value) else None
    if not m:
        return ""
    halves = [g for g in m.groups() if g is not None]
    return f"<td>{halves[0]}{halves[1]}</td>"


def _sanitised(value: str) -> str:
    """A URL sanitiser of the kind a "go back" link runs its target through: spaces
    encoded, then every character outside a URL-safe set dropped — quotes, pipes and
    plus signs included."""
    return re.sub(r"[^A-Za-z0-9\-~_.?#=&;,/:%!*\[\]()@]", "", value.replace(" ", "%20"))


class _UnionServer:
    """Executes the UNION: concatenates the two markers like a real DB would."""

    async def send(self, probe) -> ProbeResult:
        return ProbeResult(probe, _tx(probe.url, _executed(_value(probe)) or "clean page"))


class _StrippingEchoServer:
    """A SAFE page (no database behind the input) that echoes the value in a link
    after URL sanitising. Stripping the quotes and the ``||``/``+`` between the
    markers joins them, so the token surfaces with no database involved."""

    async def send(self, probe) -> ProbeResult:
        link = f'<a href="/account/{_sanitised(_value(probe))}">Please try again</a>'
        return ProbeResult(probe, _tx(probe.url, link))


_PIPES = re.compile(r"'([^']+)'\|\|'([^']+)'")


class _InjectableAndEchoingServer:
    """A real UNION injection on a page that ALSO echoes the value through the same
    sanitiser. Its database joins strings only with ``||`` — the form the sanitiser
    also joins — so the token appears once from the echo and once from the database."""

    async def send(self, probe) -> ProbeResult:
        value = _value(probe)
        m = _PIPES.search(value) if _RUNNABLE.search(value) else None
        rows = f"<td>{m.group(1)}{m.group(2)}</td>" if m else ""
        link = f'<a href="/account/{_sanitised(value)}">back</a>'
        return ProbeResult(probe, _tx(probe.url, rows + link))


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


async def test_union_not_flagged_when_a_stripping_echo_joins_the_markers() -> None:
    # Regression (precision suite, stock CMS, 2026-12-06): an expired-form error page
    # echoed a hidden "referer" field in a link after URL sanitising, which dropped
    # the quotes and ``||`` and printed the joined token. Reported as UNION-based SQL
    # injection, held at Medium. A copy of the payload no database can run surfaces
    # its token just the same, so the echo, not a database, put it there.
    findings = await SqlInjectionCheck().run(INP, _StrippingEchoServer())
    assert not [f for f in findings if f.title == "SQL injection (UNION-based)"]


async def test_union_found_on_a_page_that_also_echoes_the_input() -> None:
    # The control must not cost a real injection its finding: the database adds one
    # occurrence of the token beyond what the echo accounts for.
    (f,) = await SqlInjectionCheck().run(INP, _InjectableAndEchoingServer())
    assert f.title == "SQL injection (UNION-based)"
    assert "SELEKT" in f.evidence["control_payload"]
    assert "1 time(s) against 2" in f.evidence["note"]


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


class _FixedPenaltyServer:
    """Any non-zero injected sleep adds the SAME fixed delay (it does not scale with
    the number); a zero sleep is fast. Detection fires — the control is fast — but
    the delay is NOT attacker-controlled, so it must not be promoted past the gate."""

    async def send(self, probe) -> ProbeResult:
        v = _value(probe)
        m = _SLEEP.search(v)
        seconds = int(next(g for g in m.groups() if g)) if m else 0
        return ProbeResult(probe, _tx(probe.url, elapsed_ms=50.0 + (4000.0 if seconds else 0.0)))


async def test_time_based_scaling_delay_is_confirmed_and_keeps_its_severity() -> None:
    # The response time tracks the requested sleep (SLEEP(2)→~2s, SLEEP(4)→~4s), which
    # demonstrates execution. The finding is confirmed, not inferred, so the evidence
    # gate leaves it at its real severity instead of holding it at Medium.
    findings = await SqlInjectionCheck().run(INP, _TimeServer())
    f = findings[0]
    assert f.evidence.get("timing_confirmed") is True
    assert f.provenance == "confirmed" and not needs_manual_check(f)
    (gated,) = gate_by_evidence([f])
    assert str(gated.severity) == str(f.severity) == "critical"
    assert "severity_before_gate" not in (gated.evidence or {})


async def test_fixed_delay_penalty_is_detected_but_held_at_medium() -> None:
    # A delay that does not scale with the number could be a tarpit or a fixed penalty,
    # not attacker-controlled timing. It is still reported, but stays inferred and the
    # gate holds it at Medium pending a manual check — no false Critical.
    findings = await SqlInjectionCheck().run(INP, _FixedPenaltyServer())
    assert findings and findings[0].title == "SQL injection (time-based blind)"
    f = findings[0]
    assert not f.evidence.get("timing_confirmed")
    assert f.provenance == "inferred" and needs_manual_check(f)
    (gated,) = gate_by_evidence([f])
    assert str(gated.severity) == "medium"
    assert gated.evidence["severity_before_gate"] == "critical"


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
