"""Payload variants: a coverage retry when the first probe is filtered, never a new
oracle. The library is pure; the SQLi UNION wiring is the worked example."""

from __future__ import annotations

import re

import pytest

from detection.checks import SqlInjectionCheck
from detection.payloads.variants import (
    MAX_VARIANTS,
    Variant,
    escalate,
    looks_filtered,
    variants_for,
)
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeResult

INP = InjectableInput(url="https://app/vuln", method="GET", location=InputLocation.QUERY,
                      name="id", example_value="1")


def _value(probe) -> str:  # type: ignore[no-untyped-def]
    return next(iter(probe.params.values()), "") if probe.params else ""


def _tx(status=200, text="clean", headers=None):  # type: ignore[no-untyped-def]
    return HttpTransaction("GET", "https://app/vuln", status,
                           {k.lower(): v for k, v in (headers or {}).items()}, text, 1.0)


# --------------------------------------------------------------- variants_for
def test_variants_are_deterministic_ordered_and_exclude_the_original() -> None:
    a = variants_for("UNION SELECT 1", "sql")
    b = variants_for("UNION SELECT 1", "sql")
    assert a == b                                   # pure: same input, same output
    assert all(isinstance(v, Variant) for v in a)
    assert "UNION SELECT 1" not in [v.payload for v in a]
    assert [v.technique for v in a] == ["mixed-case", "comment-spacing", "double-url-encoded"]


def test_comment_spacing_keeps_keywords_and_data_intact() -> None:
    (v,) = [v for v in variants_for("UNION SELECT CONCAT('a','b')", "sql")
            if v.technique == "comment-spacing"]
    assert v.payload == "UNION/**/SELECT/**/CONCAT('a','b')"   # spaces only; data untouched


def test_mixed_case_toggles_letters_only() -> None:
    (v,) = [v for v in variants_for("alert(1)", "xss") if v.technique == "mixed-case"]
    assert v.payload == "aLeRt(1)"


def test_html_entity_variants_are_offered_for_xss_not_sql() -> None:
    xss = {v.technique for v in variants_for('"><svg>', "xss")}
    sql = {v.technique for v in variants_for('"><svg>', "sql")}
    assert {"html-entity-decimal", "html-entity-hex"} <= xss
    assert not ({"html-entity-decimal", "html-entity-hex"} & sql)


def test_a_transform_that_cannot_apply_is_dropped() -> None:
    # No spaces → comment-spacing yields nothing; no letters → mixed-case yields nothing.
    techniques = {v.technique for v in variants_for("12345", "sql")}
    assert "comment-spacing" not in techniques and "mixed-case" not in techniques


def test_count_is_capped() -> None:
    assert len(variants_for('"><svg onload=alert(1)>', "xss", limit=2)) == 2
    assert len(variants_for('"><svg onload=alert(1)>', "xss")) <= MAX_VARIANTS


# --------------------------------------------------------------- looks_filtered
@pytest.mark.parametrize("status", [403, 406, 429])
def test_a_block_status_the_baseline_lacked_reads_as_filtered(status: int) -> None:
    assert looks_filtered(_tx(200), _tx(status)) is not None


def test_a_plain_error_status_is_not_a_block() -> None:
    assert looks_filtered(_tx(200), _tx(404)) is None
    assert looks_filtered(_tx(200), _tx(500)) is None


def test_a_block_page_marker_absent_from_the_baseline_reads_as_filtered() -> None:
    page = "<h1>Request Rejected</h1><p>The requested URL was rejected.</p>"
    assert looks_filtered(_tx(200, "welcome"), _tx(200, page)) is not None


def test_a_site_that_always_says_access_denied_is_not_a_block() -> None:
    # The same marker in baseline and candidate cancels out — it is the site's normal
    # text, not a reaction to our payload.
    page = "Access denied — please log in. This request was blocked by security policy."
    assert looks_filtered(_tx(200, page), _tx(200, page)) is None


def test_baseline_already_blocking_is_not_counted_again() -> None:
    assert looks_filtered(_tx(403), _tx(403)) is None


# ----------------------------------------------------------------- escalate
class _Oracle:
    """A fake endpoint: refuses the canonical payload, but a given variant 'works'
    (the oracle sees the proof). Records every value it was sent."""

    def __init__(self, *, proof_in: str, block: bool) -> None:
        self.proof_in, self.block = proof_in, block
        self.sent: list[str] = []

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        value = _value(probe)
        self.sent.append(value)
        if value == "PAYLOAD":           # the canonical form
            return ProbeResult(probe, _tx(403 if self.block else 200, "no"))
        if self.proof_in in value:       # a variant the endpoint accepts
            return ProbeResult(probe, _tx(200, "PROVEN"))
        return ProbeResult(probe, _tx(200, "no"))


def _proof(tx) -> bool:  # type: ignore[no-untyped-def]
    return "PROVEN" in (tx.text or "")


async def test_escalate_returns_the_canonical_hit_without_variants() -> None:
    class _Vuln:
        def __init__(self) -> None:
            self.sent: list[str] = []

        async def send(self, probe):  # type: ignore[no-untyped-def]
            self.sent.append(_value(probe))
            return ProbeResult(probe, _tx(200, "PROVEN"))

    server = _Vuln()
    esc = await escalate(INP, server, "PAYLOAD", _proof)
    assert esc is not None and esc.technique is None and esc.filtered is None
    assert server.sent == ["PAYLOAD"]           # not one request more


async def test_escalate_does_not_try_variants_when_not_filtered() -> None:
    # Canonical fails the oracle but the response is a plain 200 — not a block, so the
    # input is simply not vulnerable and no variants are spent.
    server = _Oracle(proof_in="mixed", block=False)
    assert await escalate(INP, server, "PAYLOAD", _proof) is None
    assert server.sent == ["PAYLOAD"]


async def test_escalate_tries_variants_only_after_a_block() -> None:
    # Canonical blocked (403); the mixed-case variant of "PAYLOAD" is "pAyLoAd".
    server = _Oracle(proof_in="pAyLoAd", block=True)
    esc = await escalate(INP, server, "PAYLOAD", _proof, flavor="generic")
    assert esc is not None and esc.technique == "mixed-case"
    assert esc.filtered and "403" in esc.filtered
    assert server.sent[0] == "PAYLOAD" and "pAyLoAd" in server.sent


# -------------------------------------------------- SQLi UNION integration
_CONCAT = re.compile(r"CONCAT\('([^']+)','([^']+)'\)")  # case-sensitive, like a real DB name


class _WafUnionServer:
    """A UNION-injectable endpoint behind a filter that blocks the literal
    ``UNION SELECT`` (uppercase, single space) and nothing else. The comment-spaced
    spelling reaches the DB, which concatenates the markers."""

    def __init__(self) -> None:
        self.sent: list[str] = []

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        value = _value(probe)
        self.sent.append(value)
        if "UNION SELECT" in value:          # the canonical keyword form → blocked
            return ProbeResult(probe, _tx(403, "<h1>Request Rejected</h1> mod_security"))
        m = _CONCAT.search(value)            # executes only if CONCAT survived intact
        if m and "SELECT" in value:          # …in a statement it can run (not SELEKT)
            return ProbeResult(probe, _tx(200, f"<td>{m.group(1)}{m.group(2)}</td>"))
        return ProbeResult(probe, _tx(200, "clean page"))


async def test_union_found_behind_a_keyword_filter_via_comment_spacing() -> None:
    server = _WafUnionServer()
    (f,) = await SqlInjectionCheck().run(INP, server)
    assert f.title == "SQL injection (UNION-based)"
    assert f.evidence["filter_bypassed"] == "comment-spacing"
    assert "coverage note" in f.evidence["note"]
    # The canonical form was sent (and blocked); mixed-case was tried and failed the
    # oracle because it corrupts the markers; comment-spacing is what surfaced them.
    assert any("UNION SELECT" in v for v in server.sent)
    assert any("UNION/**/SELECT" in v for v in server.sent)


class _CleanBlocker:
    """Blocks UNION keywords but is NOT injectable — no variant can surface a needle,
    so nothing is reported even though probes were blocked."""

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        value = _value(probe)
        if "UNION" in value.upper():
            return ProbeResult(probe, _tx(403, "blocked by web application firewall"))
        return ProbeResult(probe, _tx(200, "clean page"))


async def test_a_filter_with_no_injection_behind_it_is_not_a_finding() -> None:
    assert await SqlInjectionCheck().run(INP, _CleanBlocker()) == []


class _QuietNonInjectable:
    """Answers every probe with a plain 200 'not found' — no block, no injection.
    Records what it was sent so the test can prove no variants were spent."""

    def __init__(self) -> None:
        self.sent: list[str] = []

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        self.sent.append(_value(probe))
        return ProbeResult(probe, _tx(200, "nothing to see here"))


async def test_no_variants_are_sent_when_nothing_looks_filtered() -> None:
    # The gate matters: with no block signal, the UNION probe must not spend variant
    # requests. A comment-spaced ``UNION/**/SELECT`` being sent would mean the filter
    # gate was bypassed.
    server = _QuietNonInjectable()
    assert await SqlInjectionCheck().run(INP, server) == []
    assert not any("/**/" in v for v in server.sent)
    assert not any("UNION/**/SELECT" in v for v in server.sent)
