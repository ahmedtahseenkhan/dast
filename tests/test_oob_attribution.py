"""Cross-check attribution for the out-of-band family (detection/checks/_oob).

A callback proves a server-side fetch and nothing more. One fetching behaviour must
be reported once, at the least-assumptive sink, unless a check's callback carried
evidence of a specific sink (a shell nonce, a SQL-concat callback). These are the
collapse rules in ``reconcile_oob``, which the orchestrator runs in ``_finalize``.
"""

from __future__ import annotations

from detection.checks._oob import (
    PROOF_BARE_FETCH,
    PROOF_SHELL_NONCE,
    PROOF_SQL_CONCAT,
    reconcile_oob,
)
from detection.engine import Finding, Severity


def _f(check_id: str, *, proof: str, confidence: float = 0.9,
       param: str = "url", target: str = "https://app/fetch") -> Finding:
    return Finding(
        check_id=check_id,
        title=f"{check_id} at {param}",
        severity=Severity.HIGH,
        confidence=confidence,
        cwe="CWE-918",
        target_url=target,
        param=param,
        location="query",
        evidence={"oob": {"sink": check_id, "proof": proof}},
    )


def _ids(findings: list[Finding]) -> list[str]:
    return sorted(f.check_id for f in findings)


def test_one_generic_fetch_is_reported_once_as_ssrf() -> None:
    # A URL fetcher trips both ssrf and rfi at the same injection point. Neither
    # callback showed anything but a fetch, so it collapses to a single SSRF.
    out = reconcile_oob([
        _f("ssrf", proof=PROOF_BARE_FETCH),
        _f("remote-file-inclusion", proof=PROOF_BARE_FETCH),
    ])
    assert _ids(out) == ["ssrf"]


def test_rfi_alone_survives_when_nothing_else_reports_the_fetch() -> None:
    # Only the include-wrapper payload drew a callback. There is no SSRF to fold it
    # into, so the fetch-only RFI finding stands.
    out = reconcile_oob([_f("remote-file-inclusion", proof=PROOF_BARE_FETCH)])
    assert _ids(out) == ["remote-file-inclusion"]


def test_a_proven_shell_is_kept_alongside_a_real_ssrf() -> None:
    # The param both runs an injected command (nonce proof) and fetches bare URLs
    # (SSRF). Two distinct, proven weaknesses: both stay.
    out = reconcile_oob([
        _f("command-injection-oob", proof=PROOF_SHELL_NONCE, confidence=0.97),
        _f("ssrf", proof=PROOF_BARE_FETCH),
        _f("remote-file-inclusion", proof=PROOF_BARE_FETCH),
    ])
    assert _ids(out) == ["command-injection-oob", "ssrf"]


def test_a_proven_sql_context_is_kept() -> None:
    out = reconcile_oob([
        _f("sql-injection-oob", proof=PROOF_SQL_CONCAT, confidence=0.97),
        _f("ssrf", proof=PROOF_BARE_FETCH),
    ])
    assert _ids(out) == ["sql-injection-oob", "ssrf"]


def test_different_injection_points_do_not_collapse_into_each_other() -> None:
    out = reconcile_oob([
        _f("ssrf", proof=PROOF_BARE_FETCH, param="a"),
        _f("remote-file-inclusion", proof=PROOF_BARE_FETCH, param="a"),
        _f("ssrf", proof=PROOF_BARE_FETCH, param="b"),
    ])
    # One ssrf per point; both points kept; the rfi at 'a' folded away.
    assert _ids(out) == ["ssrf", "ssrf"]
    assert {f.param for f in out} == {"a", "b"}


def test_non_oob_findings_pass_through_untouched() -> None:
    other = Finding(check_id="reflected-xss", title="x", severity=Severity.MEDIUM,
                    confidence=0.8, cwe="CWE-79", target_url="https://app/s", param="q")
    out = reconcile_oob([other, _f("ssrf", proof=PROOF_BARE_FETCH),
                         _f("remote-file-inclusion", proof=PROOF_BARE_FETCH)])
    assert _ids(out) == ["reflected-xss", "ssrf"]


def test_the_kept_bare_finding_is_the_highest_confidence_ssrf() -> None:
    low = _f("ssrf", proof=PROOF_BARE_FETCH, confidence=0.80)
    high = _f("ssrf", proof=PROOF_BARE_FETCH, confidence=0.98)
    out = reconcile_oob([low, high, _f("remote-file-inclusion", proof=PROOF_BARE_FETCH)])
    assert out == [high]


# ------------------------------------------------ the whole family, through the engine
import re  # noqa: E402

from detection.checks import (  # noqa: E402
    OobCommandInjectionCheck,
    OobSqlInjectionCheck,
    RemoteFileInclusionCheck,
    SsrfCheck,
)
from detection.orchestrator import LocalDetectionEngine  # noqa: E402
from oast import InMemoryCollaborator  # noqa: E402
from scanner.inputs import InjectableInput, InputLocation  # noqa: E402
from scanner.transport import HttpTransaction, ProbeResult  # noqa: E402

BASE = "http://collab.test/oast"
_TOKEN = re.compile(re.escape(BASE) + r"/(\w+)")


def _value(probe) -> str:  # type: ignore[no-untyped-def]
    return next(iter((probe.params or probe.data or {}).values()), "")


class _App:
    """``on_value(value, collab)`` decides which callbacks the target makes."""

    def __init__(self, collab: InMemoryCollaborator, on_value) -> None:  # type: ignore[no-untyped-def]
        self._c, self._on = collab, on_value

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        self._on(_value(probe), self._c)
        return ProbeResult(probe, HttpTransaction(
            probe.method, probe.url, 200, {"content-type": "text/html"}, "ok", 1.0))


def _url_fetcher(value: str, collab: InMemoryCollaborator) -> None:
    """An SSRF sink: fetches the first contiguous URL in the value, as itself."""
    m = re.search(r"http://\S+", value)
    tok = _TOKEN.search(m.group(0)) if m else None
    if tok:
        collab.record(tok.group(1), headers={"user-agent": "python-httpx/0.27"})


def _shell(value: str, collab: InMemoryCollaborator) -> None:
    """A command-injection sink: only shell syntax runs, and curl/wget send the
    User-Agent the command gave them. A bare URL is not a command and is ignored."""
    if not any(c in value for c in ";|`$&\n"):
        return
    tok, ua = _TOKEN.search(value), re.search(r"-[AU] (\S+)", value)
    if tok and ua:
        collab.record(tok.group(1), headers={"user-agent": ua.group(1)})


def _family(collab: InMemoryCollaborator) -> LocalDetectionEngine:
    return LocalDetectionEngine(
        active_checks=[
            SsrfCheck(collab, poll_delay=0),
            RemoteFileInclusionCheck(collab, poll_delay=0),
            OobCommandInjectionCheck(collab, poll_delay=0),
            OobSqlInjectionCheck(collab, poll_delay=0),
        ],
        passive_checks=[],
    )


_INPUT = InjectableInput(url="https://app.example.com/fetch", method="GET",
                         location=InputLocation.QUERY, name="url", example_value="x")


async def test_a_url_fetcher_is_one_ssrf_finding_not_four() -> None:
    """The audit's case: one fetching sink drew callbacks for several OOB checks and
    became separate findings, each naming a sink the callback never showed."""
    collab = InMemoryCollaborator(BASE)
    findings = await _family(collab).run(_App(collab, _url_fetcher), [_INPUT], [])
    assert [f.check_id for f in findings] == ["ssrf"]


async def test_a_shell_sink_is_command_injection_and_nothing_else() -> None:
    collab = InMemoryCollaborator(BASE)
    findings = await _family(collab).run(_App(collab, _shell), [_INPUT], [])
    assert [f.check_id for f in findings] == ["command-injection-oob"]
    assert findings[0].evidence["oob"]["proof"] == PROOF_SHELL_NONCE
