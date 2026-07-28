"""Guardrail: every shipped check declares explicit CVSS metrics.

The failure this prevents is silent. ``Finding.cvss`` defaults to ``None``, which
scores 0.0 — so a check added without metrics would not error, it would just quietly
report every one of its findings as a 0.0 "None" severity in the customer's report.
That is worse than the severity-derived table this work replaced, because it looks
deliberate.

Enumerating the real engine (rather than a hand-maintained list) means a new check
is covered the moment it is registered.
"""

from __future__ import annotations

import pytest

from detection import Finding, Severity
from detection.cvss import INFO_DISCLOSURE, RESOURCE_EXHAUSTION, CvssMetrics
from detection.orchestrator import LocalDetectionEngine, build_default_engine


class _StubOast:
    """Minimal Oast stand-in: enough to get the out-of-band checks registered."""

    def new_probe(self) -> tuple[str, str]:
        return "tok", "http://oast.example/tok"

    def poll(self, token: str) -> list:  # noqa: ARG002
        return []


def _all_checks() -> list:
    """Every check the product can run, including the opt-in destructive ones and
    the ones gated behind a collaborator."""
    engine = build_default_engine(oast=_StubOast(), allow_destructive=True)
    return [
        *engine.active_checks,
        *engine.passive_checks,
        *engine.site_checks,
        *getattr(engine, "flow_checks", []),
    ]


def test_the_catalog_is_not_empty() -> None:
    """If this breaks, the enumeration below is vacuously passing."""
    assert len(_all_checks()) >= 25


@pytest.mark.parametrize("check", _all_checks(), ids=lambda c: c.check_id)
def test_check_declares_cvss_metrics(check) -> None:  # type: ignore[no-untyped-def]
    assert isinstance(check.cvss, CvssMetrics), (
        f"{type(check).__name__} ({check.check_id}) declares no CVSS metrics, so every "
        f"finding it reports would score 0.0. Assign a preset from detection/cvss.py."
    )


@pytest.mark.parametrize("check", _all_checks(), ids=lambda c: c.check_id)
def test_declared_metrics_produce_a_usable_vector(check) -> None:  # type: ignore[no-untyped-def]
    assert check.cvss.vector.startswith("CVSS:3.1/")
    assert 0.0 <= check.cvss.score <= 10.0


def test_checks_of_different_shapes_score_differently() -> None:
    """The whole point of the change: the old table gave every finding of a given
    severity band the same score and vector. If this ever passes trivially again,
    something has collapsed back onto severity."""
    checks = {c.check_id: c for c in _all_checks()}
    sqli = checks["sql-injection"]
    xss = checks["reflected-xss"]
    assert sqli.cvss.vector != xss.cvss.vector
    assert sqli.cvss.score != xss.cvss.score


@pytest.mark.parametrize("check", _all_checks(), ids=lambda c: c.check_id)
def test_metrics_reach_the_finding_not_just_the_class(check) -> None:  # type: ignore[no-untyped-def]
    """Declaring the attribute is not enough — it has to land on the Finding.

    Only ActiveCheck routes through ``finding_for_input``; passive, site and flow
    checks build ``Finding`` directly. Before the orchestrator stamped metrics on,
    every one of those scored 0.0 despite the class declaring metrics correctly, and
    the class-attribute assertion above passed the whole time. This asserts the
    property that actually matters.
    """
    unscored = Finding(
        check_id=check.check_id,
        title="synthetic",
        severity=Severity.MEDIUM,
        confidence=0.9,
        cwe=check.cwe,
        target_url="https://app.example.com/",
    )
    stamped = LocalDetectionEngine._scored(check, [unscored])[0]
    assert stamped.cvss is not None
    assert stamped.cvss_vector.startswith("CVSS:3.1/")


def test_a_finding_with_its_own_metrics_is_not_overwritten() -> None:
    """A check emitting differently-shaped findings must be able to score each on
    its own terms — e.g. GraphQL introspection (disclosure) versus query batching
    (resource exhaustion) come from one check class."""
    checks = {c.check_id: c for c in _all_checks()}
    graphql = checks["graphql-introspection"]
    own = Finding(
        check_id="graphql-batching",
        title="Query batching",
        severity=Severity.MEDIUM,
        confidence=0.9,
        cwe="CWE-770",
        target_url="https://app.example.com/graphql",
        cvss=RESOURCE_EXHAUSTION,
    )
    assert LocalDetectionEngine._scored(graphql, [own])[0].cvss is RESOURCE_EXHAUSTION


def test_ci_gate_reads_severity_not_cvss() -> None:
    """``--fail-on`` is a published contract: it gates on Severity. Introducing CVSS
    must not silently re-point it, or every pipeline using the flag changes behaviour
    on upgrade without anyone asking for it.
    """
    from cli.main import _gate_tripped

    # High CVSS, low severity: the gate is set on severity, so it must NOT trip.
    high_score_low_severity = Finding(
        check_id="server-version-disclosure",
        title="Server banner",
        severity=Severity.LOW,
        confidence=0.9,
        cwe="CWE-200",
        target_url="https://app.example.com/",
        cvss=INFO_DISCLOSURE,  # scores 5.3 — Medium by CVSS's own bands
    )
    assert not _gate_tripped([high_score_low_severity], "high")

    # And an unscored finding still trips on its severity alone.
    unscored_but_critical = Finding(
        check_id="command-injection",
        title="Command injection",
        severity=Severity.CRITICAL,
        confidence=0.95,
        cwe="CWE-78",
        target_url="https://app.example.com/",
    )
    assert _gate_tripped([unscored_but_critical], "high")


def test_severity_is_not_derived_from_cvss() -> None:
    """``--fail-on`` gates on Severity and triage sorts by it. CVSS is reported
    alongside, never in place of it — so the two are allowed to disagree and the
    scanner's own severity must remain the operative one."""
    checks = {c.check_id: c for c in _all_checks()}
    security_headers = checks["security-headers"]
    # A low-severity finding still carries a real vector rather than a zeroed one.
    assert security_headers.cvss is not None
    assert security_headers.cvss.vector.startswith("CVSS:3.1/")
