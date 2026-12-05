"""Base classes for detection checks.

Three flavors:
  * :class:`PassiveCheck` — inspects a response the crawler already has; no extra
    traffic (e.g. security headers). Runs once per endpoint.
  * :class:`ActiveCheck` — injects payloads via a :class:`Prober` and reasons about
    the responses, INCLUDING a verification pass, before emitting a Finding. Runs
    per injectable input.
  * :class:`SiteCheck` — probes a host as a whole rather than a specific input
    (e.g. requesting well-known sensitive paths). Runs once per unique host.

Checks contain zero HTTP code — they build probes and read results through the
Prober, which is the scanner-core capability that enforces scope. That keeps the
whole intelligence layer network-free and therefore remotable.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from scanner.inputs import InjectableInput
from scanner.transport import HttpTransaction, Prober

from ..cvss import CvssMetrics
from ..engine import Finding, RiskClass, Severity


class PassiveCheck(ABC):
    check_id: str
    name: str
    cwe: str
    #: Every other CWE this check can put on a finding (a cookie flag, a second
    #: finding id it emits). Scan policies and compliance coverage read ``cwe`` plus
    #: these to know what a check tests; tests/test_check_catalog.py reads the source
    #: so a check cannot emit a CWE it does not declare.
    also_cwes: tuple[str, ...] = ()
    #: Finding ids this check reports besides its own ``check_id`` (a cookie flag,
    #: a CSP directive). A retest re-runs the check that can report a finding, and a
    #: diff asks whether that check ran; both look the id up here.
    also_emits: tuple[str, ...] = ()
    owasp: str = ""
    severity: Severity = Severity.LOW
    risk_class: RiskClass = RiskClass.PASSIVE
    cvss: CvssMetrics | None = None
    #: True for a check whose verdict is *whether the target throttles it* (lockout,
    #: rate limiting). It gets the raw prober: the shared one retries a 429/503 once,
    #: which would hide the very refusal this check is looking for.
    observes_throttling: bool = False

    def applies_to_endpoint(self, url: str) -> bool:  # noqa: ARG002
        return True

    @abstractmethod
    def inspect(self, tx: HttpTransaction) -> list[Finding]: ...


class ActiveCheck(ABC):
    check_id: str
    name: str
    cwe: str
    also_cwes: tuple[str, ...] = ()  # see PassiveCheck
    also_emits: tuple[str, ...] = ()  # see PassiveCheck
    owasp: str = ""
    severity: Severity = Severity.MEDIUM
    risk_class: RiskClass = RiskClass.INTRUSIVE
    cvss: CvssMetrics | None = None
    #: True for a check whose verdict is *whether the target throttles it* (lockout,
    #: rate limiting). It gets the raw prober: the shared one retries a 429/503 once,
    #: which would hide the very refusal this check is looking for.
    observes_throttling: bool = False
    #: True for a check whose verdict reads response *times* (a payload that must
    #: delay the answer by a set amount, judged against the input's baseline). Its
    #: probes get the wire to themselves (detection/wire.py): the active pass runs
    #: several checks side by side, and other probes in flight to the same host
    #: would stretch the very timings it compares.
    serial: bool = False

    @abstractmethod
    def applies_to(self, inp: InjectableInput) -> bool: ...

    @abstractmethod
    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]: ...


class FlowCheck(ABC):
    """A check that spans multiple inputs and pages at once — e.g. stored XSS, which
    injects into one input and looks for the payload surfacing on *other* pages.
    Receives the full input list and the crawled endpoints, and runs once per scan.
    """

    check_id: str
    name: str
    cwe: str
    also_cwes: tuple[str, ...] = ()  # see PassiveCheck
    also_emits: tuple[str, ...] = ()  # see PassiveCheck
    owasp: str = ""
    severity: Severity = Severity.HIGH
    risk_class: RiskClass = RiskClass.INTRUSIVE
    cvss: CvssMetrics | None = None
    #: True for a check whose verdict is *whether the target throttles it* (lockout,
    #: rate limiting). It gets the raw prober: the shared one retries a 429/503 once,
    #: which would hide the very refusal this check is looking for.
    observes_throttling: bool = False

    @abstractmethod
    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]: ...


class SiteCheck(ABC):
    """A check tied to a host, not a single input — e.g. requesting well-known
    sensitive paths off the site root, or probing CORS across the host's endpoints.
    Runs once per unique host and receives that host's discovered endpoints."""

    check_id: str
    name: str
    cwe: str
    also_cwes: tuple[str, ...] = ()  # see PassiveCheck
    also_emits: tuple[str, ...] = ()  # see PassiveCheck
    owasp: str = ""
    severity: Severity = Severity.MEDIUM
    risk_class: RiskClass = RiskClass.INTRUSIVE
    cvss: CvssMetrics | None = None
    #: True for a check whose verdict is *whether the target throttles it* (lockout,
    #: rate limiting). It gets the raw prober: the shared one retries a 429/503 once,
    #: which would hide the very refusal this check is looking for.
    observes_throttling: bool = False

    @abstractmethod
    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]: ...


def finding_for_input(
    check: ActiveCheck,
    inp: InjectableInput,
    *,
    title: str,
    confidence: float,
    evidence: dict,
    remediation: str,
    severity: Severity | None = None,
    transaction: HttpTransaction | None = None,
    verified: bool | None = None,
    check_id: str | None = None,
    cwe: str | None = None,
    owasp: str | None = None,
    cvss: CvssMetrics | None = None,
) -> Finding:
    """Build a Finding for an injectable input.

    Pass ``transaction`` from the probe that *proved* the finding — the verification
    pass, not the initial detection probe. It is sanitised (credentials masked, body
    capped) by ``Finding.__post_init__``, so every construction path is covered — not
    just this helper.

    ``verified`` follows the rule on :class:`Finding`: left as ``None`` it is True
    exactly when a proving ``transaction`` is attached (the response carries the
    positive signal the check keyed on). A check passes it explicitly when the
    default is wrong for what it proved — ``True`` for an out-of-band callback that
    has no in-band transaction, ``False`` for a heuristic that happens to carry a
    transaction (e.g. a *potential* mail-header injection).

    ``check_id``, ``cwe``, ``owasp`` and ``cvss`` default to the check's own; a check
    that reports a second kind of finding passes them, so the finding is built as
    what it is rather than relabelled afterwards.
    """
    if verified is None:
        verified = transaction is not None
    return Finding(
        check_id=check_id or check.check_id,
        title=title,
        severity=severity or check.severity,
        confidence=confidence,
        cwe=cwe or check.cwe,
        target_url=inp.url,
        param=inp.name,
        location=str(inp.location),
        method=(inp.method or "GET").upper(),
        owasp=owasp or check.owasp,
        evidence=evidence,
        remediation=remediation,
        verified=verified,
        transaction=transaction,
        cvss=cvss or check.cvss,
    )
