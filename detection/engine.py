"""DetectionEngine interface — the seam between scanner core and cloud brain.

This module defines the contract, not the rules. The scanner core never contains
detection logic; it asks an implementation of :class:`DetectionEngine` what probes
to send and hands back the responses for evaluation. Keeping this a ``Protocol``
means the engine can start in-process (Phase 3) and later become a remote service
(Phase 9) without the scanner core changing.

Nothing here is wired up in Phase 1 — these are the shapes the intelligence layer
will implement. See PLAN.md §3 and §8.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from .stride import Stride

# Shared discovery contract lives in the scanner core (it produces these); the
# intelligence layer only consumes them.
from scanner.inputs import InjectableInput
from scanner.transport import HttpTransaction

from .cvss import CvssMetrics


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskClass(StrEnum):
    """How dangerous a check is to the target. Destructive is opt-in per scan."""

    PASSIVE = "passive"
    SAFE = "safe"
    INTRUSIVE = "intrusive"
    DESTRUCTIVE = "destructive"


@dataclass(frozen=True)
class Probe:
    """A single crafted request the executor should send on the engine's behalf."""

    input: InjectableInput
    payload: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Candidate:
    """A suspected vulnerability, not yet verified. Never surfaced to users as-is."""

    check_id: str
    input: InjectableInput
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    """A verified vulnerability with evidence, confidence, and classification.

    A Finding only exists once a check's verification pass has succeeded — a
    suspected-but-unconfirmed issue stays a :class:`Candidate` and is never
    surfaced. ``confidence`` and ``evidence`` are always populated so a reviewer can
    reproduce the proof. ``owasp`` maps to the OWASP Top 10 category.

    ``transaction`` is the exact request/response pair that proved the finding —
    what a reviewer replays to confirm it, and what the report renders. It is
    sanitised (credentials masked, body capped) in ``__post_init__`` — the single
    choke point every Finding passes through, whichever check built it. That
    centralisation is deliberate: redaction used to live only in
    ``finding_for_input``, and a check that constructed ``Finding`` directly leaked
    live tokens into reports. Doing it here makes that bypass impossible.
    """

    check_id: str
    title: str
    severity: Severity
    confidence: float  # 0.0–1.0
    cwe: str
    target_url: str
    param: str | None = None
    location: str | None = None
    method: str = "GET"
    owasp: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    verified: bool = True
    transaction: HttpTransaction | None = None
    #: CVSS v3.1 base metrics for this vulnerability class, declared by the check.
    #: The metrics are the source of truth; score and vector are derived from them
    #: so the two can never disagree.
    cvss: CvssMetrics | None = None

    def __post_init__(self) -> None:
        # Sanitise the proving transaction at the one point every Finding must pass
        # through — credentials masked, body capped — no matter which check built it
        # or how. capture() is idempotent, so re-running it (e.g. dataclasses.replace
        # when CVSS is stamped on) is a no-op. Frozen dataclass, hence setattr.
        if self.transaction is not None:
            from .evidence import capture

            object.__setattr__(self, "transaction", capture(self.transaction))

    @property
    def stride(self) -> tuple[Stride, ...]:
        """STRIDE threat categories for this finding, derived from its CWE.

        A reporting-layer view for clients whose threat model runs on STRIDE; empty
        when the CWE is unknown or unmapped. See :mod:`detection.stride`.
        """
        from .stride import stride_for_cwe

        return stride_for_cwe(self.cwe)

    @property
    def cvss_score(self) -> float:
        """CVSS v3.1 base score, or 0.0 when the check declares no metrics."""
        return self.cvss.score if self.cvss is not None else 0.0

    @property
    def cvss_vector(self) -> str:
        """Canonical CVSS v3.1 vector string, or "" when unscored."""
        return self.cvss.vector if self.cvss is not None else ""

    @property
    def dedup_key(self) -> tuple[str, str, str, str]:
        """Identity of the *vulnerability*, not of the evidence for it.

        Deliberately excludes ``transaction`` (and ``evidence``): triage state and
        retest results are persisted against :attr:`fingerprint`, which is derived
        from this tuple. Letting captured evidence into it would mint a new
        fingerprint every scan and orphan every verdict a user has recorded.
        """
        return (self.check_id, self.target_url, self.param or "", self.location or "")

    @property
    def fingerprint(self) -> str:
        """Stable id for this vulnerability *across scans* — the key triage state is
        attached to, so marking a finding false-positive/fixed persists."""
        raw = "|".join(self.dedup_key)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@runtime_checkable
class DetectionEngine(Protocol):
    """Remotable facade over the whole intelligence layer.

    ``run`` takes the discovered inputs/endpoints plus a :class:`Prober` (the
    scope-guarded network capability) and returns verified findings. Concrete
    implementation: :class:`detection.orchestrator.LocalDetectionEngine`.
    """

    async def run(
        self,
        prober: Any,
        inputs: list[InjectableInput],
        endpoints: list[str],
        on_progress: Callable[[int, int], None] | None = None,
    ) -> list[Finding]: ...
