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
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

# Shared discovery contract lives in the scanner core (it produces these); the
# intelligence layer only consumes them.
from scanner.inputs import InjectableInput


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

    @property
    def dedup_key(self) -> tuple[str, str, str, str]:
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
        self, prober: Any, inputs: list[InjectableInput], endpoints: list[str]
    ) -> list[Finding]: ...
