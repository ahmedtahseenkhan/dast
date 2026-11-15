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

from .cvss import NO_IMPACT, CvssMetrics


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
    """A vulnerability with evidence, confidence, and classification.

    ``confidence`` and ``evidence`` are always populated so a reviewer can reproduce
    the proof. ``owasp`` maps to the OWASP Top 10 category.

    **The ``verified`` rule.** ``verified=True`` means *backed by a reproducible
    positive signal*: a proving ``transaction`` whose response shows the marker,
    error string or differential the check keyed on; a check that replayed its probe
    and confirmed; an out-of-band callback only the scanner could have triggered; or
    a fact directly observable in the response (a missing header, a 403 on an admin
    path, a version string in ``Server``). It defaults to **False** and a check must
    opt in — so a finding that is inferential or heuristic (a privileged-looking path
    the second identity could read, a burst that drew no lockout, a *potential* link
    poisoning, a CVE inferred from a version number) stays unverified and says in
    ``evidence["verification"]`` what would confirm it. The reporting layer counts on
    this: "N% carry reproducible, verified evidence" is only honest if False is the
    default. :func:`detection.verify.reverify` can later replay marker-based proofs
    and flip the flag on live evidence.

    ``transaction`` is the exact request/response pair that proved the finding —
    what a reviewer replays to confirm it, and what the report renders. It is
    sanitised (credentials masked in headers *and* bodies, body capped) in
    ``__post_init__`` — the single choke point every Finding passes through,
    whichever check built it. Every string in ``evidence`` goes through the same
    secret masking there. That centralisation is deliberate: redaction used to live
    only in ``finding_for_input``, and a check that constructed ``Finding`` directly
    leaked live tokens into reports. Doing it here makes that bypass impossible.
    Checks compare markers against the raw in-flight response *before* this point,
    so masking never interferes with detection.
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
    #: See the class docstring for the rule. False unless the check proves it.
    verified: bool = False
    transaction: HttpTransaction | None = None
    #: CVSS v3.1 base metrics for this vulnerability class, declared by the check.
    #: The metrics are the source of truth; score and vector are derived from them
    #: so the two can never disagree.
    cvss: CvssMetrics | None = None
    #: What, within one check at one place, this finding is about — the component, the
    #: header, the directive, the kind of secret — when a check reports several
    #: distinct things at one URL. Part of :attr:`dedup_key` only when non-empty, so
    #: every finding without one keeps the fingerprint it always had. Set by
    #: :func:`detection.aggregation.normalize`, not by checks.
    subject: str = ""
    #: The fingerprints this finding replaces (the per-page instances it aggregates, or
    #: the subject-less key it was reported under before). In memory only: the
    #: repository reads it once, to carry a recorded triage verdict over to the new
    #: fingerprint. Not part of equality.
    legacy_fingerprints: frozenset[str] = field(default_factory=frozenset, compare=False)

    def __post_init__(self) -> None:
        # Sanitise the proving transaction and the evidence at the one point every
        # Finding must pass through — credentials masked, body capped — no matter
        # which check built it or how. Both operations are idempotent, so re-running
        # them (e.g. dataclasses.replace when CVSS is stamped on) is a no-op. Frozen
        # dataclass, hence setattr.
        from .evidence import capture, redact_evidence

        if self.transaction is not None:
            object.__setattr__(self, "transaction", capture(self.transaction))
        if self.evidence:
            object.__setattr__(self, "evidence", redact_evidence(self.evidence))
        # A note has no confidentiality, integrity or availability impact, so it has
        # no CVSS impact either, whatever class constant a check stamps on it (the
        # security.txt note was 5.3). Here so stored findings read the same way.
        if self.cvss is not None and self.kind == "note" and self.cvss != NO_IMPACT:
            object.__setattr__(self, "cvss", NO_IMPACT)
        # The score agrees with this finding's own severity, not the class's default
        # branch (a Low "no exp" JWT carried the class's 9.8) — see detection/scoring.py.
        if self.cvss is not None:
            from .scoring import calibrated

            scored = calibrated(self.check_id, str(self.severity), self.cvss)
            if scored is not self.cvss:
                object.__setattr__(self, "cvss", scored)

    @property
    def kind(self) -> str:
        """``vulnerability``, ``hardening`` or ``note`` — see :mod:`detection.taxonomy`.
        Derived from the id and severity, so it needs no storage and every stored
        finding has one."""
        from .taxonomy import kind_for

        return kind_for(self.check_id, str(self.severity))

    @property
    def provenance(self) -> str:
        """``confirmed``, ``observed`` or ``inferred`` — see :mod:`detection.provenance`.
        Derived, like :attr:`kind`, so every stored finding has one."""
        from .provenance import provenance_for

        return provenance_for(self.check_id, kind=self.kind, title=self.title or "",
                              evidence=self.evidence)

    @property
    def observed_at(self) -> str:
        """``edge``, ``application`` or "" — where the evidence was observed: at a CDN
        in front of the application, or the application itself (see
        :mod:`detection.attribution`). Recorded in the evidence so it is stored with
        the finding."""
        return str((self.evidence or {}).get("observed_at") or "")

    @property
    def references(self) -> list[str]:
        """Curated links for the report: the CWE definition page, the OWASP category
        page, an NVD page per CVE in the evidence, then any URL the check attached
        under ``evidence["references"]``. De-duplicated, in that order."""
        from .references import references_for

        return references_for(self.cwe, self.owasp, self.evidence)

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
    def dedup_key(self) -> tuple[str, ...]:
        """Identity of the *vulnerability*, not of the evidence for it.

        Deliberately excludes ``transaction`` (and ``evidence``): triage state and
        retest results are persisted against :attr:`fingerprint`, which is derived
        from this tuple. Letting captured evidence into it would mint a new
        fingerprint every scan and orphan every verdict a user has recorded.

        ``subject`` is appended only when set. Without it, two distinct findings from
        one check at one URL (two components, two kinds of secret) shared a key and
        all but one were silently dropped; appending it unconditionally would have
        changed every fingerprint, including the ones that never collided.
        """
        key = (self.check_id, self.target_url, self.param or "", self.location or "")
        return (*key, self.subject) if self.subject else key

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
