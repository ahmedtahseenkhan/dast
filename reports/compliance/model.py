"""Build a :class:`ComplianceReport` from a :class:`reports.ScanReport`.

The model is renderer-agnostic (HTML/PDF/CSV/JSON all consume it) and performs no
I/O. It answers one question per framework control: *did this scan observe a
finding that maps to this control?* — and, honestly, nothing more (see package
docstring on why a clean control is "no issues observed", not "compliant").

Coverage awareness
------------------
"No findings" only means something if the scan actually looked. A passive scan
cannot find SQL injection; an unauthenticated scan cannot find broken access
control behind the login. So each control declares the coverage it *requires*
(``mappings.Requirement``), the scan's coverage is read from its stats
(:class:`ScanCoverage`), and a clean control whose requirement was unmet is
reported as **not assessed** — with the specific coverage warning as the reason —
never as "no issues observed".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from detection import Finding, Severity
from detection.catalog import catalog_ids, cwes_for
from detection.provenance import needs_manual_check

from ..model import ScanReport
from .mappings import STANDARDS, Control, Requirement, Standard

_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class ControlStatus(StrEnum):
    #: One or more findings map to this control — an observed weakness.
    GAP = "gap"
    #: Every finding mapped to it was inferred, or not confirmed when replayed: a
    #: possible gap for a person to check, not evidence of one. Twenty inferred LDAP
    #: findings made "gaps" of a FastAPI app's injection controls, and all were
    #: false (detection/provenance.py, needs_manual_check).
    TO_CONFIRM = "to_confirm"
    #: The scan tested this control's concern and surfaced nothing.
    NO_ISSUES = "no_issues_observed"
    #: The scan could not test this control's concern (coverage requirement unmet),
    #: so its cleanliness is unknown — not evidence either way.
    NOT_ASSESSED = "not_assessed"


# Phrases in the scanner's coverage warnings that identify which requirement each
# one defeats. Matching on the warning text (rather than only on the stats flags)
# means the *reason* we render is the scanner's own sentence, not a paraphrase.
_WARNING_MARKERS: dict[Requirement, tuple[str, ...]] = {
    Requirement.ACTIVE: ("passive scan only", "no payloads were sent"),
    Requirement.AUTHENTICATED: (
        "no credentials were provided",
        "authenticated session was lost",
        "anything behind a login was not reached",
    ),
    Requirement.DYNAMIC: ("javascript rendering was off",),
}
_WAF_MARKER = "bot-challenge page"

_GENERIC_REASON: dict[Requirement, str] = {
    Requirement.ACTIVE: (
        "Active checks did not run in this scan, so this control's concern was not "
        "probed."
    ),
    Requirement.AUTHENTICATED: (
        "The scan was not authenticated, so this control's concern behind the login "
        "was not reached."
    ),
    Requirement.DYNAMIC: (
        "JavaScript rendering was off, so client-side behaviour this control covers "
        "was not observed."
    ),
}


_LIGHT_REASON = (
    "This was a light scan (recon, configuration and passive checks only), so this "
    "control's concern was not probed."
)


@dataclass(frozen=True)
class ScanCoverage:
    """What this scan was able to test — the input to the not-assessed verdicts.

    Flags are tri-state: ``True``/``False`` when the stats say so, ``None`` when the
    scan record carries no such flag (older records, campaign roll-ups). A ``None``
    flag is treated as met unless a coverage warning contradicts it, so a report
    with no coverage information at all keeps the pre-existing "no issues
    observed" behaviour rather than marking everything not assessed.
    """

    active: bool | None = None
    authenticated: bool | None = None
    dynamic: bool | None = None
    profile: str = ""
    #: The checks the scan's policy ran (catalog ids) and its name, when the scan
    #: recorded a policy narrower than the full catalog; None otherwise. A control
    #: none of whose checks ran was not assessed, whatever else the scan covered.
    policy_name: str = ""
    policy_checks: frozenset[str] | None = None
    warnings: tuple[str, ...] = ()
    #: Why the scan did not finish (failed, stopped, lost its session, never reached
    #: the target), or "" when it did. A control with no findings in such a scan was
    #: not assessed: nothing observed is not "no issues observed" (report-claims R18).
    incomplete: str = ""

    @classmethod
    def from_stats(
        cls, stats: dict[str, Any] | None, *, status: str | None = None
    ) -> ScanCoverage:
        """``status`` is the scan's; without it only the stats decide completeness."""
        from reports.completeness import scan_completeness

        stats = stats or {}

        def flag(key: str) -> bool | None:
            value = stats.get(key)
            return None if value is None else bool(value)

        policy = stats.get("policy") if isinstance(stats.get("policy"), dict) else {}
        narrowed = isinstance(policy.get("checks"), list) and not policy.get("full")
        return cls(
            active=flag("active"),
            authenticated=flag("authenticated"),
            dynamic=flag("dynamic"),
            profile=str(stats.get("profile") or ""),
            policy_name=str(policy.get("name") or "") if narrowed else "",
            policy_checks=frozenset(policy["checks"]) if narrowed else None,
            warnings=tuple(str(w) for w in (stats.get("coverage_warnings") or [])),
            incomplete=scan_completeness(status, stats).reason,
        )

    def reason_unmet(self, requirement: Requirement) -> str | None:
        """The reason ``requirement`` was not met in this scan, or None if it was.

        Prefers the scanner's own coverage warning; falls back to a generic sentence
        when only the stats flag says so. A WAF bot-challenge defeats every
        requirement — nothing after the interstitial tested the real application.
        """
        lowered = [(w, w.lower()) for w in self.warnings]
        for original, low in lowered:
            if _WAF_MARKER in low:
                return original
        for original, low in lowered:
            if any(marker in low for marker in _WARNING_MARKERS[requirement]):
                return original
        flag = {
            Requirement.ACTIVE: self.active,
            Requirement.AUTHENTICATED: self.authenticated,
            Requirement.DYNAMIC: self.dynamic,
        }[requirement]
        if flag is False:
            return _GENERIC_REASON[requirement]
        # A light scan leaves ``active`` on but runs only the cheap allowlist: the
        # injection sweeps an active control is about never ran (report-claims R18).
        if requirement is Requirement.ACTIVE and self.profile == "light":
            return _LIGHT_REASON
        return None

    def policy_unmet(self, cwes: frozenset[str]) -> tuple[list[str], list[str]]:
        """What the scan's policy did to a control mapping ``cwes``: reasons it was
        not assessed (no check for any of its CWEs ran) and caveats (checks for some
        of them did not). Only CWEs some check can report count; the rest no scan
        tests, policy or not."""
        if self.policy_checks is None:
            return [], []
        testable = cwes & cwes_for(catalog_ids())
        if not testable:
            return [], []
        ran = testable & cwes_for(self.policy_checks)
        name = self.policy_name or "this scan's policy"
        if not ran:
            return [f"The scan policy “{name}” left out every check that tests this "
                    "control, so it was not tested."], []
        left_out = sorted(testable - ran)
        if left_out:
            return [], [f"The scan policy “{name}” left out the checks for "
                        f"{', '.join(left_out)}."]
        return [], []

    def unmet(self, requirements: frozenset[Requirement]) -> list[str]:
        """Reasons for every unmet requirement, in a stable order, de-duplicated
        (one WAF warning defeats several requirements but reads once)."""
        reasons: dict[str, None] = {}
        for req in sorted(requirements, key=list(Requirement).index):
            reason = self.reason_unmet(req)
            if reason:
                reasons.setdefault(reason)
        return list(reasons)


@dataclass(frozen=True)
class ControlResult:
    control: Control
    findings: list[Finding] = field(default_factory=list)
    #: Why this control could not be assessed (empty when it could). Only
    #: consulted when there are no findings: a gap is a gap however partial the
    #: scan was.
    not_assessed_reasons: list[str] = field(default_factory=list)
    #: Coverage that would have widened the assessment but was absent; the control
    #: is still assessed on what *was* covered.
    coverage_caveats: list[str] = field(default_factory=list)

    @property
    def status(self) -> ControlStatus:
        if self.findings:
            if all(needs_manual_check(f) for f in self.findings):
                return ControlStatus.TO_CONFIRM
            return ControlStatus.GAP
        if self.not_assessed_reasons:
            return ControlStatus.NOT_ASSESSED
        return ControlStatus.NO_ISSUES

    @property
    def worst_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: _SEVERITY_RANK.get(f.severity, 0)).severity


@dataclass(frozen=True)
class StandardResult:
    standard: Standard
    controls: list[ControlResult]
    #: Findings whose CWE maps to no control in this framework — surfaced so
    #: coverage is never silently overstated.
    unmapped: list[Finding] = field(default_factory=list)

    @property
    def gaps(self) -> list[ControlResult]:
        return [c for c in self.controls if c.status is ControlStatus.GAP]

    @property
    def to_confirm(self) -> list[ControlResult]:
        return [c for c in self.controls if c.status is ControlStatus.TO_CONFIRM]

    @property
    def to_confirm_count(self) -> int:
        return len(self.to_confirm)

    @property
    def not_assessed(self) -> list[ControlResult]:
        return [c for c in self.controls if c.status is ControlStatus.NOT_ASSESSED]

    @property
    def gap_count(self) -> int:
        return len(self.gaps)

    @property
    def not_assessed_count(self) -> int:
        return len(self.not_assessed)

    @property
    def control_count(self) -> int:
        return len(self.controls)

    def summary(self) -> dict[str, int]:
        return {
            "controls": self.control_count,
            "gaps": self.gap_count,
            "to_confirm": self.to_confirm_count,
            # "Clean" means assessed and clean — never counts an unassessed control.
            "no_issues": (self.control_count - self.gap_count - self.to_confirm_count
                          - self.not_assessed_count),
            "not_assessed": self.not_assessed_count,
            "unmapped_findings": len(self.unmapped),
        }


@dataclass(frozen=True)
class ComplianceReport:
    scan: ScanReport
    standards: list[StandardResult]
    coverage: ScanCoverage = field(default_factory=ScanCoverage)

    def get(self, key: str) -> StandardResult | None:
        return next((s for s in self.standards if s.standard.key == key), None)


def _build_standard(
    standard: Standard, findings: list[Finding], coverage: ScanCoverage
) -> StandardResult:
    # Bucket findings by CWE once, then fan each into every control it touches.
    by_control: dict[str, list[Finding]] = {c.id: [] for c in standard.controls}
    mapped_cwes = standard.mapped_cwes
    unmapped: list[Finding] = []
    for f in findings:
        # A note (coverage, security.txt, a banner) is no evidence a control failed,
        # and is not "unmapped" either: it is simply not compliance evidence (R17).
        if f.kind == "note":
            continue
        controls = standard.control_for_cwe(f.cwe)
        if not controls:
            # Only genuinely-unmapped CWEs count; a CWE mapped to *some* control is
            # never "unmapped" even if this particular finding lands on one control.
            if f.cwe not in mapped_cwes:
                unmapped.append(f)
            continue
        for c in controls:
            by_control[c.id].append(f)

    stopped = [coverage.incomplete] if coverage.incomplete else []
    results = []
    for c in standard.controls:
        policy_reasons, policy_caveats = coverage.policy_unmet(c.cwes)
        results.append(ControlResult(
            control=c,
            findings=list(by_control[c.id]),
            not_assessed_reasons=stopped + coverage.unmet(c.requires) + policy_reasons,
            coverage_caveats=coverage.unmet(c.partial) + policy_caveats,
        ))
    return StandardResult(standard=standard, controls=results, unmapped=unmapped)


def build_compliance_report(
    scan: ScanReport,
    standard_keys: list[str] | None = None,
    *,
    coverage: ScanCoverage | None = None,
) -> ComplianceReport:
    """Fold ``scan``'s findings into control results for the requested frameworks.

    ``standard_keys`` defaults to every supported framework. Unknown keys raise so a
    typo in a ``--compliance`` flag fails loudly instead of silently emitting a
    partial report.

    ``coverage`` defaults to :meth:`ScanCoverage.from_stats` over ``scan.stats``
    (which is where the API and CLI already put ``coverage_warnings``, ``active``,
    ``authenticated``, ``dynamic`` and ``profile``); pass one explicitly to
    override.
    """
    keys = standard_keys if standard_keys is not None else list(STANDARDS.keys())
    unknown = [k for k in keys if k not in STANDARDS]
    if unknown:
        raise ValueError(
            f"Unknown compliance standard(s): {', '.join(unknown)}. "
            f"Supported: {', '.join(STANDARDS)}"
        )
    cov = (coverage if coverage is not None
           else ScanCoverage.from_stats(scan.stats, status=scan.status))
    findings = scan.findings_sorted()
    return ComplianceReport(
        scan=scan,
        standards=[_build_standard(STANDARDS[k], findings, cov) for k in keys],
        coverage=cov,
    )
