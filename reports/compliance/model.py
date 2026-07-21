"""Build a :class:`ComplianceReport` from a :class:`reports.ScanReport`.

The model is renderer-agnostic (HTML/PDF/JSON all consume it) and performs no I/O.
It answers one question per framework control: *did this scan observe a finding that
maps to this control?* — and, honestly, nothing more (see package docstring on why a
clean control is "no issues observed", not "compliant").
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from detection import Finding, Severity

from ..model import ScanReport
from .mappings import STANDARDS, Control, Standard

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
    #: The scan tested this control's concern and surfaced nothing.
    NO_ISSUES = "no_issues_observed"


@dataclass(frozen=True)
class ControlResult:
    control: Control
    findings: list[Finding] = field(default_factory=list)

    @property
    def status(self) -> ControlStatus:
        return ControlStatus.GAP if self.findings else ControlStatus.NO_ISSUES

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
    def gap_count(self) -> int:
        return len(self.gaps)

    @property
    def control_count(self) -> int:
        return len(self.controls)

    def summary(self) -> dict[str, int]:
        return {
            "controls": self.control_count,
            "gaps": self.gap_count,
            "no_issues": self.control_count - self.gap_count,
            "unmapped_findings": len(self.unmapped),
        }


@dataclass(frozen=True)
class ComplianceReport:
    scan: ScanReport
    standards: list[StandardResult]

    def get(self, key: str) -> StandardResult | None:
        return next((s for s in self.standards if s.standard.key == key), None)


def _build_standard(standard: Standard, findings: list[Finding]) -> StandardResult:
    # Bucket findings by CWE once, then fan each into every control it touches.
    by_control: dict[str, list[Finding]] = {c.id: [] for c in standard.controls}
    mapped_cwes = standard.mapped_cwes
    unmapped: list[Finding] = []
    for f in findings:
        controls = standard.control_for_cwe(f.cwe)
        if not controls:
            # Only genuinely-unmapped CWEs count; a CWE mapped to *some* control is
            # never "unmapped" even if this particular finding lands on one control.
            if f.cwe not in mapped_cwes:
                unmapped.append(f)
            continue
        for c in controls:
            by_control[c.id].append(f)

    results = [
        ControlResult(control=c, findings=list(by_control[c.id])) for c in standard.controls
    ]
    return StandardResult(standard=standard, controls=results, unmapped=unmapped)


def build_compliance_report(
    scan: ScanReport, standard_keys: list[str] | None = None
) -> ComplianceReport:
    """Fold ``scan``'s findings into control results for the requested frameworks.

    ``standard_keys`` defaults to every supported framework. Unknown keys raise so a
    typo in a ``--compliance`` flag fails loudly instead of silently emitting a
    partial report.
    """
    keys = standard_keys if standard_keys is not None else list(STANDARDS.keys())
    unknown = [k for k in keys if k not in STANDARDS]
    if unknown:
        raise ValueError(
            f"Unknown compliance standard(s): {', '.join(unknown)}. "
            f"Supported: {', '.join(STANDARDS)}"
        )
    findings = scan.findings_sorted()
    return ComplianceReport(
        scan=scan,
        standards=[_build_standard(STANDARDS[k], findings) for k in keys],
    )
