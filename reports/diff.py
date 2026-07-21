"""Differential (since-last-scan) findings.

Compares two scans of the same target and classifies findings by their stable
cross-scan :attr:`~detection.Finding.fingerprint`:

  * **new** — present now, absent in the baseline (a regression / freshly introduced),
  * **fixed** — present in the baseline, gone now (remediated or no longer reachable),
  * **unchanged** — present in both.

This is the engine behind the "differential" report type and the foundation for
incremental scanning (only new findings need triage). Pure and I/O-free — the caller
loads each scan's findings and hands them in.
"""

from __future__ import annotations

from dataclasses import dataclass

from detection import Finding, Severity

_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


def _by_severity(findings: list[Finding]) -> list[Finding]:
    order = {s: i for i, s in enumerate(_SEVERITY_ORDER)}
    return sorted(findings, key=lambda f: (order.get(f.severity, 9), -f.confidence))


@dataclass(frozen=True)
class ScanDiff:
    current_scan_id: str
    baseline_scan_id: str | None
    new: list[Finding]
    fixed: list[Finding]
    unchanged: list[Finding]

    def summary(self) -> dict[str, int]:
        return {
            "new": len(self.new),
            "fixed": len(self.fixed),
            "unchanged": len(self.unchanged),
            "total_current": len(self.new) + len(self.unchanged),
        }

    @property
    def has_baseline(self) -> bool:
        return self.baseline_scan_id is not None


def compute_diff(
    baseline_findings: list[Finding],
    current_findings: list[Finding],
    *,
    current_scan_id: str,
    baseline_scan_id: str | None,
) -> ScanDiff:
    """Classify ``current`` against ``baseline`` by fingerprint.

    With no baseline (``baseline_scan_id is None`` / empty baseline) every current
    finding is reported as ``new`` — the first scan establishes the reference.
    """
    # Keep the highest-confidence instance per fingerprint on each side.
    def index(findings: list[Finding]) -> dict[str, Finding]:
        out: dict[str, Finding] = {}
        for f in findings:
            existing = out.get(f.fingerprint)
            if existing is None or f.confidence > existing.confidence:
                out[f.fingerprint] = f
        return out

    base = index(baseline_findings)
    current = index(current_findings)

    new = [f for fp, f in current.items() if fp not in base]
    fixed = [f for fp, f in base.items() if fp not in current]
    unchanged = [f for fp, f in current.items() if fp in base]

    return ScanDiff(
        current_scan_id=current_scan_id,
        baseline_scan_id=baseline_scan_id,
        new=_by_severity(new),
        fixed=_by_severity(fixed),
        unchanged=_by_severity(unchanged),
    )


def _finding_row(f: Finding) -> dict:
    return {
        "check_id": f.check_id,
        "title": f.title,
        "severity": str(f.severity),
        "cwe": f.cwe,
        "target_url": f.target_url,
        "param": f.param,
        "fingerprint": f.fingerprint,
    }


def to_diff_json(diff: ScanDiff) -> dict:
    return {
        "current_scan_id": diff.current_scan_id,
        "baseline_scan_id": diff.baseline_scan_id,
        "has_baseline": diff.has_baseline,
        "summary": diff.summary(),
        "new": [_finding_row(f) for f in diff.new],
        "fixed": [_finding_row(f) for f in diff.fixed],
        "unchanged": [_finding_row(f) for f in diff.unchanged],
    }
