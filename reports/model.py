"""Normalized report model — the single input every report format renders from.

Kept deliberately free of any API/DB types so the reporters depend only on the
Finding contract. The API layer assembles a :class:`ScanReport` from a scan record
and hands it to a renderer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from detection import Finding, Severity

_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]

# Rough CVSS-like numeric used by SARIF consumers (e.g. GitHub code scanning).
SECURITY_SEVERITY = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 3.0,
    Severity.INFO: 0.0,
}


@dataclass(frozen=True)
class ScanReport:
    scan_id: str
    target: str | None
    seed_url: str
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    generated_at: datetime
    findings: list[Finding]
    scope_rules: list[str] = field(default_factory=list)
    authorizations: list[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    tool_name: str = "DAST Scanner"
    tool_version: str = "0.1.0"

    def summary(self) -> dict[str, int]:
        counts = {str(s): 0 for s in _SEVERITY_ORDER}
        for f in self.findings:
            counts[str(f.severity)] = counts.get(str(f.severity), 0) + 1
        counts["total"] = len(self.findings)
        return counts

    def findings_sorted(self) -> list[Finding]:
        order = {s: i for i, s in enumerate(_SEVERITY_ORDER)}
        return sorted(
            self.findings,
            key=lambda f: (order.get(f.severity, 9), -f.confidence),
        )
