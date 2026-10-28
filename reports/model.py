"""Normalized report model — the single input every report format renders from.

Kept deliberately free of any API/DB types so the reporters depend only on the
Finding contract. The API layer assembles a :class:`ScanReport` from a scan record
and hands it to a renderer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from detection import Finding, Severity

from .diff import ScanDiff

_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]

# LEGACY severity-band → CVSS-like number. Findings now carry real per-check CVSS
# v3.1 metrics (``Finding.cvss``, see detection/cvss.py) and every renderer uses
# those. This table survives for exactly one purpose: the SARIF ``security-severity``
# property must be a number, and a finding that is *unscored* (``cvss is None``)
# would otherwise be ranked 0.0 by GitHub code scanning — i.e. hidden. Do not use it
# for anything else, and do not read it as a score of the vulnerability.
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
    tool_name: str = "NovaScan"
    tool_version: str = "0.1.0"
    # --- white-label branding (all optional; renderers fall back to the tool name)
    #: The organisation issuing the report (e.g. the consultancy). Shown on the HTML
    #: cover/footer and the PDF footer in place of the tool name.
    org_name: str = ""
    #: ``http(s)`` or ``data:image`` URL of that organisation's logo, for the cover.
    org_logo_url: str = ""
    #: Overrides the cover title ("Application Security Assessment").
    report_title: str = ""
    #: The client the report was prepared for, shown on the cover.
    prepared_for: str = ""
    #: Triage state keyed by finding fingerprint, as the repository's triage map
    #: returns it (``status``, ``note``, optionally ``assignee``, ``first_seen``,
    #: ``last_seen``). Empty when the caller has no triage store.
    triage: dict[str, dict] = field(default_factory=dict)
    #: The since-last-scan diff, when the caller computed one. Renders as a "Since
    #: last scan" panel in the HTML report and a ``diff`` block in the JSON.
    diff: ScanDiff | None = None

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

    def detected_stack(self) -> list[dict]:
        """The technologies the scan detected (``scanner.stack.DetectedTech``
        dicts): from the result when the scan recorded them, else read off the
        stored proving responses."""
        from .fixes import stack_from_findings

        stored = (self.stats or {}).get("stack")
        return stored if isinstance(stored, list) else stack_from_findings(self.findings)

    @property
    def brand_name(self) -> str:
        """Who the report is issued by: the white-label org, else the tool."""
        return self.org_name or self.tool_name

    @property
    def title(self) -> str:
        return self.report_title or "Application Security Assessment"

    def branding(self) -> dict[str, str]:
        return {
            "org_name": self.org_name,
            "org_logo_url": self.org_logo_url,
            "report_title": self.report_title,
            "prepared_for": self.prepared_for,
        }
