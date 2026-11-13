"""Normalized report model — the single input every report format renders from.

Kept deliberately free of any API/DB types so the reporters depend only on the
Finding contract. The API layer assembles a :class:`ScanReport` from a scan record
and hands it to a renderer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from detection import Finding, Severity

from .completeness import Completeness, scan_completeness
from .diff import ScanDiff
from .triage import closed_status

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
    #: When ``scope_rules`` / ``authorizations`` were recorded: the scan's start (ISO).
    #: None means they were not recorded then (a scan from before attestations were
    #: kept), and are what was on file when the report was generated. Renderers say
    #: which, because a re-grant after the scan would otherwise read as its authority.
    attestation_recorded_at: str | None = None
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

    # ---- triage: one rule (reports/triage.py) for every count, gap and gate.
    def closed_status(self, f: Finding) -> str | None:
        """The triage verdict that takes ``f`` out of this report's counts
        (false_positive, accepted_risk, or fixed after this scan), or None if open."""
        return closed_status((self.triage or {}).get(f.fingerprint), self.started_at)

    @property
    def open_findings(self) -> list[Finding]:
        """What the report counts: every finding no verdict has closed."""
        return [f for f in self.findings if self.closed_status(f) is None]

    @property
    def closed_findings(self) -> list[tuple[Finding, str]]:
        """Findings triage has closed, with the verdict — listed, never counted."""
        out = []
        for f in self.findings_sorted(include_closed=True):
            status = self.closed_status(f)
            if status is not None:
                out.append((f, status))
        return out

    def triaged_out(self) -> dict[str, int]:
        """How many findings each closing verdict took out of the counts."""
        counts: dict[str, int] = {}
        for _, status in self.closed_findings:
            counts[status] = counts.get(status, 0) + 1
        return counts

    def summary(self) -> dict[str, int]:
        """Open findings by severity: what every total, posture and gate reads."""
        counts = {str(s): 0 for s in _SEVERITY_ORDER}
        open_findings = self.open_findings
        for f in open_findings:
            counts[str(f.severity)] = counts.get(str(f.severity), 0) + 1
        counts["total"] = len(open_findings)
        return counts

    def findings_sorted(self, *, include_closed: bool = False) -> list[Finding]:
        """Open findings, worst first. ``include_closed`` adds the ones triage closed,
        for the formats that carry them marked (JSON, SARIF, JUnit)."""
        order = {s: i for i, s in enumerate(_SEVERITY_ORDER)}
        pool = self.findings if include_closed else self.open_findings
        return sorted(
            pool,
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
    def completeness(self) -> Completeness:
        """Whether this scan finished testing what it set out to: an empty result from
        one that did not is not a clean result (report-claims R18, R34, R36)."""
        return scan_completeness(self.status, self.stats)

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

    @property
    def attestation_statement(self) -> str:
        """When the authorization and scope shown were recorded, in a sentence. Without
        it a reader cannot tell a grant that authorized the test from one made after
        it (report-claims R32)."""
        if self.attestation_recorded_at:
            try:
                when = datetime.fromisoformat(self.attestation_recorded_at)
                stamp = when.strftime("%Y-%m-%d %H:%M UTC")
            except ValueError:
                stamp = self.attestation_recorded_at
            return (f"Recorded when the scan started ({stamp}). Later changes to scope or "
                    "authorization do not alter it.")
        return ("Not recorded at scan time: this scan predates attestation records, so "
                "these are the authorization and scope rules on file when this report "
                "was generated, which may post-date the test.")
