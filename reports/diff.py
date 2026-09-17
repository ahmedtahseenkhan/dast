"""Differential (since-last-scan) findings.

Compares two scans of the same target and classifies findings by their stable
cross-scan :attr:`~detection.Finding.fingerprint`:

  * **new** — present now, never seen before,
  * **regressed** — present now, but previously marked *fixed* in triage, or absent
    from the baseline yet seen in an older scan (it came back),
  * **fixed** — present in the baseline, gone now (remediated or no longer reachable),
  * **unchanged** — present in both,
  * **severity_increased** — present in both, but the assessed severity went up.

"Regressed" exists because "new" is a lie for a vulnerability someone already
closed once: the reader's response to a regression (why did the fix not hold?) is
different from their response to a fresh finding, and a triage board that files it
as new loses that history.

This is the engine behind the "differential" report type and the foundation for
incremental scanning (only new findings need triage). Pure and I/O-free — the caller
loads each scan's findings (and, optionally, triage state) and hands them in.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html import escape

from detection import Finding, Severity

_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]
_RANK = {s: i for i, s in enumerate(_SEVERITY_ORDER)}

#: Triage statuses that mean "this was closed" — a finding carrying one that shows
#: up again has regressed.
FIXED_TRIAGE_STATUSES = frozenset({"fixed", "resolved", "remediated"})


def _by_severity(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (_RANK.get(f.severity, 9), -f.confidence))


@dataclass(frozen=True)
class SeverityChange:
    """A finding present in both scans whose severity rose."""

    finding: Finding
    previous_severity: Severity

    @property
    def severity(self) -> Severity:
        return self.finding.severity


@dataclass(frozen=True)
class ScanDiff:
    current_scan_id: str
    baseline_scan_id: str | None
    new: list[Finding]
    fixed: list[Finding]
    unchanged: list[Finding]
    regressed: list[Finding] = field(default_factory=list)
    severity_increased: list[SeverityChange] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        return {
            "new": len(self.new),
            "fixed": len(self.fixed),
            "unchanged": len(self.unchanged),
            "regressed": len(self.regressed),
            "severity_increased": len(self.severity_increased),
            "total_current": len(self.new) + len(self.unchanged) + len(self.regressed),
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
    previously_fixed: set[str] | None = None,
    baseline_triage: dict[str, dict] | None = None,
    known_fingerprints: set[str] | None = None,
) -> ScanDiff:
    """Classify ``current`` against ``baseline`` by fingerprint.

    With no baseline (``baseline_scan_id is None`` / empty baseline) every current
    finding is reported as ``new`` — the first scan establishes the reference —
    unless triage history says otherwise.

    ``previously_fixed``: fingerprints whose triage status is fixed. A current
    finding with one of these has **regressed**, whether or not the baseline scan
    happened to contain it.

    ``baseline_triage``: the triage map (``{fingerprint: {"status": ...}}``) as an
    alternative way to supply the same information; entries whose status is in
    :data:`FIXED_TRIAGE_STATUSES` count as previously fixed.

    ``known_fingerprints``: fingerprints seen in *any* earlier scan of this target.
    A current finding absent from the baseline but present here is **regressed**
    (it went away and came back) rather than new.
    """
    fixed_fps: set[str] = set(previously_fixed or ())
    for fp, entry in (baseline_triage or {}).items():
        if str((entry or {}).get("status", "")).lower() in FIXED_TRIAGE_STATUSES:
            fixed_fps.add(fp)
    known = known_fingerprints or set()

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

    new: list[Finding] = []
    regressed: list[Finding] = []
    unchanged: list[Finding] = []
    severity_increased: list[SeverityChange] = []
    for fp, f in current.items():
        if fp in fixed_fps:
            regressed.append(f)
        elif fp in base:
            unchanged.append(f)
            prev = base[fp].severity
            if _RANK.get(f.severity, 9) < _RANK.get(prev, 9):
                severity_increased.append(SeverityChange(finding=f, previous_severity=prev))
        elif fp in known:
            regressed.append(f)
        else:
            new.append(f)
    fixed = [f for fp, f in base.items() if fp not in current]

    return ScanDiff(
        current_scan_id=current_scan_id,
        baseline_scan_id=baseline_scan_id,
        new=_by_severity(new),
        fixed=_by_severity(fixed),
        unchanged=_by_severity(unchanged),
        regressed=_by_severity(regressed),
        severity_increased=sorted(
            severity_increased,
            key=lambda c: (_RANK.get(c.severity, 9), -c.finding.confidence),
        ),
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
        "regressed": [_finding_row(f) for f in diff.regressed],
        "fixed": [_finding_row(f) for f in diff.fixed],
        "unchanged": [_finding_row(f) for f in diff.unchanged],
        "severity_increased": [
            _finding_row(c.finding) | {"previous_severity": str(c.previous_severity)}
            for c in diff.severity_increased
        ],
    }


# ------------------------------------------------------------------ HTML fragment
_SEV_COLOR = {
    Severity.CRITICAL: "#d03b3b", Severity.HIGH: "#ec835a", Severity.MEDIUM: "#fab219",
    Severity.LOW: "#4f9dd6", Severity.INFO: "#898781",
}
_SEV_INK = {
    Severity.CRITICAL: "#ffffff", Severity.HIGH: "#1a1a19", Severity.MEDIUM: "#1a1a19",
    Severity.LOW: "#ffffff", Severity.INFO: "#ffffff",
}
_CATEGORY_COLOR = {
    "regressed": "#d03b3b",
    "new": "#ec835a",
    "severity_increased": "#fab219",
    "fixed": "#0ca30c",
    "unchanged": "#898781",
}


def _badge(sev: Severity) -> str:
    return (
        f'<span class="badge" style="background:{_SEV_COLOR.get(sev, "#898781")};'
        f'color:{_SEV_INK.get(sev, "#fff")}">{escape(str(sev))}</span>'
    )


def _row(f: Finding, *, link: bool, extra: str = "") -> str:
    title = escape(f.title)
    if link:
        title = f'<a href="#finding-{escape(f.fingerprint)}">{title}</a>'
    where = escape(f.target_url) + (f" · <code>{escape(f.param)}</code>" if f.param else "")
    return (
        f"<tr><td>{_badge(f.severity)}</td><td>{title}{extra}</td>"
        f'<td class="mono" style="word-break:break-all;font-size:12px">{where}</td></tr>'
    )


def _list(heading: str, key: str, rows: list[str]) -> str:
    if not rows:
        return ""
    color = _CATEGORY_COLOR[key]
    return (
        f'<div class="chart-head" style="margin-top:14px">'
        f'<span style="display:inline-block;width:10px;height:10px;border-radius:3px;'
        f'background:{color};margin-right:7px"></span>{escape(heading)} '
        f'<span class="muted" style="font-weight:400">({len(rows)})</span></div>'
        f'<table class="brk"><tr><th>Severity</th><th>Finding</th><th>Where</th></tr>'
        f'{"".join(rows)}</table>'
    )


def render_diff_html(diff: ScanDiff) -> str:
    """An HTML *fragment* (no document shell) summarising the diff.

    Findings still present link to ``#finding-<fingerprint>``, the anchor every card
    in the main report carries, so the panel doubles as a shortcut list. Fixed
    findings are gone from this report and get no link. Every value is escaped —
    titles and URLs are attacker-influenced like everything else in a finding.
    """
    s = diff.summary()
    if not diff.has_baseline:
        lead = (
            "No earlier scan of this target was available as a baseline, so every "
            "finding is reported as new; this scan becomes the reference for the next."
        )
    else:
        lead = (
            f"Compared with scan <code>{escape(diff.baseline_scan_id or '')}</code>: "
            f"<b>{s['regressed']}</b> regressed, <b>{s['new']}</b> new, "
            f"<b>{s['severity_increased']}</b> increased in severity, "
            f"<b>{s['fixed']}</b> fixed, <b>{s['unchanged']}</b> unchanged."
        )
    chips = "".join(
        f'<span class="chip" style="background:{_CATEGORY_COLOR[key]};color:#fff">'
        f"{s[key]} {escape(label)}</span> "
        for key, label in (
            ("regressed", "regressed"), ("new", "new"),
            ("severity_increased", "severity up"), ("fixed", "fixed"),
            ("unchanged", "unchanged"),
        )
    )
    sections = (
        _list("Regressed — closed before, present again", "regressed",
              [_row(f, link=True) for f in diff.regressed])
        + _list("New since baseline", "new", [_row(f, link=True) for f in diff.new])
        + _list(
            "Severity increased", "severity_increased",
            [
                _row(
                    c.finding, link=True,
                    extra=(
                        f' <span class="muted" style="font-size:12px">was '
                        f"{escape(str(c.previous_severity))}</span>"
                    ),
                )
                for c in diff.severity_increased
            ],
        )
        + _list("Fixed — in the baseline, not seen now", "fixed",
                [_row(f, link=False) for f in diff.fixed])
    )
    if not sections:
        sections = '<p class="none" style="margin-top:12px">No changes since the baseline.</p>'
    return (
        f'<div class="diff" data-baseline="{escape(diff.baseline_scan_id or "")}">'
        f'<p class="desc" style="margin:0 0 10px">{lead}</p>'
        f'<div style="display:flex;gap:8px;flex-wrap:wrap">{chips}</div>'
        f"{sections}</div>"
    )
