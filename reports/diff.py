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

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from html import escape

from detection import Finding, Severity
from detection.aggregation import normalize
from scanner.inputs import canonical_url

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


def _same_place(url: str) -> str:
    """Seeds typed with and without a trailing slash are the same target, and a
    finding recorded against each must not show up as "new" *and* "fixed" in one
    diff: the same canonical form the scan stores its seed in."""
    return canonical_url(url)


def diff_key(f: Finding) -> str:
    """What the diff matches findings on: the fingerprint's own fields, with the URL
    normalised. The fingerprint itself is left alone — triage verdicts hang off it."""
    check_id, url, param, location, *subject = f.dedup_key
    raw = "|".join((check_id, _same_place(url), param, location, *subject))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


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
    #: In the baseline, absent now, but the current scan stopped before it finished,
    #: tested less than the baseline, or never reached the finding's page or input —
    #: so their absence proves nothing. Never counted as fixed.
    not_retested: list[Finding] = field(default_factory=list)
    #: Why the current scan cannot call any baseline finding fixed (it tested less:
    #: passive only, a lighter profile, …). See reports/comparability.py.
    not_comparable: list[str] = field(default_factory=list)
    #: Where the current scan's coverage fell under half the baseline's.
    coverage_collapsed: list[str] = field(default_factory=list)
    #: The baseline is the latest earlier scan, which did not finish: no finished scan
    #: of the target existed. A finding missing from it may not have been reached.
    baseline_partial: bool = False

    def summary(self) -> dict[str, int]:
        return {
            "new": len(self.new),
            "fixed": len(self.fixed),
            "unchanged": len(self.unchanged),
            "regressed": len(self.regressed),
            "severity_increased": len(self.severity_increased),
            "not_retested": len(self.not_retested),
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
    current_complete: bool = True,
    retested: Callable[[Finding], bool] | None = None,
    not_comparable: list[str] | None = None,
    baseline_partial: bool = False,
    coverage_collapsed: list[str] | None = None,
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
    A current finding absent from a finished baseline but known from an older scan is
    **regressed** (it went away and came back) rather than new. Only a finished
    baseline says it went away: with none, or with one that stopped early
    (``baseline_partial``), its absence there may only mean the scan never reached it.
    A site's second scan reported "14 regressed" beside "no earlier scan to compare
    against": the first had stopped at its time limit, so it was not the baseline,
    and every finding the two shared counted as having come back.

    ``current_complete``: False when the current scan stopped early (time limit,
    page budget, a stop). A baseline finding it did not report then lands in
    ``not_retested`` instead of ``fixed`` — the scan may simply not have got to it.

    ``retested``: whether the current scan tested the place a baseline finding was at
    (:meth:`reports.comparability.Retest.reached`); a missing finding it did not reach
    is ``not_retested``. ``not_comparable``: reasons the current scan tested less than
    the baseline; any reason puts every missing finding in ``not_retested``.

    Findings are matched on :func:`diff_key` (the fingerprint's fields with the URL
    normalised), so ``https://host`` and ``https://host/`` are the same place.

    Both sides first go through :func:`detection.aggregation.normalize`. A baseline
    stored before host-level aggregation listed a site-wide header once per page; the
    current scan lists it once per host. Compared raw, every per-page instance would be
    "fixed" and the host-level one "new" although nothing changed. Normalising is
    idempotent, so scans already in the new shape are unaffected.
    """
    baseline_findings = normalize(baseline_findings)
    current_findings = normalize(current_findings)
    fixed_fps: set[str] = set(previously_fixed or ())
    for fp, entry in (baseline_triage or {}).items():
        if str((entry or {}).get("status", "")).lower() in FIXED_TRIAGE_STATUSES:
            fixed_fps.add(fp)
    # History says a finding came back only when a finished baseline lacked it.
    known = (known_fingerprints or set()) if baseline_scan_id and not baseline_partial else set()

    # Keep the highest-confidence instance per place on each side.
    def index(findings: list[Finding]) -> dict[str, Finding]:
        out: dict[str, Finding] = {}
        for f in findings:
            key = diff_key(f)
            existing = out.get(key)
            if existing is None or f.confidence > existing.confidence:
                out[key] = f
        return out

    base = index(baseline_findings)
    current = index(current_findings)
    # Triage and history are keyed by the real fingerprint; a baseline finding
    # spelled differently still carries the verdict for the same place.
    # A normalised baseline finding also answers for the per-page fingerprints it
    # replaced, which is where an older verdict was recorded.
    fixed_keys = {
        diff_key(f) for f in baseline_findings
        if f.fingerprint in fixed_fps or f.legacy_fingerprints & fixed_fps
    }

    new: list[Finding] = []
    regressed: list[Finding] = []
    unchanged: list[Finding] = []
    severity_increased: list[SeverityChange] = []
    for key, f in current.items():
        if f.fingerprint in fixed_fps or key in fixed_keys:
            regressed.append(f)
        elif key in base:
            unchanged.append(f)
            prev = base[key].severity
            if _RANK.get(f.severity, 9) < _RANK.get(prev, 9):
                severity_increased.append(SeverityChange(finding=f, previous_severity=prev))
        elif f.fingerprint in known:
            regressed.append(f)
        else:
            new.append(f)
    gone = [f for key, f in base.items() if key not in current]
    if not current_complete or not_comparable:
        fixed, not_retested = [], gone
    else:
        fixed = [f for f in gone if retested is None or retested(f)]
        not_retested = [f for f in gone if retested is not None and not retested(f)]

    return ScanDiff(
        baseline_partial=baseline_partial,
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
        not_retested=_by_severity(not_retested),
        not_comparable=list(not_comparable or []),
        coverage_collapsed=list(coverage_collapsed or []),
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
        "baseline_partial": diff.baseline_partial,
        "summary": diff.summary(),
        "new": [_finding_row(f) for f in diff.new],
        "regressed": [_finding_row(f) for f in diff.regressed],
        "fixed": [_finding_row(f) for f in diff.fixed],
        "not_retested": [_finding_row(f) for f in diff.not_retested],
        "not_comparable": list(diff.not_comparable),
        "coverage_collapsed": list(diff.coverage_collapsed),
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
    "not_retested": "#b4b2a9",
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
        partial = (
            " (the latest earlier scan; it did not finish, so a finding listed as new "
            "may only be one it never reached)" if diff.baseline_partial else ""
        )
        lead = (
            f"Compared with scan <code>{escape(diff.baseline_scan_id or '')}</code>"
            f"{partial}: "
            f"<b>{s['regressed']}</b> regressed, <b>{s['new']}</b> new, "
            f"<b>{s['severity_increased']}</b> increased in severity, "
            f"<b>{s['fixed']}</b> fixed, <b>{s['unchanged']}</b> unchanged."
        )
        if s["not_retested"]:
            lead += (
                f" <b>{s['not_retested']}</b> baseline finding(s) were not seen, but this "
                "scan stopped before finishing, so they are listed as not re-tested "
                "rather than fixed."
            )
    categories = [
        ("regressed", "regressed"), ("new", "new"),
        ("severity_increased", "severity up"), ("fixed", "fixed"),
        ("unchanged", "unchanged"),
    ]
    if s["not_retested"]:
        categories.append(("not_retested", "not re-tested"))
    chips = "".join(
        f'<span class="chip" style="background:{_CATEGORY_COLOR[key]};color:#fff">'
        f"{s[key]} {escape(label)}</span> "
        for key, label in categories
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
        + _list("Not re-tested — in the baseline; this scan stopped before it could "
                "confirm either way", "not_retested",
                [_row(f, link=False) for f in diff.not_retested])
    )
    if not sections:
        sections = '<p class="none" style="margin-top:12px">No changes since the baseline.</p>'
    return (
        f'<div class="diff" data-baseline="{escape(diff.baseline_scan_id or "")}">'
        f'<p class="desc" style="margin:0 0 10px">{lead}</p>'
        f'<div style="display:flex;gap:8px;flex-wrap:wrap">{chips}</div>'
        f"{sections}</div>"
    )


# ====================================================================================
# Attack-surface diff — the *reachable surface* of two scans, not their findings.
#
# The finding diff above answers "what changed in what we found". This answers "what
# changed in what we could reach": the set of endpoints and injectable inputs the
# crawler discovered. It is the reporting half of surface-fingerprint incremental
# scanning (re-test only the inputs that appeared or changed since last time) and it
# explains a finding diff — a wave of "new" findings on a route that only just became
# reachable reads very differently from new findings on a route that was always there.
#
# A surface *entry* is one injectable input point, identified by
# (method, url_template, param, location) — exactly the tuple that names where a
# payload goes. An endpoint the crawler reached but found no injectable input on is
# still an entry, with ``param``/``location`` left ``None``, so "the route exists" and
# "the route takes this parameter" are both representable.
#
# Inputs arrive as plain lists/dicts (typically one scan's crawl result / discovered
# ``InjectableInput`` rows converted to dicts), so this stays pure and testable with no
# scan, DB or scanner import. Accepted per-endpoint shapes, most to least specific:
#
#   {"url_template"|"url": str, "method": str,
#    "inputs"|"params": [ {"name": str, "location": str} | "name", ... ]}
#   {"url_template"|"url": str, "method": str, "param": str, "location": str}
#   {"url_template"|"url": str, "method": str}          # endpoint, no injectable input
#
# ``method`` defaults to ``GET`` and is upper-cased; a missing ``location`` is ``None``.


@dataclass(frozen=True)
class SurfaceEntry:
    """One point on the reachable attack surface.

    ``param``/``location`` are ``None`` for an endpoint reached with no injectable
    input discovered on it.
    """

    method: str
    url_template: str
    param: str | None = None
    location: str | None = None

    @property
    def key(self) -> tuple[str, str, str, str]:
        """Stable identity for set membership across scans."""
        return (self.method, self.url_template, self.param or "", self.location or "")

    @property
    def is_endpoint_only(self) -> bool:
        return self.param is None


@dataclass(frozen=True)
class SurfaceDiff:
    """Added / removed / unchanged surface entries between two scans."""

    added: list[SurfaceEntry] = field(default_factory=list)
    removed: list[SurfaceEntry] = field(default_factory=list)
    unchanged: list[SurfaceEntry] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        return {
            "added": len(self.added),
            "removed": len(self.removed),
            "unchanged": len(self.unchanged),
            "total_previous": len(self.removed) + len(self.unchanged),
            "total_current": len(self.added) + len(self.unchanged),
        }


def _normalize_surface(endpoints: list | None) -> dict[tuple, SurfaceEntry]:
    """Flatten an endpoint list (any accepted shape) into ``{key: SurfaceEntry}``.

    Deduplicates by :attr:`SurfaceEntry.key`; the first occurrence wins. An endpoint
    carrying injectable inputs contributes one entry per input (and no bare
    endpoint-only entry); an endpoint with none contributes a single endpoint-only
    entry.
    """
    out: dict[tuple, SurfaceEntry] = {}

    def add(entry: SurfaceEntry) -> None:
        out.setdefault(entry.key, entry)

    for ep in endpoints or ():
        if not isinstance(ep, dict):
            continue
        url = str(ep.get("url_template") or ep.get("url") or "")
        if not url:
            continue
        method = str(ep.get("method") or "GET").upper()
        raw_inputs = ep.get("inputs")
        if raw_inputs is None:
            raw_inputs = ep.get("params")
        # A flat single-input endpoint: {"param": ..., "location": ...}
        if raw_inputs is None and ep.get("param") is not None:
            raw_inputs = [{"name": ep.get("param"), "location": ep.get("location")}]

        if not raw_inputs:
            add(SurfaceEntry(method=method, url_template=url))
            continue
        for inp in raw_inputs:
            if isinstance(inp, dict):
                name = inp.get("name")
                loc = inp.get("location")
            else:
                name, loc = inp, None
            if name is None or name == "":
                add(SurfaceEntry(method=method, url_template=url))
            else:
                add(SurfaceEntry(
                    method=method, url_template=url,
                    param=str(name), location=str(loc) if loc is not None else None,
                ))
    return out


def _surface_sorted(entries: list[SurfaceEntry]) -> list[SurfaceEntry]:
    return sorted(
        entries,
        key=lambda e: (e.url_template, e.method, e.param or "", e.location or ""),
    )


def compute_surface_diff(
    previous_endpoints: list | None,
    current_endpoints: list | None,
) -> SurfaceDiff:
    """Compare the reachable surface of two scans.

    Pure and deterministic: takes the two crawl results as plain lists of endpoint
    dicts (see the module note for accepted shapes) and partitions the union of their
    surface entries into ``added`` (only in current), ``removed`` (only in previous)
    and ``unchanged`` (in both). Order is stable (URL template, then method, param,
    location).
    """
    prev = _normalize_surface(previous_endpoints)
    curr = _normalize_surface(current_endpoints)
    prev_keys = set(prev)
    curr_keys = set(curr)
    return SurfaceDiff(
        added=_surface_sorted([curr[k] for k in curr_keys - prev_keys]),
        removed=_surface_sorted([prev[k] for k in prev_keys - curr_keys]),
        unchanged=_surface_sorted([curr[k] for k in curr_keys & prev_keys]),
    )


def _surface_row(e: SurfaceEntry) -> dict:
    return {
        "method": e.method,
        "url_template": e.url_template,
        "param": e.param,
        "location": e.location,
    }


def to_surface_diff_json(diff: SurfaceDiff) -> dict:
    return {
        "summary": diff.summary(),
        "added": [_surface_row(e) for e in diff.added],
        "removed": [_surface_row(e) for e in diff.removed],
        "unchanged": [_surface_row(e) for e in diff.unchanged],
    }


# ------------------------------------------------------------ HTML fragment
_SURFACE_COLOR = {"added": "#ec835a", "removed": "#0ca30c", "unchanged": "#898781"}


def _surface_where(e: SurfaceEntry) -> str:
    where = (
        f'<span class="badge" style="background:#898781;color:#fff">{escape(e.method)}</span> '
        f'<code style="word-break:break-all">{escape(e.url_template)}</code>'
    )
    if e.param is not None:
        loc = f" ({escape(e.location)})" if e.location else ""
        where += f' · <code>{escape(e.param)}</code>{loc}'
    else:
        where += ' · <span class="muted" style="font-size:12px">endpoint</span>'
    return where


def _surface_list(heading: str, key: str, entries: list[SurfaceEntry]) -> str:
    if not entries:
        return ""
    color = _SURFACE_COLOR[key]
    rows = "".join(f"<tr><td>{_surface_where(e)}</td></tr>" for e in entries)
    return (
        f'<div class="chart-head" style="margin-top:14px">'
        f'<span style="display:inline-block;width:10px;height:10px;border-radius:3px;'
        f'background:{color};margin-right:7px"></span>{escape(heading)} '
        f'<span class="muted" style="font-weight:400">({len(entries)})</span></div>'
        f'<table class="brk"><tr><th>Endpoint / input</th></tr>{rows}</table>'
    )


def render_surface_diff_html(diff: SurfaceDiff) -> str:
    """An HTML *fragment* (no document shell) summarising the surface diff, in the
    same style as :func:`render_diff_html`. Every value is escaped — URL templates and
    parameter names are attacker-influenced like everything else the crawler sees."""
    s = diff.summary()
    lead = (
        f"Reachable surface vs. the previous scan: <b>{s['added']}</b> added, "
        f"<b>{s['removed']}</b> removed, <b>{s['unchanged']}</b> unchanged "
        f"(now {s['total_current']} entries, was {s['total_previous']})."
    )
    chips = "".join(
        f'<span class="chip" style="background:{_SURFACE_COLOR[key]};color:#fff">'
        f"{s[key]} {escape(label)}</span> "
        for key, label in (("added", "added"), ("removed", "removed"), ("unchanged", "unchanged"))
    )
    sections = (
        _surface_list("Added — reachable now, not before", "added", diff.added)
        + _surface_list("Removed — reachable before, not now", "removed", diff.removed)
        + _surface_list("Unchanged — reachable in both", "unchanged", diff.unchanged)
    )
    if not sections:
        sections = '<p class="none" style="margin-top:12px">No surface discovered.</p>'
    return (
        f'<div class="surface-diff">'
        f'<p class="desc" style="margin:0 0 10px">{lead}</p>'
        f'<div style="display:flex;gap:8px;flex-wrap:wrap">{chips}</div>'
        f"{sections}</div>"
    )
