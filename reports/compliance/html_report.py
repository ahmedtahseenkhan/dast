"""Self-contained HTML compliance report — coverage meters and control detail.

Renders a :class:`ComplianceReport` into a single offline HTML file. Like the main
scan report, every dynamic value is HTML-escaped (findings carry live payloads) and
no external resources are referenced.

The report leads with an honesty banner: a DAST scan evidences *gaps*, a control
with no findings is "no issues observed", not proof of compliance, and a control the
scan could not test is "not assessed", not clean.

Each gap expands (``<details>``) to the findings behind it, each linking to the
matching card in the main HTML report by fingerprint (``#finding-<fingerprint>``);
``main_report_href`` lets a caller point those links at a separate file.
"""

from __future__ import annotations

from datetime import datetime
from html import escape

from detection import Finding, Severity
from reports.triage import LABELS as TRIAGE_LABELS

from .model import ComplianceReport, ControlResult, ControlStatus, StandardResult

# Status palette (validated): gap = critical, no-issues = good, not-assessed = muted;
# severity uses the same reserved status ramp as the scan report so the two read as
# one system.
_GAP = "#d03b3b"
_OK = "#0ca30c"
_NA = "#898781"
_SEV_COLOR = {
    Severity.CRITICAL: "#d03b3b", Severity.HIGH: "#ec835a", Severity.MEDIUM: "#fab219",
    Severity.LOW: "#0ca30c", Severity.INFO: "#898781",
}
_SEV_INK = {
    Severity.CRITICAL: "#ffffff", Severity.HIGH: "#1a1a19", Severity.MEDIUM: "#1a1a19",
    Severity.LOW: "#ffffff", Severity.INFO: "#ffffff",
}

_CSS = """
:root{
  --plane:#f4f5f3; --surface:#ffffff; --surface-2:#f4f4f2;
  --text-1:#0b0b0b; --text-2:#52514e; --muted:#898781;
  --line:rgba(11,11,11,.10); --line-2:rgba(11,11,11,.06); --track:#e9edf2;
  --banner-bg:#fff8e8; --banner-line:#f4d98a; --banner-ink:#5a4410;
}
@media (prefers-color-scheme: dark){
  :root{
    --plane:#0d0d0d; --surface:#1a1a19; --surface-2:#232320;
    --text-1:#ffffff; --text-2:#c3c2b7; --muted:#8f8e88;
    --line:rgba(255,255,255,.12); --line-2:rgba(255,255,255,.07); --track:#2c2c2a;
    --banner-bg:#2a2410; --banner-line:#544619; --banner-ink:#f0dca0;
  }
}
*{box-sizing:border-box;}
html{-webkit-print-color-adjust:exact; print-color-adjust:exact;}
body{margin:0; background:var(--plane); color:var(--text-1);
  font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;}
.wrap{max-width:1000px; margin:0 auto; padding:36px 22px 72px;}
h1{font-size:23px; margin:0 0 4px; letter-spacing:-.01em;}
h2{font-size:18px; margin:0; letter-spacing:-.01em;}
h2.sec{font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted);
  margin:0 0 14px; font-weight:600;}
.sub{color:var(--text-2); font-size:13px;}
code{background:var(--surface-2); padding:1px 6px; border-radius:5px; font-size:12.5px;
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}
.panel{background:var(--surface); border:1px solid var(--line); border-radius:14px;
  padding:20px 22px; margin:16px 0; box-shadow:0 1px 2px rgba(11,11,11,.04);}
.meta{display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px 26px;}
.meta div span{display:block; color:var(--muted); font-size:10.5px; text-transform:uppercase;
  letter-spacing:.05em; margin-bottom:2px;}
.meta div b{font-weight:600; font-size:13.5px; word-break:break-all;}
.banner{background:var(--banner-bg); border:1px solid var(--banner-line); color:var(--banner-ink);
  border-radius:11px; padding:13px 16px; font-size:13.5px; margin:16px 0; line-height:1.55;}

.exec-head{display:flex; align-items:flex-start; gap:16px; flex-wrap:wrap;}
.posture{border-radius:12px; padding:12px 16px; min-width:160px; color:#fff;}
.posture .p-lab{font-size:10.5px; text-transform:uppercase; letter-spacing:.06em; opacity:.9;}
.posture .p-val{font-size:22px; font-weight:700; line-height:1.15; margin-top:2px;}
.exec-narr{flex:1; min-width:280px; font-size:14px; color:var(--text-2); line-height:1.6;}
.exec-narr b{color:var(--text-1);}
.tiles{display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:12px;
  margin-top:18px;}
.tile{background:var(--surface-2); border:1px solid var(--line-2); border-radius:11px;
  padding:12px 14px;}
.tile .t-lab{font-size:10.5px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted);}
.tile .t-val{font-size:26px; font-weight:700; line-height:1.1; margin-top:3px;}

.std-head{display:flex; align-items:center; justify-content:space-between; gap:14px;
  flex-wrap:wrap; margin-bottom:4px;}
.ratio{font-size:13px; color:var(--text-2); font-weight:600; white-space:nowrap;}
.ratio b{color:var(--text-1);}
.cbar{display:flex; gap:2px; height:14px; border-radius:5px; overflow:hidden;
  margin:10px 0 12px; background:var(--track);}
.cseg{border-radius:2px;}
.chips{display:flex; gap:8px; flex-wrap:wrap; margin:2px 0 8px;}
.chip{border-radius:999px; padding:4px 12px; font-size:12px; font-weight:600;}
.chip.gap{background:rgba(208,59,59,.14); color:#b02b2b;}
.chip.ok{background:rgba(12,163,12,.14); color:#0a7d0a;}
.chip.neutral{background:var(--surface-2); color:var(--text-2);}
.chip.na{background:rgba(137,135,129,.18); color:var(--text-2);}
.scope{font-size:12.5px; color:var(--text-2); margin:4px 0 8px; padding:8px 12px;
  border-left:3px solid var(--line); background:var(--surface-2); border-radius:0 8px 8px 0;}
.reason{font-size:12.5px; color:var(--text-2); margin-top:4px; line-height:1.5;}
.caveat{font-size:12px; color:var(--muted); margin-top:4px; line-height:1.5;}
details.ev summary{cursor:pointer; font-weight:600; font-size:13px; list-style:none;}
details.ev summary::-webkit-details-marker{display:none;}
details.ev summary::before{content:"\\25B8 "; color:var(--muted);}
details.ev[open] summary::before{content:"\\25BE ";}
table.ev{width:100%; border-collapse:collapse; font-size:12.5px; margin-top:8px;}
table.ev th{text-align:left; color:var(--muted); font-weight:500; font-size:11px;
  text-transform:uppercase; padding:4px 6px; border-bottom:1px solid var(--line-2);}
table.ev td{padding:5px 6px; border-bottom:1px solid var(--line-2); vertical-align:top;
  word-break:break-all;}
table.ev tr:last-child td{border-bottom:0;}
table.ev a{color:inherit;}
@media print{details.ev summary{display:none;} details.ev > *{display:block;}}
.cov-list{margin:0; padding-left:18px; font-size:13px; color:var(--text-2);}

table.ctl{width:100%; border-collapse:collapse; font-size:13.5px; margin-top:12px;}
table.ctl th{text-align:left; color:var(--muted); font-weight:500; font-size:11.5px;
  text-transform:uppercase; letter-spacing:.04em; padding:6px 8px;
  border-bottom:1px solid var(--line-2);}
table.ctl td{padding:9px 8px; border-bottom:1px solid var(--line-2); vertical-align:top;}
table.ctl tr:last-child td{border-bottom:0;}
.stat{display:inline-block; border-radius:6px; padding:2px 9px; font-size:11px; font-weight:700;
  text-transform:uppercase; letter-spacing:.03em; white-space:nowrap;}
.stat.gap{background:#d03b3b; color:#fff;}
.stat.ok{background:#0ca30c; color:#fff;}
.stat.na{background:#898781; color:#fff;}
.badge{display:inline-block; border-radius:6px; padding:1px 8px; font-size:11px; font-weight:700;
  text-transform:uppercase; margin-left:6px;}
.findlist{margin:5px 0 0; padding-left:16px; color:var(--text-2); font-size:12.5px;}
.ctl-id{font-variant-numeric:tabular-nums; white-space:nowrap; font-weight:700;}
.foot{color:var(--muted); font-size:12px; margin-top:30px; text-align:center;}
.none{color:var(--muted); font-style:italic;}
.auth-th{text-align:left; color:var(--muted); font-weight:500; padding:5px 12px 5px 0;}
"""


def _iso(dt: datetime | None) -> str:
    return escape(dt.isoformat()) if dt is not None else "—"


def _finding_titles(titles: list[str], limit: int = 6) -> str:
    shown = titles[:limit]
    items = "".join(f"<li>{escape(t)}</li>" for t in shown)
    extra = f"<li>… and {len(titles) - limit} more</li>" if len(titles) > limit else ""
    return f"<ul class='findlist'>{items}{extra}</ul>"


def _coverage_bar(clean: int, gaps: int, not_assessed: int = 0, to_confirm: int = 0) -> str:
    segs = ""
    if clean:
        segs += f'<div class="cseg" style="flex:{clean}; background:{_OK}"></div>'
    if gaps:
        segs += f'<div class="cseg" style="flex:{gaps}; background:{_GAP}"></div>'
    if to_confirm:
        segs += (f'<div class="cseg" style="flex:{to_confirm}; background:{_GAP}; '
                 'opacity:.35"></div>')
    if not_assessed:
        segs += f'<div class="cseg" style="flex:{not_assessed}; background:{_NA}"></div>'
    return f'<div class="cbar">{segs}</div>'


def _sev_badge(sev: Severity | None) -> str:
    if sev is None:
        return ""
    return (
        f"<span class='badge' style='background:{_SEV_COLOR.get(sev, '#898781')};"
        f"color:{_SEV_INK.get(sev, '#fff')}'>{escape(str(sev))}</span>"
    )


def _finding_link(f: Finding, main_report_href: str) -> str:
    href = f"{main_report_href}#finding-{f.fingerprint}"
    return f'<a href="{escape(href, quote=True)}">{escape(f.title)}</a>'


def _evidence_details(cr: ControlResult, main_report_href: str) -> str:
    """The findings behind a gap, collapsed by default, each row linking into the
    main report's finding card. Every value is escaped — titles and URLs are
    attacker-influenced."""
    rows = "".join(
        f"<tr><td>{_sev_badge(f.severity)}</td>"
        f"<td>{_finding_link(f, main_report_href)}</td>"
        f"<td><code>{escape(f.target_url)}</code></td>"
        f"<td>{f.cvss_score if f.cvss is not None else '—'}</td></tr>"
        for f in cr.findings
    )
    return (
        '<details class="ev">'
        f"<summary>{len(cr.findings)} finding(s){_sev_badge(cr.worst_severity)}</summary>"
        '<table class="ev"><tr><th>Severity</th><th>Finding</th><th>URL</th><th>CVSS</th></tr>'
        f"{rows}</table></details>"
    )


def _control_row(cr: ControlResult, main_report_href: str) -> str:
    status = cr.status
    if status is ControlStatus.GAP:
        status_html = "<span class='stat gap'>Gap</span>"
        detail = _evidence_details(cr, main_report_href)
    elif status is ControlStatus.TO_CONFIRM:
        status_html = "<span class='stat na'>To confirm</span>"
        detail = ("<div class='reason'>Inferred findings only: check by hand before "
                  "counting this as a gap.</div>" + _evidence_details(cr, main_report_href))
    elif status is ControlStatus.NOT_ASSESSED:
        status_html = "<span class='stat na'>Not assessed</span>"
        reasons = "".join(
            f"<div class='reason'>{escape(r)}</div>" for r in cr.not_assessed_reasons
        )
        detail = f"<span class='none'>Not tested by this scan.</span>{reasons}"
    else:
        status_html = "<span class='stat ok'>No issues</span>"
        caveats = "".join(
            f"<div class='caveat'>Partially assessed: {escape(c)}</div>"
            for c in cr.coverage_caveats
        )
        detail = f"<span class='none'>—</span>{caveats}"
    return (
        f"<tr><td class='ctl-id'>{escape(cr.control.id)}</td>"
        f"<td>{escape(cr.control.title)}</td>"
        f"<td>{status_html}</td>"
        f"<td>{detail}</td></tr>"
    )


def _standard_section(sr: StandardResult, main_report_href: str = "") -> str:
    s = sr.summary()
    gap_cls = "gap" if s["gaps"] else "ok"
    chips = (
        f"<span class='chip {gap_cls}'>{s['gaps']} control gap(s)</span>"
        f"<span class='chip ok'>{s['no_issues']} no issues observed</span>"
    )
    if s["to_confirm"]:
        chips += f"<span class='chip na'>{s['to_confirm']} to confirm (inferred)</span>"
    if s["not_assessed"]:
        chips += f"<span class='chip na'>{s['not_assessed']} not assessed</span>"
    if s["unmapped_findings"]:
        chips += (
            f"<span class='chip neutral'>{s['unmapped_findings']} finding(s) "
            "outside this framework</span>"
        )

    rows = [_control_row(cr, main_report_href) for cr in sr.controls]

    unmapped_html = ""
    if sr.unmapped:
        titles = sorted({f.title for f in sr.unmapped})
        unmapped_html = (
            "<div class='sub' style='margin-top:12px'>Findings outside this framework's "
            f"mapped scope ({len(sr.unmapped)}):</div>{_finding_titles(titles, limit=20)}"
        )
    # "Clean" counts only assessed controls; an unassessed one is neither clean nor a gap.
    ratio = f"<b>{s['no_issues']}</b>/{s['controls']} controls clean"
    if s["to_confirm"]:
        ratio += f" · {s['to_confirm']} to confirm"
    if s["not_assessed"]:
        ratio += f" · {s['not_assessed']} not assessed"

    return f"""
  <div class="panel">
    <div class="std-head">
      <h2>{escape(sr.standard.name)}</h2>
      <span class="ratio">{ratio}</span>
    </div>
    {_coverage_bar(s['no_issues'], s['gaps'], s['not_assessed'], s['to_confirm'])}
    <div class="chips">{chips}</div>
    <div class="scope">{escape(sr.standard.scope_note)}</div>
    <div class="sub">{escape(sr.standard.note)}</div>
    <table class="ctl">
      <tr><th>Control</th><th>Requirement</th><th>Status</th><th>Observed findings</th></tr>
      {''.join(rows)}
    </table>
    {unmapped_html}
  </div>"""


def _posture(report: ComplianceReport) -> tuple[str, str]:
    total_gaps = sum(sr.gap_count for sr in report.standards)
    if total_gaps:
        return "Gaps found", _GAP
    if any(sr.to_confirm_count for sr in report.standards):
        return "Possible gaps to confirm", _NA
    # A scan that did not finish observed nothing about the rest: not "no gaps".
    return ("Scan incomplete", _NA) if report.coverage.incomplete else ("No gaps observed", _OK)


def _tiles(report: ComplianceReport) -> str:
    frameworks = len(report.standards)
    total_gaps = sum(sr.gap_count for sr in report.standards)
    total_clean = sum(sr.summary()["no_issues"] for sr in report.standards)
    total_na = sum(sr.not_assessed_count for sr in report.standards)
    tiles = [
        ("Frameworks", str(frameworks), None),
        ("Control gaps", str(total_gaps), _GAP if total_gaps else None),
        ("To confirm", str(sum(sr.to_confirm_count for sr in report.standards)), None),
        ("Controls clean", str(total_clean), None),
        ("Not assessed", str(total_na), _NA if total_na else None),
        ("Findings", str(report.scan.summary().get("total", 0)), None),
    ]
    cells = ""
    for lab, val, color in tiles:
        style = f' style="color:{color}"' if color else ""
        cells += (
            f'<div class="tile"><div class="t-lab">{escape(lab)}</div>'
            f'<div class="t-val"{style}>{escape(val)}</div></div>'
        )
    return f'<div class="tiles">{cells}</div>'


def _analysis(report: ComplianceReport) -> str:
    total_gaps = sum(sr.gap_count for sr in report.standards)
    total_na = sum(sr.not_assessed_count for sr in report.standards)
    frameworks = len(report.standards)
    scan = report.scan
    seed = escape(scan.target or scan.seed_url)
    na_note = (
        f" <b>{total_na}</b> control(s) could not be assessed by this scan's coverage "
        "and are marked “not assessed” rather than clean."
        if total_na else ""
    )
    closed = report.scan.triaged_out()
    triage_note = (
        f" {sum(closed.values())} finding(s) closed by triage ("
        + ", ".join(f"{n} {TRIAGE_LABELS[s]}" for s, n in sorted(closed.items()))
        + ") count against no control; the technical report lists them." if closed else ""
    )
    total_tc = sum(sr.to_confirm_count for sr in report.standards)
    triage_note += (
        f" <b>{total_tc}</b> control(s) have only inferred findings behind them and are "
        "marked “to confirm”, not counted as gaps: check those findings by hand first."
        if total_tc else ""
    )
    stopped = report.coverage.incomplete
    stopped_note = (
        f" <b>This scan did not complete.</b> {escape(stopped)} Controls without findings "
        "are therefore “not assessed”, not clean." if stopped else ""
    )
    if not total_gaps and stopped:
        return (
            f"This scan of <b>{seed}</b> <b>did not complete</b>, so it cannot show that "
            f"the {frameworks} framework(s) below are free of gaps. {escape(stopped)} "
            f"Every control without findings is marked “not assessed”.{triage_note}"
        )
    if not total_gaps:
        return (
            f"Across {frameworks} framework(s), this scan of <b>{seed}</b> observed "
            "<b>no control gaps</b>. That is not proof of compliance — it means nothing "
            f"the scan tests mapped to a failing control.{na_note}{triage_note}"
        )
    worst = max(report.standards, key=lambda sr: sr.gap_count)
    return (
        f"This scan of <b>{seed}</b> mapped its findings to {frameworks} framework(s) and "
        f"surfaced <b>{total_gaps}</b> control gap(s). <b>{escape(worst.standard.name)}</b> "
        f"has the most ({worst.gap_count}). Each gap below expands to the findings "
        "evidencing it; clean controls are marked “no issues observed”, not compliant."
        f"{stopped_note or na_note}{triage_note}"
    )


def _coverage_panel(report: ComplianceReport) -> str:
    """What the scan could and could not test — the basis for every "not assessed"."""
    cov = report.coverage
    flags = []
    for label, value in (
        ("Active checks", cov.active), ("Authenticated", cov.authenticated),
        ("JS rendering", cov.dynamic),
    ):
        if value is not None:
            flags.append(f"<div><span>{label}</span><b>{'yes' if value else 'no'}</b></div>")
    if cov.policy_name:
        flags.append(f"<div><span>Scan policy</span><b>{escape(cov.policy_name)}</b></div>")
    elif cov.profile:
        flags.append(f"<div><span>Profile</span><b>{escape(cov.profile)}</b></div>")
    if not flags and not cov.warnings:
        return ""
    warn_html = (
        "<ul class='cov-list' style='margin-top:12px'>"
        + "".join(f"<li>{escape(w)}</li>" for w in cov.warnings)
        + "</ul>"
        if cov.warnings else ""
    )
    return f"""
  <div class="panel">
    <h2 class="sec">Scan coverage</h2>
    <div class="meta">{''.join(flags)}</div>
    {warn_html}
  </div>"""


def render_compliance_html(report: ComplianceReport, *, main_report_href: str = "") -> str:
    """The compliance report as one self-contained HTML document.

    ``main_report_href`` — where the main scan report lives relative to this file
    (e.g. ``"report.html"``); finding links become ``<href>#finding-<fingerprint>``.
    Empty means same document, which is right when the two are concatenated or the
    compliance section is embedded.
    """
    scan = report.scan
    posture_word, posture_color = _posture(report)
    sections = "".join(
        _standard_section(sr, main_report_href) for sr in report.standards
    )

    auth_rows = "".join(
        f'<tr><th class="auth-th">{escape(str(a.get("target", "")))}</th>'
        f"<td>by {escape(str(a.get('authorized_by', '')))} · "
        f"{escape(str(a.get('authorized_at', '')))}</td></tr>"
        for a in scan.authorizations
    ) or '<tr><td class="none">none recorded</td></tr>'
    scope_html = "".join(f"<li><code>{escape(r)}</code></li>" for r in scan.scope_rules) or (
        '<li class="none">no scope rules</li>'
    )
    frameworks = ", ".join(sr.standard.name for sr in report.standards)
    prepared = (
        f" · prepared for <strong>{escape(scan.prepared_for)}</strong>"
        if scan.prepared_for else ""
    )
    if scan.org_name:
        footer_by = (
            f"Prepared by {escape(scan.org_name)} · generated with "
            f"{escape(scan.tool_name)} v{escape(scan.tool_version)}."
        )
    else:
        footer_by = f"Generated by {escape(scan.tool_name)} v{escape(scan.tool_version)}."

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Compliance report — {escape(scan.target or scan.seed_url)}</title>
<style>{_CSS}</style></head><body><div class="wrap">
  <h1>{escape(scan.brand_name)} — Compliance Report</h1>
  <div class="sub">Target <strong>{escape(scan.target or "—")}</strong> ·
    scan <code>{escape(scan.scan_id)}</code> · frameworks: {escape(frameworks)}{prepared}</div>

  <div class="banner"><strong>Scope of this report.</strong> Dynamic testing evidences
    <em>weaknesses</em> in technical web-surface controls. A control shown as “No issues”
    means this scan surfaced nothing mapping to it — it is not proof of compliance, which
    additionally requires process, configuration, and operating-effectiveness evidence.
    A control shown as “Not assessed” could not be tested by this scan's coverage and
    says nothing either way. Control mappings are advisory.
  </div>

  <div class="panel">
    <h2 class="sec">Compliance summary</h2>
    <div class="exec-head">
      <div class="posture" style="background:{posture_color}">
        <div class="p-lab">Posture</div>
        <div class="p-val">{escape(posture_word)}</div>
      </div>
      <div class="exec-narr">{_analysis(report)}</div>
    </div>
    {_tiles(report)}
  </div>
  {_coverage_panel(report)}

  {sections}

  <div class="panel">
    <h2 class="sec">Proof of testing — authorization &amp; scope (audit attestation)</h2>
    <p class="attest-when">{escape(scan.attestation_statement)}</p>
    <table style="width:100%; border-collapse:collapse">{auth_rows}</table>
    <ul style="margin:10px 0 0; padding-left:18px">{scope_html}</ul>
  </div>

  <div class="panel">
    <h2 class="sec">Scan metadata</h2>
    <div class="meta">
      <div><span>Seed URL</span><b>{escape(scan.seed_url)}</b></div>
      <div><span>Status</span><b>{escape(scan.status)}</b></div>
      <div><span>Started</span><b>{_iso(scan.started_at)}</b></div>
      <div><span>Finished</span><b>{_iso(scan.finished_at)}</b></div>
      <div><span>Generated</span><b>{_iso(scan.generated_at)}</b></div>
      <div><span>Total findings</span><b>{scan.summary().get('total', 0)}</b></div>
    </div>
  </div>

  <div class="foot">{footer_by}
    Advisory compliance mapping of technical web-surface controls — authorized security
    testing only.</div>
</div></body></html>"""
