"""Self-contained HTML report — charts, analysis, and a print-ready layout.

SECURITY: findings carry live attack payloads (``"><svg onload=...>``, SQL, etc.).
Every dynamic value is HTML-escaped before it enters the document — a security
report that rendered its own payloads unescaped would be trivially self-XSS. There
are no external resources; the CSS/JS/charts are inlined (charts are plain HTML/CSS
+ inline SVG, no libraries) so the file opens offline anywhere and prints to PDF.

Visual design follows a professional pentest-report layout: an executive summary
with a risk gauge + severity donut, distribution breakdowns (type / CWE / OWASP /
STRIDE), a compliance pass/fail panel, then per-finding cards carrying the
classification table (CWE, OWASP, STRIDE, MITRE ATT&CK, CVSS), reproduction steps,
HTTP evidence, and remediation.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime
from html import escape
from urllib.parse import urlsplit

from detection import Finding, Severity, Stride
from detection.attribution import EDGE
from detection.provenance import CONFIRMED, INFERRED, OBSERVED, needs_manual_check

from .completeness import input_counts
from .diff import render_diff_html
from .fixes import fixes_for
from .mitre import techniques_for
from .model import ScanReport
from .references import cve_ids, cve_url, cwe_url, finding_references, owasp_url
from .reproduction import (
    curl_command,
    inference_basis,
    is_out_of_band,
    reproduction_notes,
)
from .triage import LABELS as TRIAGE_LABELS

_CRIT, _HIGH, _MED, _LOW, _INFO = (
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO
)
_SEV_SEQ = (_CRIT, _HIGH, _MED, _LOW, _INFO)

# Severity = status (good/warning/serious/critical), the reserved status palette.
_SEV_COLOR = {
    _CRIT: "#d03b3b",   # status: critical
    _HIGH: "#ec835a",   # status: serious
    _MED: "#fab219",    # status: warning
    _LOW: "#4f9dd6",    # status: low (informational-actionable, distinct blue)
    _INFO: "#898781",   # muted (informational)
}
_SEV_BADGE_INK = {_CRIT: "#ffffff", _HIGH: "#1a1a19", _MED: "#1a1a19",
                  _LOW: "#ffffff", _INFO: "#ffffff"}

# CVSS is no longer derived from the severity band. A table keyed on severity gave
# every finding of a given band an identical score *and vector*, so an SSRF and a
# stored XSS were metrically indistinguishable. Scores now come from per-check
# metrics — see detection/cvss.py.

# MITRE ATT&CK® techniques: an explicit table per finding id, see reports/mitre.py.

_CSS = """
:root{
  --plane:#f4f5f3; --surface:#ffffff; --surface-2:#f4f4f2;
  --text-1:#0b0b0b; --text-2:#52514e; --muted:#898781;
  --line:rgba(11,11,11,.10); --line-2:rgba(11,11,11,.06);
  --series:#2a78d6; --track:#e9edf2;
  --rem-bg:#eafaf0; --rem-line:#b7e6c6; --rem-ink:#0b3d1f;
  --brand-1:#1b2a6b; --brand-2:#3b3f8f;
}
@media (prefers-color-scheme: dark){
  :root{
    --plane:#0d0d0d; --surface:#1a1a19; --surface-2:#232320;
    --text-1:#ffffff; --text-2:#c3c2b7; --muted:#8f8e88;
    --line:rgba(255,255,255,.12); --line-2:rgba(255,255,255,.07);
    --series:#3987e5; --track:#2c2c2a;
    --rem-bg:#122a1c; --rem-line:#1f5236; --rem-ink:#b7e6c6;
    --brand-1:#151f4d; --brand-2:#272b64;
  }
}
*{box-sizing:border-box;}
html{-webkit-print-color-adjust:exact; print-color-adjust:exact;}
body{margin:0; background:var(--plane); color:var(--text-1);
  font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;}
.wrap{max-width:1000px; margin:0 auto; padding:0 22px 72px;}
a{color:var(--series);}
h1{font-size:23px; margin:0 0 4px; letter-spacing:-.01em;}
h2.sec{font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted);
  margin:0 0 14px; font-weight:600;}
.sub{color:var(--text-2); font-size:13px;}
.muted{color:var(--muted);}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}
code{background:var(--surface-2); padding:1px 6px; border-radius:5px; font-size:12.5px;
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}
.panel{background:var(--surface); border:1px solid var(--line); border-radius:14px;
  padding:20px 22px; margin:16px 0; box-shadow:0 1px 2px rgba(11,11,11,.04);}
.meta{display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px 26px;}
.meta div span{display:block; color:var(--muted); font-size:10.5px; text-transform:uppercase;
  letter-spacing:.05em; margin-bottom:2px;}
.meta div b{font-weight:600; font-size:13.5px; word-break:break-all;}

/* Cover banner */
.cover{background:linear-gradient(135deg,var(--brand-1),var(--brand-2)); color:#fff;
  border-radius:0 0 18px 18px; padding:34px 30px 30px; margin:0 -22px 6px;}
.cover .tag{display:inline-block; background:rgba(255,255,255,.14);
  border:1px solid rgba(255,255,255,.25); border-radius:999px; font-size:10.5px;
  letter-spacing:.08em; text-transform:uppercase; padding:4px 11px; font-weight:600;}
.cover h1{color:#fff; font-size:27px; margin:14px 0 6px;}
.cover .c-sub{color:rgba(255,255,255,.85); font-size:13px;}
.cover .c-meta{margin-top:16px; display:flex; flex-wrap:wrap; gap:8px 26px; font-size:12.5px;
  color:rgba(255,255,255,.9);}
.cover .c-meta b{color:#fff;}
.cover .c-brand{display:flex; align-items:center; gap:14px; flex-wrap:wrap;}
.cover .c-logo{max-height:44px; max-width:180px; background:#fff; border-radius:8px;
  padding:4px 8px;}
.cover .c-org{font-size:13px; letter-spacing:.04em; text-transform:uppercase;
  color:rgba(255,255,255,.85); font-weight:600;}

/* Partial-results banner */
.partial{background:#fff8e8; border:1px solid #f4d98a; color:#5a4410; border-radius:11px;
  padding:13px 16px; font-size:13.5px; margin:16px 0; line-height:1.55;}
.partial b{color:#3d2e08;}
@media (prefers-color-scheme: dark){
  .partial{background:#2a2410; border-color:#544619; color:#f0dca0;}
  .partial b{color:#fff;}
}
.refs{margin:6px 0 0; padding-left:18px; font-size:12.5px;}
.refs li{margin:2px 0; word-break:break-all;}

/* Executive summary */
.exec-head{display:flex; align-items:flex-start; gap:16px; flex-wrap:wrap;}
.posture{border-radius:12px; padding:12px 16px; min-width:150px; color:#fff;}
.posture .p-lab{font-size:10.5px; text-transform:uppercase; letter-spacing:.06em; opacity:.9;}
.posture .p-val{font-size:24px; font-weight:700; line-height:1.15; margin-top:2px;}
.exec-narr{flex:1; min-width:280px; font-size:14px; color:var(--text-2); line-height:1.6;}
.exec-narr b{color:var(--text-1);}

/* KPI stat tiles */
.tiles{display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:12px;
  margin-top:18px;}
.tile{background:var(--surface-2); border:1px solid var(--line-2); border-radius:11px;
  padding:12px 14px;}
.tile .t-lab{font-size:10.5px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted);}
.tile .t-val{font-size:26px; font-weight:700; line-height:1.1; margin-top:3px;}

/* Risk gauge + donut */
.riskgrid{display:grid; grid-template-columns:1.1fr .9fr; gap:22px; align-items:center;}
@media (max-width:760px){ .riskgrid{grid-template-columns:1fr;} }
.kpis{display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px;}
.kpi{flex:1; min-width:74px; text-align:center; background:var(--surface-2);
  border:1px solid var(--line-2); border-radius:11px; padding:10px 6px;}
.kpi .k-val{font-size:26px; font-weight:800; line-height:1;}
.kpi .k-lab{font-size:11px; color:var(--muted); margin-top:3px; text-transform:uppercase;
  letter-spacing:.04em;}
.meter{height:12px; border-radius:7px; position:relative; margin:8px 2px 6px;
  background:linear-gradient(90deg,#4f9dd6 0%,#fab219 40%,#ec835a 70%,#d03b3b 100%);}
.meter .mark{position:absolute; top:-5px; width:4px; height:22px; border-radius:3px;
  background:var(--text-1); box-shadow:0 0 0 2px var(--surface);}
.risk-word{text-align:center; font-size:13px; color:var(--text-2); margin-top:8px;}
.risk-word b{color:var(--text-1);}
.donut-wrap{display:flex; flex-direction:column; align-items:center; gap:8px;}
.donut-legend{display:flex; flex-wrap:wrap; justify-content:center; gap:6px 14px;}
.dl{display:inline-flex; align-items:center; gap:6px; font-size:12px; color:var(--text-2);}
.dl .d-dot{width:10px; height:10px; border-radius:3px;}

/* Distribution strip + legend */
.strip{display:flex; gap:2px; height:22px; border-radius:6px; overflow:hidden; margin:4px 0 14px;}
.strip .seg{border-radius:3px;}
.strip.empty{background:var(--track);}
.legend{display:flex; flex-wrap:wrap; gap:8px 20px;}
.lg-item{display:inline-flex; align-items:center; gap:7px; font-size:13px;}
.lg-dot{width:11px; height:11px; border-radius:3px; flex:none;}
.lg-lab{color:var(--text-2);}
.lg-val{color:var(--text-1); font-weight:700; font-variant-numeric:tabular-nums;}

/* Horizontal bar charts */
.hbars{display:flex; flex-direction:column; gap:9px;}
.hbar-row{display:grid; grid-template-columns:minmax(84px,42%) 1fr 32px;
  align-items:center; gap:10px;}
.hbar-lab{font-size:12.5px; color:var(--text-2); white-space:nowrap; overflow:hidden;
  text-overflow:ellipsis;}
.hbar-track{height:10px; background:var(--track); border-radius:5px;}
.hbar-fill{height:100%; background:var(--series); border-radius:5px; min-width:4px;}
.hbar-val{font-size:12.5px; font-weight:600; color:var(--text-1); text-align:right;
  font-variant-numeric:tabular-nums;}
.hbar-more{font-size:12px; color:var(--muted); margin-top:2px;}
.chart-head{margin-bottom:12px; font-weight:600; color:var(--text-1); font-size:13px;}
.auth-th{text-align:left; color:var(--muted); font-weight:500; padding:5px 12px 5px 0;}
.grid3{display:grid; grid-template-columns:1fr 1fr 1fr; gap:20px;}
@media (max-width:820px){ .grid3{grid-template-columns:1fr;} }

/* Compliance */
.comp{display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px;}
.comp-item{border:1px solid var(--line); border-radius:11px; padding:14px 16px;
  background:var(--surface-2);}
.comp-item .c-name{font-weight:700; font-size:14px;}
.comp-item .c-stat{margin-top:6px; font-size:12.5px; font-weight:700; display:inline-flex;
  align-items:center; gap:6px;}
.c-pass{color:#0ca30c;} .c-fail{color:#d03b3b;}
.comp-fails{margin:14px 0 0; font-size:12.5px; color:var(--text-2);}
.comp-fails li{margin:3px 0;}

/* Section heads for risk-grouped findings */
.rsec{display:flex; align-items:center; gap:10px; margin:26px 0 4px; font-size:15px;
  font-weight:700;}
.rsec .rs-bar{width:5px; height:18px; border-radius:3px;}
.rsec .rs-n{color:var(--muted); font-weight:600;}

/* Filters */
.filters{display:flex; flex-wrap:wrap; gap:12px 18px; align-items:center;}
.filters label{font-size:13px; display:inline-flex; align-items:center; gap:6px;
  cursor:pointer; user-select:none;}
.filters select{font:inherit; padding:6px 9px; border:1px solid var(--line); border-radius:9px;
  background:var(--surface); color:var(--text-1);}
.count{color:var(--muted); font-size:13px; margin-left:auto;}

/* Finding cards */
.finding{background:var(--surface); border:1px solid var(--line); border-left-width:4px;
  border-radius:12px; padding:16px 18px; margin:12px 0; box-shadow:0 1px 2px rgba(11,11,11,.04);}
.finding.hidden{display:none;}
.finding h3{margin:0 0 12px; font-size:16px; display:flex; align-items:center; gap:9px;
  flex-wrap:wrap;}
.finding h3 .vid{color:var(--muted); font-size:12.5px; font-weight:600;}
.badge{display:inline-block; border-radius:6px; padding:3px 9px; font-size:11px; font-weight:700;
  text-transform:uppercase; letter-spacing:.03em;}
.chip{display:inline-block; font-size:11px; font-weight:700; padding:2px 9px; border-radius:999px;
  background:var(--surface-2); color:var(--text-2);}
.ok{color:#0ca30c; font-weight:600; font-size:12px;}
.sec-h{font-size:11px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted);
  font-weight:700; margin:14px 0 6px;}
/* Classification meta-table */
.mtab{width:100%; border-collapse:collapse; font-size:13px; border:1px solid var(--line-2);
  border-radius:8px; overflow:hidden;}
.mtab th{text-align:left; width:210px; color:var(--text-2); font-weight:600; vertical-align:top;
  background:var(--surface-2); padding:7px 12px; border-bottom:1px solid var(--line-2);}
.mtab td{padding:7px 12px; border-bottom:1px solid var(--line-2); vertical-align:top;}
.mtab tr:last-child th, .mtab tr:last-child td{border-bottom:0;}
.mitre span{display:inline-block; margin:1px 0;}
.desc{font-size:13.5px; color:var(--text-2); line-height:1.6;}
.kv table{width:100%; border-collapse:collapse;}
.kv th{text-align:left; width:170px; color:var(--muted); font-weight:500; vertical-align:top;
  padding:5px 12px 5px 0; font-size:12.5px;}
.kv td{padding:5px 0; font-size:13.5px;}
pre{background:#12151c; color:#e6e8ee; border-radius:9px; padding:11px 13px; margin:6px 0 0;
  overflow-x:auto; font-size:12.5px; white-space:pre-wrap; word-break:break-all;
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}
pre .hl{color:#ffd166; font-weight:700;}
.copybtn{float:right; font:inherit; font-size:10px; text-transform:uppercase;
  letter-spacing:.04em; font-weight:700; color:var(--text-2); background:var(--surface-2);
  border:1px solid var(--line-2); border-radius:6px; padding:2px 9px; cursor:pointer;}
.copybtn:hover{color:var(--text);}
.repro-notes{margin:8px 0 0; padding-left:18px; font-size:12px; color:var(--muted);
  line-height:1.55;}
.repro-notes li{margin:2px 0;}
@media print{.copybtn{display:none;}}
.rem{background:var(--rem-bg); border:1px solid var(--rem-line); border-radius:9px;
  padding:11px 13px; font-size:13.5px; margin-top:12px; color:var(--rem-ink);}
.fix{margin-top:10px;}
.fix-h{font-size:12.5px; color:var(--text-2);}
.fix-h b{color:var(--text-1);}
.fix-why{color:var(--muted); font-size:11.5px;}
.fix-note{font-size:12px; color:var(--text-2); margin-top:5px; line-height:1.5;}
.brk{width:100%; border-collapse:collapse; font-size:13px;}
.brk th{text-align:left; color:var(--muted); font-weight:500; font-size:12px; padding:5px 6px;
  border-bottom:1px solid var(--line-2);}
.brk td{padding:6px; border-bottom:1px solid var(--line-2); vertical-align:middle;}
.brk tr:last-child td{border-bottom:0;}
.none{color:var(--muted); font-style:italic;}
.foot{color:var(--muted); font-size:12px; margin-top:30px; text-align:center;}
"""


def _fmt_dt(dt: datetime | None) -> str:
    """Human-readable UTC timestamp for the report, e.g. '2026-08-03 14:12 UTC'.
    Drops microseconds and the numeric offset, which read as clutter to a reader.
    The full machine-readable ISO form is kept in the JSON/SARIF outputs."""
    if dt is None:
        return "—"
    if dt.tzinfo is not None:
        dt = dt.astimezone(UTC)
    return dt.strftime("%Y-%m-%d %H:%M UTC")


def _iso(dt: datetime | None) -> str:
    return escape(_fmt_dt(dt)) if dt is not None else "—"


def _fmt_dt_str(value: str) -> str:
    """Same formatting for a timestamp that reaches us as an ISO string (e.g. an
    audit record's authorized_at). Falls back to the raw value if it won't parse."""
    if not value:
        return "—"
    try:
        return _fmt_dt(datetime.fromisoformat(value))
    except ValueError:
        return value


def _evidence_value(value: object) -> str:
    if isinstance(value, (dict, list)):
        return escape(json.dumps(value, indent=2, ensure_ascii=False))
    return escape(str(value))


_OWASP_ORDER = [f"A{n:02d}" for n in range(1, 11)]


def _header_label(entry: str) -> str:
    name = entry.split(":")[0].split(" /")[0].strip()
    return f"No {name} header"


def _expand(f: Finding) -> list[tuple[str, str]]:
    if f.check_id == "security-headers":
        subs = [_header_label(h) for h in f.evidence.get("missing", [])]
    elif f.check_id == "phpinfo-disclosure":
        subs = ["PHP information disclosure", *f.evidence.get("insecure_settings", [])]
    else:
        subs = [f.title]
    return [(s, f.owasp) for s in (subs or [f.title])]


def _by_type(findings: list[Finding]) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    for f in findings:
        for label, _ in _expand(f):
            counts[label] = counts.get(label, 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))


def _by_owasp(findings: list[Finding]) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    # A note is no Top 10 risk: it is listed, never charted as a failed category (R14).
    for f in (f for f in findings if f.kind != "note"):
        for _, owasp in _expand(f):
            key = owasp or "Category not determined"
            counts[key] = counts.get(key, 0) + 1

    def sort_key(item: tuple[str, int]) -> tuple[int, str]:
        code = item[0][:3]
        idx = _OWASP_ORDER.index(code) if code in _OWASP_ORDER else len(_OWASP_ORDER)
        return (idx, item[0])

    return sorted(counts.items(), key=sort_key)


def _by_cwe(findings: list[Finding]) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    titles: dict[str, list[str]] = {}
    for f in findings:
        key = f.cwe or "CWE (unclassified)"
        counts[key] = counts.get(key, 0) + 1
        titles.setdefault(key, []).append(f.title or "")
    return sorted(
        ((f"{k} · {_cwe_label(ts)}", n) for k, n in counts.items() for ts in [titles[k]]),
        key=lambda kv: (-kv[1], kv[0].lower()),
    )


def _cwe_label(titles: list[str]) -> str:
    """A label for a CWE group. One title is used as-is; several (six missing-header
    findings under CWE-693) take their shared lead text so the group is not named
    after whichever finding happened to come first ("…: Content-Security-Policy")."""
    unique = list(dict.fromkeys(titles))
    if len(unique) == 1:
        return unique[0]
    lead = unique[0].split(":", 1)[0].strip()
    if lead and all(t.split(":", 1)[0].strip() == lead for t in unique):
        return f"{lead} ({len(unique)} types)"
    return f"{len(unique)} types"


def _stride_labels(f: Finding) -> str:
    """The finding's STRIDE categories as an escaped, comma-joined string."""
    cats = f.stride
    if not cats:
        return "Not determined"
    return escape(", ".join(s.label for s in cats))


def _by_stride(findings: list[Finding]) -> list[tuple[str, int]]:
    """Distribution across STRIDE categories, in canonical S-T-R-I-D-E order.

    A finding maps to one or more categories and is counted under each — the columns
    describe threat coverage, so they intentionally sum to more than the finding count.
    """
    counts: dict[Stride, int] = {}
    undetermined = 0
    for f in findings:
        cats = f.stride
        if not cats:
            undetermined += 1
            continue
        for s in cats:
            counts[s] = counts.get(s, 0) + 1
    order = {s: i for i, s in enumerate(Stride)}
    rows = sorted(counts.items(), key=lambda kv: order[kv[0]])
    out = [(s.label, n) for s, n in rows]
    if undetermined:
        out.append(("Not determined", undetermined))
    return out


def _type_options(findings: list[Finding]) -> str:
    seen: dict[str, str] = {}
    for f in findings:
        seen.setdefault(f.check_id, f.title)
    opts = ['<option value="">All types</option>']
    for check_id, title in sorted(seen.items(), key=lambda kv: kv[1].lower()):
        opts.append(f'<option value="{escape(check_id)}">{escape(title)}</option>')
    return "".join(opts)


def _mitre(f: Finding) -> list[tuple[str, str]]:
    return techniques_for(f.check_id, f.kind)


# ---------------------------------------------------------------- chart helpers
def _hbar_chart(pairs: list[tuple[str, int]], *, max_rows: int = 10) -> str:
    if not pairs:
        return '<p class="none">Nothing to report.</p>'
    shown = pairs[:max_rows]
    mx = max(n for _, n in shown) or 1
    rows = []
    for label, n in shown:
        pct = max(3, round(n / mx * 100))
        rows.append(
            f'<div class="hbar-row" title="{escape(label)}: {n}">'
            f'<div class="hbar-lab">{escape(label)}</div>'
            f'<div class="hbar-track"><div class="hbar-fill" style="width:{pct}%"></div></div>'
            f'<div class="hbar-val">{n}</div></div>'
        )
    more = (
        f'<div class="hbar-more">+{len(pairs) - max_rows} more categories</div>'
        if len(pairs) > max_rows else ""
    )
    return f'<div class="hbars">{"".join(rows)}{more}</div>'


def _severity_strip(summary: dict[str, int]) -> tuple[str, str]:
    total = sum(summary.get(str(s), 0) for s in _SEV_SEQ)
    segs, legend = [], []
    for sev in _SEV_SEQ:
        n = summary.get(str(sev), 0)
        color = _SEV_COLOR[sev]
        if n:
            segs.append(
                f'<div class="seg" style="flex:{n}; background:{color}" '
                f'title="{escape(str(sev).capitalize())}: {n}"></div>'
            )
        legend.append(
            f'<span class="lg-item"><span class="lg-dot" style="background:{color}"></span>'
            f'<span class="lg-lab">{escape(str(sev).capitalize())}</span>'
            f'<span class="lg-val">{n}</span></span>'
        )
    strip = (
        f'<div class="strip">{"".join(segs)}</div>' if total
        else '<div class="strip empty"></div>'
    )
    return strip, f'<div class="legend">{"".join(legend)}</div>'


def _donut_svg(summary: dict[str, int]) -> str:
    """Severity-proportion donut as inline SVG (stroke-dasharray arcs, no library)."""
    total = sum(summary.get(str(s), 0) for s in _SEV_SEQ)
    r, cx = 54.0, 70.0
    circ = 2 * math.pi * r
    arcs, legend = [], []
    offset = 0.0
    for sev in _SEV_SEQ:
        n = summary.get(str(sev), 0)
        if not n:
            continue
        seg = n / total * circ
        arcs.append(
            f'<circle cx="{cx}" cy="{cx}" r="{r}" fill="none" stroke="{_SEV_COLOR[sev]}" '
            f'stroke-width="20" stroke-dasharray="{seg:.2f} {circ - seg:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}"/>'
        )
        offset += seg
        legend.append(
            f'<span class="dl"><span class="d-dot" style="background:{_SEV_COLOR[sev]}"></span>'
            f'{escape(str(sev).capitalize())} {round(n / total * 100)}%</span>'
        )
    if not arcs:
        return '<p class="none">No findings to chart.</p>'
    return f"""
      <svg viewBox="0 0 140 140" width="150" height="150" role="img"
        aria-label="Severity distribution">
        <circle cx="70" cy="70" r="54" fill="none" stroke="var(--track)" stroke-width="20"/>
        <g transform="rotate(-90 70 70)">{"".join(arcs)}</g>
        <text x="70" y="66" text-anchor="middle" font-size="26" font-weight="800"
          fill="var(--text-1)">{total}</text>
        <text x="70" y="84" text-anchor="middle" font-size="11" fill="var(--muted)">findings</text>
      </svg>
      <div class="donut-legend">{"".join(legend)}</div>"""


def _risk_gauge(summary: dict[str, int], posture_word: str, posture_note: str = "") -> str:
    kpis = "".join(
        f'<div class="kpi"><div class="k-val" style="color:{_SEV_COLOR[s]}">'
        f'{summary.get(str(s), 0)}</div>'
        f'<div class="k-lab">{escape(str(s).capitalize())}</div></div>'
        for s in _SEV_SEQ
    )
    pos = {"Critical": 95, "High": 74, "Elevated": 50, "Low": 22, "Clean": 4}.get(posture_word)
    # "Incomplete" is not a point between Clean and Critical: no mark at all.
    mark = (f'<div class="mark" style="left:calc({pos}% - 2px)"></div>'
            if pos is not None else "")
    return f"""
      <div>
        <div class="kpis">{kpis}</div>
        <div class="meter">{mark}</div>
        <div class="risk-word">Aggregated risk posture: <b>{escape(posture_word)}</b>{
            f" (+ {escape(posture_note)})" if posture_note else ""}</div>
      </div>"""


_POSTURE_SEVERITY = {"Critical": 0, "High": 1, "Elevated": 2, "Low": 3}


def _risk_posture(findings: list[Finding], complete: bool = True) -> tuple[str, str, str]:
    """The posture word and colour from the settled findings, and a note naming the
    inferred ones that would rate higher ("20 high to confirm"), or "".

    An inferred finding needs a person to look before it means anything, so it does
    not set the posture: twenty inferred LDAP findings made a FastAPI app "High",
    and all were false (detection/provenance.py, needs_manual_check)."""
    settled = Counter(str(f.severity) for f in findings if not needs_manual_check(f))
    word, color = _posture_of(settled, complete)
    unsettled = Counter(str(f.severity) for f in findings if needs_manual_check(f))
    rank = _POSTURE_SEVERITY.get(word, 9)
    worse = [s for i, s in enumerate((_CRIT, _HIGH, _MED, _LOW))
             if i < rank and unsettled.get(str(s))]
    note = f"{unsettled[str(worse[0])]} {worse[0]} to confirm" if worse else ""
    return word, color, note


def _posture_of(summary: Mapping[str, int], complete: bool) -> tuple[str, str]:
    if summary.get("critical", 0):
        return "Critical", _SEV_COLOR[_CRIT]
    if summary.get("high", 0):
        return "High", _SEV_COLOR[_HIGH]
    if summary.get("medium", 0):
        return "Elevated", _SEV_COLOR[_MED]
    # INFO findings are notes (detection/taxonomy.py): listed, but no risk to rate.
    if summary.get("low", 0):
        return "Low", _SEV_COLOR[_LOW]
    # Nothing found by a scan that did not finish is not a clean result.
    return ("Clean", "#0ca30c") if complete else ("Incomplete", "#8a8a94")


def _stat_tiles(summary: dict[str, int], report: ScanReport, findings: list[Finding]) -> str:
    total = summary.get("total", 0)
    # Confirmed or observed directly; the rest were inferred and need a manual check.
    # "Verified" counted a reproduced signal, which an inferred difference also is.
    settled = sum(1 for f in findings if not needs_manual_check(f))
    stats = report.stats or {}
    tiles: list[tuple[str, str, str | None]] = [
        ("Total findings", str(total), None),
        ("Critical", str(summary.get("critical", 0)),
         _SEV_COLOR[_CRIT] if summary.get("critical") else None),
        ("High", str(summary.get("high", 0)),
         _SEV_COLOR[_HIGH] if summary.get("high") else None),
        ("Confirmed or observed", f"{settled} of {total}" if total else "—", None),
    ]
    closed = len(report.closed_findings)
    if closed:
        tiles.append(("Closed by triage", str(closed), None))
    if stats.get("pages_crawled") is not None:
        tiles.append(("Pages tested", str(stats["pages_crawled"]), None))
    counts = input_counts(stats)
    if counts is not None:
        tested, of = counts
        tiles.append(("Inputs tested", f"{tested} of {of}" if tested != of else str(of), None))

    def _tile(lab: str, val: str, color: str | None) -> str:
        style = f' style="color:{color}"' if color else ""
        return (f'<div class="tile"><div class="t-lab">{escape(lab)}</div>'
                f'<div class="t-val"{style}>{escape(val)}</div></div>')

    return f'<div class="tiles">{"".join(_tile(*t) for t in tiles)}</div>'


def _compliance(summary: dict[str, int], findings: list[Finding], complete: bool = True) -> str:
    """PCI DSS / GDPR / OWASP ASVS posture, derived from the findings.

    A DAST can evidence a weakness; it cannot prove a control is met. So a framework
    with no relevant findings reads "no issues observed", never "passed" — the same
    rule the compliance report states in its disclaimer."""
    del summary  # the gaps are read off the findings, settled ones apart
    # A gap is claimed from settled findings only. One that rests on inferred findings
    # alone reads "to confirm": twenty inferred LDAP findings put PCI DSS and GDPR "Gaps
    # found" on a FastAPI app's report, and all were false.
    settled = [f for f in findings if not needs_manual_check(f)]
    unsettled = [f for f in findings if needs_manual_check(f)]

    def gaps(group: list[Finding]) -> dict[str, bool]:
        sev = Counter(str(f.severity) for f in group)
        has_real = any(sev.get(str(s), 0) for s in (_CRIT, _HIGH, _MED))
        has_high = bool(sev.get("critical") or sev.get("high"))
        # A note (the coverage note, security.txt, robots.txt) is no evidence of a gap.
        exposes_data = any(
            f.cwe in {"CWE-200", "CWE-311", "CWE-312", "CWE-89", "CWE-284", "CWE-285"}
            for f in group if f.kind != "note"
        )
        return {"PCI DSS 4.0": has_real, "GDPR": has_high or exposes_data,
                "OWASP ASVS L1": has_real}

    found, inferred = gaps(settled), gaps(unsettled)
    items = [
        ("PCI DSS 4.0", "Req. 6.2.4 — protect against common attacks"),
        ("GDPR", "Art. 5(1)(f), 32 — integrity & confidentiality"),
        ("OWASP ASVS L1", "Verification requirements"),
    ]

    def verdict(name: str) -> tuple[str, str]:
        if found[name]:
            return "c-fail", "✖ Gaps found"
        if inferred[name]:
            return "", "To confirm (inferred findings only)"
        # A scan that did not finish observed nothing about the rest of the target.
        if complete:
            return "c-pass", "No issues observed"
        return "", "Not assessed (scan incomplete)"

    cards = "".join(
        f'<div class="comp-item"><div class="c-name">{escape(name)}</div>'
        f'<div class="c-stat {verdict(name)[0]}">{verdict(name)[1]}</div>'
        f'<div class="muted" style="font-size:11.5px;margin-top:4px">{escape(note)}</div></div>'
        for name, note in items
    )

    def areas(group: list[Finding], heading: str) -> str:
        rows = "".join(f"<li>{escape(lbl)} — {n} finding(s)</li>"
                       for lbl, n in _by_owasp(group) if lbl != "Category not determined")
        return (f'<div class="comp-fails"><b>{heading}:</b>'
                f'<ul style="margin:6px 0 0;padding-left:18px">{rows}</ul></div>') if rows else ""

    return (f'<div class="comp">{cards}</div>{areas(settled, "Failed control areas")}'
            f'{areas(unsettled, "Control areas to confirm (inferred findings)")}')


def _network_panel(report: ScanReport) -> str:
    """Network service inventory from a port scan — the estate view a client report
    is expected to carry alongside the application findings."""
    scans = (report.stats or {}).get("network_scans") or []
    if not scans:
        return ""
    blocks = []
    for scan in scans:
        ports = scan.get("open_ports") or []
        if not ports:
            continue
        cells = []
        for p in ports:
            software = " ".join(
                x for x in (str(p.get("product") or ""), str(p.get("version") or "")) if x
            )
            note = (
                '<b style="color:#d03b3b">sensitive</b>' if p.get("sensitive") else "—"
            )
            cells.append(
                "<tr><td><code>"
                + escape(str(p.get("port")))
                + "/"
                + escape(str(p.get("protocol", "tcp")))
                + "</code></td><td>"
                + escape(str(p.get("service") or "—"))
                + "</td><td>"
                + escape(software or "—")
                + "</td><td>"
                + note
                + "</td></tr>"
            )
        rows = "".join(cells)
        blocks.append(
            f'<div class="chart-head" style="margin-top:14px">'
            f'{escape(str(scan.get("host", "")))} '
            f'<span class="muted" style="font-weight:400">({len(ports)} open · '
            f'{escape(str(scan.get("backend", "")))})</span></div>'
            f'<table class="brk"><tr><th>Port</th><th>Service</th><th>Software</th>'
            f"<th>Note</th></tr>{rows}</table>"
        )
    if not blocks:
        return ""
    return f"""
  <div class="panel">
    <h2 class="sec">Network service inventory</h2>
    {"".join(blocks)}
  </div>"""


def _coverage_panel(report: ScanReport) -> str:
    """State what this scan could NOT cover. A clean report that silently skipped a
    whole check class is indistinguishable from one that ran it — say so explicitly."""
    warnings = (report.stats or {}).get("coverage_warnings") or []
    if not warnings:
        return ""
    items = "".join(f"<li>{escape(str(w))}</li>" for w in warnings)
    return f"""
  <div class="panel">
    <h2 class="sec">Coverage limitations</h2>
    <p class="muted" style="margin-top:0; font-size:13px">These checks did not run for
      this scan. Findings below reflect only what was tested.</p>
    <ul style="margin:0; padding-left:18px; font-size:13.5px; color:var(--text-2)">
      {items}
    </ul>
  </div>"""


def _related_hosts_panel(report: ScanReport) -> str:
    """The target domain's other hosts, which this scan did not test.

    A report states where the scan stopped, not only what it found: in a client
    engagement (2026-11-28) another vendor's critical finding on a subdomain read as a
    contradiction of a report that never said the host was out of scope. Listing a
    host here tests nothing on it (api/related_hosts.py)."""
    related = (report.stats or {}).get("related_hosts") or {}
    hosts = related.get("hosts") or []
    root = str(related.get("root") or "")
    lookup = str(related.get("lookup") or "")
    if not hosts and not root:
        return ""  # an IP or localhost target with no linked hosts: nothing to say
    tested = escape(report.target or report.seed_url)
    if lookup == "off":
        how = ("The public certificate-log lookup is switched off for this deployment, so "
               "only hosts the scanned pages link to are listed.")
    elif lookup.startswith(("failed", "partial")):
        how = (f"The public certificate logs could not be fully read ({escape(lookup)}), so "
               "this list may be incomplete.")
    else:
        how = ("Found in links on the scanned pages, public certificate logs and DNS; only "
               "hosts that resolve today are listed.")
    if not hosts:
        return f"""
  <div class="panel">
    <h2 class="sec">Other hosts of {escape(root)}</h2>
    <p class="desc" style="margin:0">No other live host of <b>{escape(root)}</b> was found.
      {how}</p>
  </div>"""
    rows = "".join(
        f"<tr><td class='mono'>{escape(h.get('host', ''))}</td>"
        f"<td>{escape(', '.join(h.get('sources') or []))}</td>"
        f"<td class='mono' style='font-size:12px'>"
        f"{escape(', '.join((h.get('addresses') or [])[:3]))}</td></tr>"
        for h in hosts)
    more = int(related.get("more") or 0)
    more_html = (f"<p class='muted' style='font-size:12px;margin:8px 0 0'>…and {more} more "
                 "not listed.</p>" if more else "")
    domain = escape(root) if root else "this site"
    return f"""
  <div class="panel">
    <h2 class="sec">Other hosts of {domain} — not tested</h2>
    <p class="desc" style="margin:0 0 12px">This scan tested <b>{tested}</b> only. The
      hosts below belong to the same domain but were outside its scope, so
      <b>nothing on them was tested</b>: this report says nothing about their security,
      and a finding reported elsewhere for one of them does not contradict it. To assess
      one, scan it as its own target with authorization for it. {how}</p>
    <table class="brk"><tr><th>Host</th><th>How it was found</th><th>Addresses</th></tr>
      {rows}</table>{more_html}
  </div>"""


def _analysis(report: ScanReport, findings: list[Finding], summary: dict[str, int]) -> str:
    total = summary.get("total", 0)
    seed = escape(report.target or report.seed_url)
    done = report.completeness
    if not total and not done.complete:
        return (f"The scan of <b>{seed}</b> <b>did not complete</b>. {escape(done.reason)} "
                "It reported no findings, which is not evidence that there are none: only "
                "that nothing was observed in what it reached.")
    if not total:
        return (f"The scan of <b>{seed}</b> completed with <b>no verified vulnerabilities</b> "
                "in the tested surface. Configuration hygiene and coverage are still worth "
                "reviewing, but nothing exploitable was confirmed.")
    parts = [f"The scan of <b>{seed}</b> surfaced <b>{total}</b> finding(s)."]
    kinds = Counter(f.kind for f in findings)
    kind_bits = [
        f"{n} {label}" for n, label in (
            (kinds["vulnerability"], "vulnerability" if kinds["vulnerability"] == 1
             else "vulnerabilities"),
            (kinds["hardening"], "hardening item(s)"),
            (kinds["note"], "informational note(s), which carry no risk rating"),
        ) if n
    ]
    parts.append("Of these: " + ", ".join(kind_bits) + ".")
    if not done.complete:
        parts.append(f"It <b>did not complete</b>: {escape(done.reason)} The findings below "
                     "are what it reached, not the whole picture.")
    sev_bits = [f"{summary[str(s)]} {str(s)}" for s in _SEV_SEQ if summary.get(str(s), 0)]
    if sev_bits:
        parts.append("By severity: " + ", ".join(sev_bits) + ".")
    serious = [f for f in findings if str(f.severity) in ("critical", "high")]
    prio = sum(1 for f in serious if not needs_manual_check(f))
    unsure = len(serious) - prio
    if prio:
        parts.append(f"<b>{prio}</b> confirmed or observed {'is' if prio == 1 else 'are'} "
                     "high-severity or above — remediate these first.")
    if unsure:
        parts.append(f"<b>{unsure}</b> high-severity or above {'was' if unsure == 1 else 'were'}"
                     " inferred and need a manual check before anyone acts on "
                     f"{'it' if unsure == 1 else 'them'}.")
    # _by_owasp is in A01..A10 order (for the chart); "dominant" means the most findings.
    owasp = [kv for kv in _by_owasp(findings) if kv[0] != "Category not determined"]
    if owasp:
        top = max(owasp, key=lambda kv: kv[1])  # max keeps the first on a tie
        parts.append(f"The dominant category is <b>{escape(top[0])}</b> ({top[1]}).")
    by = Counter(f.provenance for f in findings)
    check = sum(1 for f in findings if needs_manual_check(f))
    confirmed = by[CONFIRMED] - sum(1 for f in findings
                                    if f.provenance == CONFIRMED and needs_manual_check(f))
    observed = by[OBSERVED]
    settled = confirmed + observed
    if settled:
        kinds = _join_and([f"{n} {label}" for n, label in (
            (confirmed, "confirmed by the target"), (observed, "observed directly")) if n])
        parts.append(
            f"<b>{settled}</b> of the {total} finding{'' if total == 1 else 's'} "
            f"{'carries' if settled == 1 else 'carry'} the evidence that establishes "
            f"{'it' if settled == 1 else 'them'} ({kinds}).")
    if check:
        parts.append(
            f"<b>{check}</b> {'was' if check == 1 else 'were'} inferred or not confirmed "
            f"when replayed, and {'needs' if check == 1 else 'need'} a manual check.")
    return " ".join(parts)


def _join_and(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


_FILTER_JS = """
(function(){
  var sevBoxes = Array.prototype.slice.call(document.querySelectorAll('[data-sev-filter]'));
  var typeSel = document.getElementById('typeFilter');
  var cards = Array.prototype.slice.call(document.querySelectorAll('.finding'));
  var count = document.getElementById('shownCount');
  function apply(){
    var active = {};
    sevBoxes.forEach(function(b){ active[b.value] = b.checked; });
    var t = typeSel ? typeSel.value : '';
    var shown = 0;
    cards.forEach(function(c){
      var okSev = active[c.getAttribute('data-sev')];
      var okType = !t || c.getAttribute('data-type') === t;
      var show = okSev && okType;
      c.classList.toggle('hidden', !show);
      if (show) shown++;
    });
    document.querySelectorAll('[data-rsec]').forEach(function(h){
      var sev = h.getAttribute('data-rsec');
      var any = cards.some(function(c){
        return !c.classList.contains('hidden') && c.getAttribute('data-sev')===sev; });
      h.style.display = any ? '' : 'none';
    });
    if (count) count.textContent = 'Showing ' + shown + ' of ' + cards.length;
  }
  sevBoxes.forEach(function(b){ b.addEventListener('change', apply); });
  if (typeSel) typeSel.addEventListener('change', apply);
  apply();
})();
(function(){
  // Copy-to-clipboard for the reproduction commands. The command text is read from
  // the rendered <pre> rather than injected into JS, so no payload ever reaches a
  // script context — the same reason every value in this report is HTML-escaped.
  document.querySelectorAll('[data-copy]').forEach(function(btn){
    btn.addEventListener('click', function(){
      var pre = document.getElementById(btn.getAttribute('data-copy'));
      if (!pre) return;
      var text = pre.textContent;
      var done = function(){
        var was = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(function(){ btn.textContent = was; }, 1200);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function(){});
      } else {
        // file:// in older browsers has no async clipboard API.
        var ta = document.createElement('textarea');
        ta.value = text; document.body.appendChild(ta); ta.select();
        try { document.execCommand('copy'); done(); } catch (e) {}
        document.body.removeChild(ta);
      }
    });
  });
})();
"""

_SEV_ORDER = {_CRIT: 0, _HIGH: 1, _MED: 2, _LOW: 3, _INFO: 4}


def _group_findings(findings: list[Finding]) -> list[tuple[Finding, Severity, list[Finding]]]:
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.check_id, f.title), []).append(f)
    out: list[tuple[Finding, Severity, list[Finding]]] = []
    for items in groups.values():
        rep = min(items, key=lambda f: (_SEV_ORDER.get(f.severity, 9), -f.confidence))
        out.append((rep, rep.severity, items))
    out.sort(key=lambda g: (_SEV_ORDER.get(g[1], 9), -len(g[2]), g[0].title.lower()))
    return out


def _evidence_rows(f: Finding) -> str:
    return "".join(
        f"<tr><th>{escape(str(k))}</th><td><pre>{_evidence_value(v)}</pre></td></tr>"
        for k, v in f.evidence.items()
    )


def _remediation_html(f: Finding) -> str:
    return (f'<div class="rem"><strong>Remediation.</strong> {escape(f.remediation)}</div>'
            if f.remediation else "")


def _fixes_html(f: Finding, stack: list[dict]) -> str:
    """Snippets written for the technologies the scan detected — each saying where
    it goes and what it was detected from. Empty when there is nothing specific."""
    fixes = fixes_for(f, stack)
    if not fixes:
        return ""
    blocks = []
    for fx in fixes:
        why = (f' <span class="fix-why">· detected from {escape(fx.because)}</span>'
               if fx.because else "")
        note = f'<div class="fix-note">{escape(fx.note)}</div>' if fx.note else ""
        blocks.append(
            f'<div class="fix"><div class="fix-h"><b>{escape(fx.label)}</b> — '
            f"{escape(fx.where)}{why}</div><pre>{escape(fx.code)}</pre>{note}</div>"
        )
    return f'<div class="sec-h">Fix for this stack</div>{"".join(blocks)}'


#: The verb a finding's lead sentence uses, by provenance (detection/provenance.py):
#: "confirmed" only where the target demonstrated it (report-claims R23).
_ESTABLISHED = {CONFIRMED: "was confirmed", OBSERVED: "was observed",
                INFERRED: "is indicated"}


def _place(f: Finding) -> str:
    """Where the finding is: a request for an HTTP finding, the host for one read off
    DNS or a TLS handshake (it was never "on GET https://…")."""
    if (f.location or "") in ("dns", "transport"):
        return f' for <code>{escape(urlsplit(f.target_url).hostname or f.target_url)}</code>'
    where = " on"
    if f.param:
        where = (f' via the <code>{escape(f.param)}</code> '
                 f'{escape(f.location or "parameter")} of')
    return f'{where} <code>{escape(f.method)} {escape(f.target_url)}</code>'


def _edge_name(f: Finding) -> str:
    return str((f.evidence or {}).get("edge") or "CDN")


def _observed_at_row(f: Finding) -> str:
    """A row only for findings observed at a CDN edge: an application finding needs no
    caveat, and saying "application" on every card is noise."""
    if f.observed_at != EDGE:
        return ""
    return (f'<tr><th>Observed at</th><td>The {escape(_edge_name(f))} edge in front of the '
            "application; the origin server behind it was not tested directly.</td></tr>")


def _description(f: Finding) -> str:
    """A human-readable description — the check's own detail/note if present, else a
    templated sentence from the classification."""
    detail = f.evidence.get("detail") or f.evidence.get("note")
    article = "An" if (f.title or "x")[0].lower() in "aeiou" else "A"
    noun = "note" if f.kind == "note" else "weakness"
    lead = (f'{article} <b>{escape(f.title)}</b> ({escape(f.cwe)}) {noun} '
            f'{_ESTABLISHED[f.provenance]}{_place(f)}.')
    if f.observed_at == EDGE:
        edge = escape(_edge_name(f))
        lead += (f" It was observed at the {edge} edge in front of the application, not "
                 f"the application itself: change it where {edge} is configured, and test "
                 "the origin by its own address to see its settings.")
    if f.provenance == INFERRED:
        lead += (f" The scanner inferred it from {inference_basis(f)}, not from a "
                 "demonstrated exploit; confirm it by hand before acting on it.")
    if detail:
        return f'{lead} {escape(str(detail))}'
    return f'{lead} Confidence {f.confidence:.0%}; evidence is reproduced below.'


def _header_lines(headers: dict) -> str:
    """Render headers as wire-format lines. Values arrive already redacted — see
    detection/evidence.py — so credentials are masked before they reach here."""
    return "".join(
        f"\n{escape(str(name))}: {escape(str(value))}" for name, value in headers.items()
    )


def _request_block(tx) -> str:  # type: ignore[no-untyped-def]
    """The proving request, as it went on the wire."""
    parts = urlsplit(tx.url)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    block = f"{escape(tx.method)} {escape(path)} HTTP/1.1"
    # httpx does not always surface the Host header it generated; synthesise it from
    # the URL when absent so the block is a complete, replayable request.
    if parts.netloc and not any(k.lower() == "host" for k in tx.request_headers):
        block += f"\nHost: {escape(parts.netloc)}"
    block += _header_lines(tx.request_headers)
    if tx.request_body:
        block += f"\n\n{escape(tx.request_body)}"
    return block


def _response_block(tx) -> str:  # type: ignore[no-untyped-def]
    """The response that constitutes the proof — status, headers, and body."""
    block = f"HTTP/1.1 {escape(str(tx.status_code))}"
    block += _header_lines(tx.response_headers)
    if tx.text:
        block += f"\n\n{escape(tx.text)}"
    return block


#: What a finding with no proving transaction was read from, by its ``location``.
_OBSERVED_FROM = {
    "dns": "the domain's DNS records",
    "transport": "a TLS handshake with the server",
    "header": "the response headers the target returned",
    "cookie": "the cookies the target set",
    "coverage": "the scan's own coverage measurements",
    "path": "the target's response to that path",
}


#: Transport findings read off different things; "a TLS handshake" was said of
#: plain-HTTP and request-smuggling findings too (report-claims R24).
_TRANSPORT_FROM = {
    "insecure-transport": "how the target answers over plain HTTP",
    "websocket-cleartext": "the WebSocket endpoints the application opened",
    "http-request-smuggling": "how the server parsed requests with conflicting framing",
}


def _no_transaction_basis(f: Finding) -> str:
    """What the proof of a finding without a single proving request is. Keyed on how
    the finding was established, not on its ``location`` alone: a lockout or rate
    limit that did not appear across a burst was "observed directly" (R24)."""
    if is_out_of_band(f):
        return ("This vulnerability was confirmed out-of-band: the proof is a callback "
                "the target made to the scanner's collaborator, not a response it "
                "returned. The evidence below records that interaction.")
    if f.provenance == INFERRED:
        return (f"Inferred from {inference_basis(f)}; no single request shows it. The "
                "evidence below records what the scanner measured.")
    if f.provenance == CONFIRMED:
        return ("Confirmed by a sequence of requests (signing in, acting, replaying) "
                "rather than one; the evidence below records each step.")
    if (f.location or "") == "transport":
        source = _TRANSPORT_FROM.get(f.check_id, "a TLS handshake with the server")
    else:
        source = _OBSERVED_FROM.get(f.location or "",
                                    "what the scanner observed of the target")
    return (f"Observed directly from {source}; there is no single exploit request to "
            "replay. The evidence below is what the scanner read.")


def _http_evidence(f: Finding) -> str:
    """The exploitation request and the response proving it, as actually observed.

    Both sides come from the transaction the check captured at the moment it proved
    the finding, so what the reader replays is what the scanner really sent — not a
    reconstruction that can drift from it. Every value is ``escape()``d: response
    bodies here are attacker-controlled by definition (they contain our own injected
    payload), and this report is a self-contained HTML file someone opens in a
    browser, so nothing may render as live markup.
    """
    # Every evidence field is shown (escaped) as the reproducible proof.
    evidence_rows = _evidence_rows(f)
    proof = (f'<div class="kv"><table>{evidence_rows}</table></div>'
             if evidence_rows else "")

    tx = f.transaction
    if tx is None:
        # No single request/response proves this finding. Say what the proof *is* —
        # a collaborator callback only for genuinely out-of-band checks; claiming that
        # for a header, DNS or TLS read is false, and readers notice.
        return f"""
      <div class="sec-h">Vulnerability evidence</div>
      <div class="desc">{_no_transaction_basis(f)}</div>
      {proof}"""

    return f"""
      <div class="sec-h">Vulnerability exploitation</div>
      <div class="kv"><table>
        <tr><th>HTTP request</th><td><pre>{_request_block(tx)}</pre></td></tr>
        <tr><th>HTTP response</th><td><pre>{_response_block(tx)}</pre></td></tr>
        <tr><th>Elapsed</th><td>{tx.elapsed_ms:.0f} ms</td></tr>
      </table></div>
      {proof}
      {_reproduction_block(f)}"""


def _reproduction_block(f: Finding) -> str:
    """The pasteable command plus the caveats needed to trust its result."""
    command = curl_command(f)
    if not command:
        return ""
    # Unique per finding so the copy button targets the right block. Derived from the
    # fingerprint, which is stable and contains only hex.
    pre_id = f"repro-{f.fingerprint}"
    notes = "".join(f"<li>{escape(n)}</li>" for n in reproduction_notes(f))
    return f"""
      <div class="sec-h">Reproduce it yourself
        <button class="copybtn" type="button" data-copy="{escape(pre_id)}">Copy</button>
      </div>
      <pre id="{escape(pre_id)}">{escape(command)}</pre>
      <ul class="repro-notes">{notes}</ul>"""


#: CVSS's own qualitative bands, keyed the same way as _SEV_ORDER so the two scales
#: can be compared without re-deriving either.
_CVSS_BAND_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}


def _cvss_cell(rep: Finding, sev: Severity) -> str:
    """The CVSS row's contents.

    Empty when the finding carries no metrics — an unscored finding says so rather
    than borrowing a number from its severity band, which is what this replaced.

    The score is calibrated to the finding's own severity (detection/scoring.py), so
    the two agree except for the ids rated apart on purpose, where the recorded
    reason is printed. Any other gap would be a calibration miss the guard tests
    exist to catch; it is still explained in place rather than shown bare, because
    "Low" beside "5.3 (Medium)" reads as an arithmetic error to a reviewer.
    """
    if rep.cvss is None:
        return '<span class="muted">Not scored</span>'
    cell = (
        f'{rep.cvss_score} <span class="muted">({escape(rep.cvss.rating)})</span><br>'
        f'<span class="muted" style="font-size:11px">{escape(rep.cvss_vector)}</span>'
    )
    sev_band = _SEV_ORDER.get(sev)
    cvss_band = _CVSS_BAND_ORDER.get(rep.cvss.rating.lower())
    if sev_band is not None and cvss_band is not None and sev_band != cvss_band:
        from detection.scoring import RATED_APART

        reason = RATED_APART.get(rep.check_id)
        if reason:
            return cell + f'<br><span class="muted" style="font-size:11px">{escape(reason)}</span>'
        cell += (
            '<br><span class="muted" style="font-size:11px">CVSS rates this class '
            f'<b>{escape(rep.cvss.rating)}</b> in the abstract; the assessed Risk Level '
            f'for this instance is <b>{escape(str(sev).capitalize())}</b>.</span>'
        )
    return cell


def _link(url: str, label: str) -> str:
    """An outbound link; the label is escaped like every other value, and the URL is
    escaped as an attribute (it comes from a fixed table or a check's evidence)."""
    return f'<a href="{escape(url, quote=True)}" target="_blank" rel="noopener">{escape(label)}</a>'


def _cwe_cell(cwe: str) -> str:
    url = cwe_url(cwe)
    return _link(url, cwe) if url else escape(cwe or "Not determined")


def _owasp_cell(owasp: str) -> str:
    url = owasp_url(owasp)
    return _link(url, owasp) if url else "Not determined"


def _cve_cell(f: Finding) -> str:
    """The finding's CVEs (from its evidence) as NVD links — or an honest "none".

    Most DAST findings are weakness classes with no CVE; a known-vulnerable
    component is the exception and carries a list in its evidence."""
    ids = cve_ids(f.evidence)
    if not ids:
        return '<span class="muted">Not assigned — this is a weakness class, not a ' \
               'catalogued product vulnerability</span>'
    shown = ids[:8]
    links = ", ".join(_link(cve_url(c), c) for c in shown)
    if len(ids) > len(shown):
        links += f' <span class="muted">and {len(ids) - len(shown)} more (see evidence)</span>'
    return links


def _references_block(f: Finding) -> str:
    refs = finding_references(f)
    if not refs:
        return ""
    items = "".join(f"<li>{_link(u, u)}</li>" for u in refs)
    return f'<div class="sec-h">References</div><ul class="refs">{items}</ul>'


def _meta_table(vid: int, rep: Finding, sev: Severity) -> str:
    mitre = "".join(
        f'<span>{escape(tid)} — {escape(name)}</span><br>' for tid, name in _mitre(rep)
    ) or '<span class="muted">None applies</span>'
    # How it was established, not whether a signal reproduced: an inferred finding
    # whose difference reproduced carried "✓ verified" beside "confirm it by hand".
    verified = (" · inferred: confirm by hand" if needs_manual_check(rep)
                else " · ✓ confirmed" if rep.provenance == CONFIRMED
                else " · observed directly")
    return f"""
      <table class="mtab">
        <tr><th>Vulnerability ID</th><td>{vid}</td></tr>
        <tr><th>Affected URL</th>
          <td><code>{escape(rep.method)} {escape(rep.target_url)}</code></td></tr>
        {_observed_at_row(rep)}
        <tr><th>Parameter</th>
          <td><code>{escape(rep.param or "—")}</code> ({escape(rep.location or "—")})</td></tr>
        <tr><th>Vulnerability CWE-ID</th><td>{_cwe_cell(rep.cwe)}</td></tr>
        <tr><th>OWASP mapping</th><td>{_owasp_cell(rep.owasp)}</td></tr>
        <tr><th>STRIDE category</th><td>{_stride_labels(rep)}</td></tr>
        <tr><th>MITRE ATT&amp;CK® Techniques</th>
          <td class="mitre">{mitre}</td></tr>
        <tr><th>Vulnerability CVE-ID</th><td>{_cve_cell(rep)}</td></tr>
        <tr><th>CVSS v3.1 Base Score</th><td>{_cvss_cell(rep, sev)}</td></tr>
        <tr><th>Confidence</th><td>{rep.confidence:.0%}{verified}</td></tr>
        <tr><th>Risk Level <span class="muted" style="font-weight:400">(assessed)</span></th>
          <td><b style="color:{_SEV_COLOR.get(sev)}">{escape(str(sev).capitalize())}</b></td></tr>
      </table>"""


def _affected_block(items: list[Finding]) -> str:
    if len(items) <= 1:
        return ""
    # Each instance gets its own fingerprint anchor so a link to any instance of a
    # grouped finding (from the diff panel or the compliance report) resolves.
    rows = "".join(
        f'<tr id="finding-{escape(f.fingerprint)}">'
        f"<td><code>{escape(f.method)} {escape(f.target_url)}</code></td>"
        f"<td><code>{escape(f.param or '—')}</code></td>"
        f"<td>{escape(f.location or '—')}</td></tr>"
        for f in items
    )
    return f"""
      <div class="sec-h">Affected endpoints ({len(items)})</div>
      <div class="kv"><table class="brk">
        <tr><th>Endpoint</th><th>Parameter</th><th>Location</th></tr>{rows}
      </table></div>"""


def _group_html(
    vid: int, rep: Finding, sev: Severity, items: list[Finding], stack: list[dict] | None = None
) -> str:
    color = _SEV_COLOR.get(sev, "#898781")
    ink = _SEV_BADGE_INK.get(sev, "#ffffff")
    count = len(items)
    count_chip = f'<span class="chip">×{count} instances</span>' if count > 1 else ""
    # The card's id is the representative's fingerprint (hex only, so safe as an id);
    # the compliance report and the diff panel link to it as #finding-<fingerprint>.
    return f"""
    <div class="finding" id="finding-{escape(rep.fingerprint)}"
         data-sev="{escape(str(sev))}" data-type="{escape(rep.check_id)}"
         style="border-left-color:{color}">
      <h3><span class="badge" style="background:{color}; color:{ink}">{escape(str(sev))}</span>
        <span>{escape(rep.title)}</span>{count_chip}
        <span class="vid">#{vid}</span></h3>
      {_meta_table(vid, rep, sev)}
      <div class="sec-h">Vulnerability description</div>
      <div class="desc">{_description(rep)}</div>
      {_affected_block(items)}
      {_http_evidence(rep)}
      {_remediation_html(rep)}
      {_fixes_html(rep, stack or [])}
      {_references_block(rep)}
    </div>"""


_RISK_SECTIONS = [
    (_CRIT, "Critical-risk findings"), (_HIGH, "High-risk findings"),
    (_MED, "Medium-risk findings"), (_LOW, "Low-risk findings"),
    (_INFO, "Informational findings"),
]


def _findings_by_section(
    groups: list[tuple[Finding, Severity, list[Finding]]], stack: list[dict] | None = None
) -> str:
    out, vid = [], 0
    for sev, heading in _RISK_SECTIONS:
        sect = [g for g in groups if g[1] == sev]
        if not sect:
            continue
        color = _SEV_COLOR[sev]
        out.append(
            f'<div class="rsec" data-rsec="{escape(str(sev))}">'
            f'<span class="rs-bar" style="background:{color}"></span>{escape(heading)} '
            f'<span class="rs-n">[{len(sect)}]</span></div>'
        )
        for rep, _s, items in sect:
            vid += 1
            out.append(_group_html(vid, rep, sev, items, stack))
    return "".join(out)


_BANNER_HEAD = {
    "partial": "Partial results.",
    "failed": "Scan did not complete.",
    "unfinished": "Scan still running.",
}


def _partial_banner(report: ScanReport) -> str:
    """Loud, above-the-fold notice when the scan did not run to completion: failed,
    stopped, lost its session or never reached the target. Its findings were
    observed, but its *absence* of findings is not evidence (report-claims R36)."""
    done = report.completeness
    if done.complete:
        return ""
    return (
        f'<div class="partial" role="alert"><b>{_BANNER_HEAD[done.state]}</b> '
        f"{escape(done.reason)} Findings below were observed before that, but anything "
        "not tested is absent: a clean section here does not mean a clean target. "
        "Re-run the scan for full coverage.</div>"
    )


def _yes_no(value: object) -> str:
    if value is None:
        return "—"
    return "yes" if value else "no"


def _metadata_panel(report: ScanReport) -> str:
    """Every scan-level fact the stats carry that a reader needs to judge the
    findings: what kind of scan, whether it was authenticated, how much it sent,
    and why it stopped. Fields absent from ``stats`` are simply not rendered."""
    stats = report.stats or {}
    cells: list[tuple[str, str]] = [
        ("Seed URL", escape(report.seed_url)),
        ("Status", escape(report.status)),
        ("Started", _iso(report.started_at)),
        ("Finished", _iso(report.finished_at)),
        ("Generated", _iso(report.generated_at)),
    ]
    policy = stats.get("policy") if isinstance(stats.get("policy"), dict) else {}
    if policy.get("name"):
        checks = policy.get("checks")
        ran = (f" ({len(checks)} of {policy.get('catalog_size') or len(checks)} checks)"
               if isinstance(checks, list) and not policy.get("full") else "")
        cells.append(("Scan policy", escape(f"{policy['name']}{ran}")))
    elif stats.get("profile"):
        cells.append(("Scan profile", escape(str(stats["profile"]))))
    if "authenticated" in stats:
        cells.append(("Authenticated", _yes_no(stats.get("authenticated"))))
    if "active" in stats:
        cells.append(("Active checks", _yes_no(stats.get("active"))))
    if "dynamic" in stats:
        cells.append(("JS rendering", _yes_no(stats.get("dynamic"))))
    for key, label in (
        ("pages_crawled", "Pages crawled"),
        ("links_found", "Links found"),
        ("injectable_inputs", "Inputs found"),
        ("requests_sent", "Requests sent"),
    ):
        if stats.get(key) is not None:
            cells.append((label, escape(str(stats[key]))))
    counts = input_counts(stats)
    if counts is not None and "inputs_total" in stats:
        tested, of = counts
        capped = int(stats.get("inputs_capped") or 0)
        repeats = int(stats.get("inputs_route_repeats") or 0)
        left_out = []
        if repeats:
            # Further instances of a route already tested twice (another author's
            # page of the same handler), not untested code.
            left_out.append(f"{repeats} more on routes already tested")
        if capped:
            left_out.append(f"{capped} more over the per-scan limit")
        cells.append(("Inputs tested", escape(
            f"{tested} of {of}" + (f" ({'; '.join(left_out)})" if left_out else ""))))
    if stats.get("stop_reason"):
        reason = escape(str(stats["stop_reason"]))
        cells.append(("Stop reason", f'<span style="color:#d03b3b">{reason}</span>'))
    if stats.get("waf_challenge"):
        cells.append(("WAF challenge", escape(str(stats["waf_challenge"]))))
    if stats.get("withheld_findings"):
        cells.append(("Withheld findings", escape(str(stats["withheld_findings"]))))
    if stats.get("note"):
        cells.append(("Note", escape(str(stats["note"]))))
    detected = [
        d for d in report.detected_stack()
        if not all(str(e).startswith("implied by") for e in d.get("evidence") or [])
    ]
    if detected:
        cells.append(("Technology detected", escape(", ".join(d["label"] for d in detected))))
    if stats.get("library_cdns"):
        # Public CDNs the browser loaded the pages' own libraries from: contacted for
        # those files only, never tested (scanner/crawler/library_cdns.py).
        cells.append(("Page libraries loaded from (not tested)",
                      escape(", ".join(str(h) for h in stats["library_cdns"]))))
    body = "".join(f"<div><span>{escape(lab)}</span><b>{val}</b></div>" for lab, val in cells)
    return f"""
  <div class="panel">
    <h2 class="sec">Scan metadata</h2>
    <div class="meta">{body}</div>
  </div>"""


def _diff_panel(report: ScanReport) -> str:
    if report.diff is None:
        return ""
    return f"""
  <div class="panel">
    <h2 class="sec">Since last scan</h2>
    {render_diff_html(report.diff)}
  </div>"""


def _safe_image_url(url: str) -> str:
    """Only http(s) and data:image URLs may be used as a logo source."""
    u = (url or "").strip()
    lowered = u.lower()
    if lowered.startswith(("https://", "http://", "data:image/")):
        return u
    return ""


def _cover(report: ScanReport) -> str:
    logo_url = _safe_image_url(report.org_logo_url)
    logo = (
        f'<img class="c-logo" src="{escape(logo_url, quote=True)}" '
        f'alt="{escape(report.brand_name, quote=True)} logo">'
        if logo_url
        else ""
    )
    org = f'<span class="c-org">{escape(report.org_name)}</span>' if report.org_name else ""
    brand = f'<div class="c-brand">{logo}{org}</div>' if (logo or org) else ""
    heading = (
        f"{escape(report.title)}" if report.org_name
        else f"{escape(report.tool_name)} — {escape(report.title)}"
    )
    prepared = (
        f"<span>Prepared for <b>{escape(report.prepared_for)}</b></span>"
        if report.prepared_for
        else ""
    )
    return f"""
  <div class="cover">
    <span class="tag">Confidential · Authorized testing only</span>
    {brand}
    <h1>{heading}</h1>
    <div class="c-sub">Dynamic Application Security Testing report</div>
    <div class="c-meta">
      {prepared}
      <span>Target <b>{escape(report.target or report.seed_url)}</b></span>
      <span>Scan <b>{escape(report.scan_id)}</b></span>
      <span>Status <b>{escape(report.status)}</b></span>
      <span>Generated <b>{_iso(report.generated_at)}</b></span>
    </div>
  </div>"""


def _footer(report: ScanReport) -> str:
    if report.org_name:
        by = (
            f"Prepared by {escape(report.org_name)} · generated with "
            f"{escape(report.tool_name)} v{escape(report.tool_version)}."
        )
    else:
        by = f"Generated by {escape(report.tool_name)} v{escape(report.tool_version)}."
    return f"""
  <div class="foot">{by}
    Authorized security testing only. CVSS v3.1 base scores are computed per finding
    from its own metrics, independently of the Risk Level band &mdash; see the scoring
    note above.</div>"""


def _is_mobile_report(report: ScanReport) -> bool:
    """A mobile scan is seeded ``apk://`` / ``ipa://`` (its findings carry MASVS
    controls). Detected off the seed so non-mobile reports are untouched."""
    seed = (report.seed_url or "").lower()
    return seed.startswith(("apk://", "ipa://"))


def _masvs_panel(report: ScanReport) -> str:
    """The MASVS coverage section for a mobile scan, else empty for a web scan."""
    if not _is_mobile_report(report):
        return ""
    from reports.mobile_report import render_masvs_section

    section = render_masvs_section(report.open_findings, package_ref=report.seed_url)
    return f'<div class="panel">{section}</div>'


def _triaged_panel(report: ScanReport) -> str:
    """Findings the scan observed that triage has since closed. They are listed, so a
    verdict is never invisible, and counted nowhere above (report-claims R13)."""
    closed = report.closed_findings
    if not closed:
        return ""
    rows = []
    for f, status in closed:
        note = str(((report.triage or {}).get(f.fingerprint) or {}).get("note") or "")
        where = f.target_url + (f" [{f.param}]" if f.param else "")
        rows.append(
            f"<tr><td>{escape(TRIAGE_LABELS[status])}</td>"
            f"<td>{escape(str(f.severity).capitalize())}</td><td>{escape(f.title)}</td>"
            f'<td class="mono" style="word-break:break-all">{escape(where)}</td>'
            f"<td>{escape(note)}</td></tr>"
        )
    return f"""
  <div class="panel">
    <h2 class="sec">Closed by triage ({len(closed)})</h2>
    <p class="muted" style="margin-top:0; font-size:13px">The scan observed these, and they
      have since been triaged. They are not counted in the totals, posture, compliance
      status or CI gate above.</p>
    <table style="width:100%; border-collapse:collapse; font-size:13px">
      <tr><th align="left">Verdict</th><th align="left">Severity</th>
        <th align="left">Finding</th><th align="left">Location</th><th align="left">Note</th></tr>
      {"".join(rows)}
    </table>
  </div>"""


def render_html(report: ScanReport) -> str:
    summary = report.summary()
    total = summary.get("total", 0)
    findings = report.findings_sorted()
    groups = _group_findings(findings)
    complete = report.completeness.complete
    posture_word, posture_color, posture_note = _risk_posture(findings, complete)
    strip, legend = _severity_strip(summary)

    findings_html = (
        _findings_by_section(groups, report.detected_stack()) if findings
        else '<p class="none">No open findings: every finding the scan observed has been '
             'closed by triage (listed below).</p>' if report.closed_findings
        else '<p class="none">No verified findings.</p>' if complete
        else '<p class="none">No findings were observed, but the scan did not complete '
             '(see the notice above), so this is not a clean result.</p>'
    )

    breakdowns_html = (f"""
  <div class="panel">
    <h2 class="sec">Findings analysis</h2>
    <div class="grid3">
      <div><div class="chart-head">By type</div>{_hbar_chart(_by_type(findings))}</div>
      <div><div class="chart-head">By CWE</div>{_hbar_chart(_by_cwe(findings))}</div>
      <div><div class="chart-head">By OWASP Top 10 (2021)</div>
        {_hbar_chart(_by_owasp(findings))}</div>
      <div><div class="chart-head">By STRIDE category</div>
        {_hbar_chart(_by_stride(findings))}</div>
    </div>
  </div>""" if findings else "")

    compliance_html = (f"""
  <div class="panel">
    <h2 class="sec">Compliance &amp; standards status</h2>
    {_compliance(summary, findings, complete)}
  </div>""" if findings else "")

    sev_checks = "".join(
        f'<label><input type="checkbox" data-sev-filter value="{escape(str(sev))}" checked>'
        f"{escape(str(sev).capitalize())}</label>"
        for sev in _SEV_SEQ if summary.get(str(sev), 0) > 0
    )
    filters_html = (f"""
  <div class="panel">
    <h2 class="sec">Filters</h2>
    <div class="filters">
      {sev_checks}
      <select id="typeFilter" aria-label="Filter by type">{_type_options(findings)}</select>
      <span class="count" id="shownCount">Showing {len(groups)} of {len(groups)}</span>
    </div>
  </div>""" if findings else "")

    auth_rows = "".join(
        f'<tr><th class="auth-th">{escape(str(a.get("target", "")))}</th>'
        f"<td>by {escape(str(a.get('authorized_by', '')))} · "
        f"{escape(_fmt_dt_str(str(a.get('authorized_at', ''))))}</td></tr>"
        for a in report.authorizations
    ) or '<tr><td class="none">none recorded</td></tr>'
    scope_html = "".join(f"<li><code>{escape(r)}</code></li>" for r in report.scope_rules) or (
        '<li class="none">no scope rules</li>')

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(report.brand_name)} report — {escape(report.target or report.seed_url)}</title>
<style>{_CSS}</style></head><body><div class="wrap">
  {_cover(report)}
  {_partial_banner(report)}

  <div class="panel">
    <h2 class="sec">Executive summary</h2>
    <div class="exec-head">
      <div class="posture" style="background:{posture_color}">
        <div class="p-lab">Risk posture</div>
        <div class="p-val">{escape(posture_word)}</div>
        {f'<div class="p-lab" style="margin-top:4px">+ {escape(posture_note)}</div>'
         if posture_note else ""}
      </div>
      <div class="exec-narr">{_analysis(report, findings, summary)}</div>
    </div>
    {_stat_tiles(summary, report, findings)}
  </div>

  <div class="panel">
    <h2 class="sec">Detected vulnerabilities statistics ({total} findings)</h2>
    <div class="riskgrid">
      {_risk_gauge(summary, posture_word, posture_note)}
      <div class="donut-wrap">{_donut_svg(summary)}</div>
    </div>
    <div style="margin-top:16px">{strip}{legend}</div>
  </div>
  {_diff_panel(report)}
  {breakdowns_html}
  {_network_panel(report)}
  {compliance_html}
  {_coverage_panel(report)}
  {_related_hosts_panel(report)}
  {filters_html}

  {_masvs_panel(report)}
  {findings_html}
  {_triaged_panel(report)}
  {_metadata_panel(report)}

  <div class="panel">
    <h2 class="sec">Authorization &amp; scope (audit attestation)</h2>
    <p class="attest-when">{escape(report.attestation_statement)}</p>
    <table style="width:100%; border-collapse:collapse">{auth_rows}</table>
    <ul style="margin:10px 0 0; padding-left:18px">{scope_html}</ul>
  </div>
  {_footer(report)}
</div><script>{_FILTER_JS}</script></body></html>"""
