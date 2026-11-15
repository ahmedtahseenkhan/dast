"""MASVS report section for a mobile scan — a self-contained, pure renderer.

Maps the findings from a mobile analysis (Android APK or iOS IPA) onto the OWASP MASVS
verification categories (MSTG-*), so a reader sees mobile results organised the way the
mobile security standard is, rather than as a flat list. Each mobile finding already
carries its MASVS control in ``evidence["masvs"]`` (e.g. ``MSTG-NETWORK-2``); this module
groups by the category prefix and falls back to a CWE map when a tag is absent.

Pure and I/O-free: it takes the analysis result (a :class:`~mobile.MobileScanResult`, or
any object exposing ``.findings``, or a plain list of findings) and returns data or HTML.
It is deliberately **not** wired into the main report pipeline — see the module note in
the scan-wiring step for how a caller would embed :func:`render_masvs_section`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html import escape
from typing import Any

from detection import Finding, Severity

# MASVS verification categories, in the standard's own order.
_MASVS_TITLES: dict[str, str] = {
    "MSTG-ARCH": "Architecture, Design and Threat Modeling",
    "MSTG-STORAGE": "Data Storage and Privacy",
    "MSTG-CRYPTO": "Cryptography",
    "MSTG-AUTH": "Authentication and Session Management",
    "MSTG-NETWORK": "Network Communication",
    "MSTG-PLATFORM": "Platform Interaction",
    "MSTG-CODE": "Code Quality and Build Settings",
    "MSTG-RESILIENCE": "Resilience Against Reverse Engineering",
}
_CATEGORY_ORDER = list(_MASVS_TITLES)

# Fallback when a finding carries no MASVS tag: route by CWE to the closest category.
_CWE_TO_CATEGORY: dict[str, str] = {
    "CWE-798": "MSTG-STORAGE",
    "CWE-530": "MSTG-STORAGE",
    "CWE-319": "MSTG-NETWORK",
    "CWE-327": "MSTG-CRYPTO",
    "CWE-489": "MSTG-CODE",
    "CWE-732": "MSTG-CODE",
    "CWE-926": "MSTG-PLATFORM",
    "CWE-250": "MSTG-PLATFORM",
    "CWE-200": "MSTG-ARCH",
}
_OTHER = "MSTG-ARCH"

_SEVERITY_RANK = {
    Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4,
}


@dataclass
class MasvsCategory:
    category_id: str
    title: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[str(f.severity)] = counts.get(str(f.severity), 0) + 1
        return counts


def _findings_of(result: Any) -> list[Finding]:
    """Accept a MobileScanResult (``.findings``) or a bare list of findings."""
    findings = getattr(result, "findings", result)
    return list(findings or [])


def _category_for(finding: Finding) -> str:
    tag = finding.evidence.get("masvs") if isinstance(finding.evidence, dict) else None
    if isinstance(tag, str):
        prefix = "-".join(tag.split("-")[:2])  # MSTG-NETWORK-2 -> MSTG-NETWORK
        if prefix in _MASVS_TITLES:
            return prefix
    return _CWE_TO_CATEGORY.get(finding.cwe, _OTHER)


def masvs_categories(result: Any) -> list[MasvsCategory]:
    """Group the mobile findings into MASVS categories, in standard order, non-empty only."""
    buckets: dict[str, list[Finding]] = {}
    for finding in _findings_of(result):
        buckets.setdefault(_category_for(finding), []).append(finding)
    categories: list[MasvsCategory] = []
    for cat_id in _CATEGORY_ORDER:
        items = buckets.get(cat_id)
        if not items:
            continue
        items.sort(key=lambda f: _SEVERITY_RANK.get(f.severity, 99))
        categories.append(MasvsCategory(cat_id, _MASVS_TITLES[cat_id], items))
    return categories


def masvs_summary(result: Any) -> dict[str, Any]:
    """Pure data summary: per-category counts and overall severity totals."""
    categories = masvs_categories(result)
    severity_totals: dict[str, int] = {}
    for cat in categories:
        for sev, n in cat.severity_counts.items():
            severity_totals[sev] = severity_totals.get(sev, 0) + n
    return {
        "categories": [
            {
                "id": c.category_id,
                "title": c.title,
                "finding_count": len(c.findings),
                "severity_counts": c.severity_counts,
            }
            for c in categories
        ],
        "total_findings": sum(len(c.findings) for c in categories),
        "severity_totals": severity_totals,
    }


def render_masvs_section(result: Any, *, package_ref: str | None = None) -> str:
    """Render the MASVS section as a self-contained HTML fragment.

    ``package_ref`` overrides the heading label; otherwise a
    :class:`~mobile.MobileScanResult`'s ``package_ref`` is used when present.
    """
    ref = package_ref or getattr(result, "package_ref", None) or "mobile package"
    categories = masvs_categories(result)
    parts: list[str] = ['<section class="masvs-report">']
    # Findings grouped by MASVS category: it is not a coverage statement. A category
    # with no findings was not shown to pass; static analysis tests a subset of each
    # (report-claims R43).
    parts.append(f"<h2>MASVS findings — {escape(str(ref))}</h2>")
    parts.append(
        "<p>Findings grouped by OWASP MASVS category. A category without findings is "
        "not a passed control: static analysis checks only part of each.</p>"
    )

    if not categories:
        parts.append("<p>No mobile findings to map.</p></section>")
        return "".join(parts)

    for cat in categories:
        counts = ", ".join(
            f"{escape(sev)}: {n}" for sev, n in sorted(cat.severity_counts.items())
        )
        parts.append('<div class="masvs-category">')
        parts.append(
            f"<h3>{escape(cat.category_id)} — {escape(cat.title)} "
            f"<span class=\"count\">({len(cat.findings)}; {escape(counts)})</span></h3>"
        )
        parts.append("<ul>")
        for f in cat.findings:
            tag = f.evidence.get("masvs", "") if isinstance(f.evidence, dict) else ""
            control = f" <code>{escape(str(tag))}</code>" if tag else ""
            parts.append(
                f'<li><span class="sev sev-{escape(str(f.severity))}">'
                f"{escape(str(f.severity).upper())}</span> "
                f"{escape(f.title)} <em>({escape(f.cwe)})</em>{control}</li>"
            )
        parts.append("</ul></div>")

    parts.append("</section>")
    return "".join(parts)
