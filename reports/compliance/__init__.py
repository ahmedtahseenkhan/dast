"""Compliance report packaging.

Folds a scan's findings into control-level results for common frameworks
(PCI DSS, HIPAA, SOC 2, GDPR, ISO 27001, NIST SP 800-53, OWASP Top 10, OWASP API Top
10, OWASP ASVS, CWE Top 25). The join key is
the finding's **CWE**; each framework's controls declare the CWEs that would
constitute a gap.

IMPORTANT — honesty of scope. A DAST scan can demonstrate that a control is
*failing* (a finding maps to it); it cannot *prove* a control passes. So a
control with no findings is reported as "no issues observed", never "compliant" —
and a control the scan could not test at all (passive-only, unauthenticated, no JS
rendering) is reported as "not assessed", never as clean. Every framework is
labelled as covering technical web-surface controls only. This distinction is
surfaced in every renderer and is the reason the mappings are labelled advisory.
See ``mappings.py`` for the tables and their provenance.
"""

from __future__ import annotations

from .csv_report import to_csv
from .html_report import render_compliance_html
from .json_report import to_compliance_json
from .mappings import STANDARDS, Control, Requirement, Standard, standard_keys
from .model import (
    ComplianceReport,
    ControlResult,
    ControlStatus,
    ScanCoverage,
    StandardResult,
    build_compliance_report,
)


async def render_compliance_pdf(report: ComplianceReport, *, main_report_href: str = "") -> bytes:
    """PDF of the compliance HTML via Chromium — see :mod:`reports.pdf_report`."""
    from ..pdf_report import render_compliance_pdf as _render

    return await _render(report, main_report_href=main_report_href)


__all__ = [
    "STANDARDS",
    "ComplianceReport",
    "Control",
    "ControlResult",
    "ControlStatus",
    "Requirement",
    "ScanCoverage",
    "Standard",
    "StandardResult",
    "build_compliance_report",
    "render_compliance_html",
    "render_compliance_pdf",
    "standard_keys",
    "to_compliance_json",
    "to_csv",
]
