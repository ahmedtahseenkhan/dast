"""Compliance report packaging.

Folds a scan's findings into control-level results for common frameworks
(PCI DSS, HIPAA, SOC 2, GDPR, OWASP Top 10, OWASP API Top 10). The join key is
the finding's **CWE**; each framework's controls declare the CWEs that would
constitute a gap.

IMPORTANT — honesty of scope. A DAST scan can demonstrate that a control is
*failing* (a finding maps to it); it cannot *prove* a control passes. So a
control with no findings is reported as "no issues observed", never "compliant".
This distinction is surfaced in every renderer and is the reason the mappings are
labelled advisory. See ``mappings.py`` for the tables and their provenance.
"""

from __future__ import annotations

from .html_report import render_compliance_html
from .json_report import to_compliance_json
from .mappings import STANDARDS, Control, Standard, standard_keys
from .model import (
    ComplianceReport,
    ControlResult,
    ControlStatus,
    StandardResult,
    build_compliance_report,
)

__all__ = [
    "STANDARDS",
    "ComplianceReport",
    "Control",
    "ControlResult",
    "ControlStatus",
    "Standard",
    "StandardResult",
    "build_compliance_report",
    "render_compliance_html",
    "standard_keys",
    "to_compliance_json",
]
