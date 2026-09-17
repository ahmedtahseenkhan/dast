"""Report generators — JSON, HTML, and SARIF from a normalized ScanReport."""

from __future__ import annotations

from .diff import ScanDiff, SeverityChange, compute_diff, render_diff_html, to_diff_json
from .html_report import render_html
from .json_report import to_json
from .junit_report import to_junit
from .model import ScanReport
from .pdf_report import html_to_pdf, render_compliance_pdf, render_pdf
from .references import cve_ids, cwe_url, finding_references, owasp_url
from .reproduction import curl_command, reproduction_notes
from .sarif_report import to_sarif

__all__ = [
    "ScanDiff",
    "ScanReport",
    "SeverityChange",
    "compute_diff",
    "curl_command",
    "cve_ids",
    "cwe_url",
    "finding_references",
    "html_to_pdf",
    "owasp_url",
    "render_compliance_pdf",
    "render_diff_html",
    "render_html",
    "render_pdf",
    "reproduction_notes",
    "to_diff_json",
    "to_json",
    "to_junit",
    "to_sarif",
]
