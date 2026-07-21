"""Report generators — JSON, HTML, and SARIF from a normalized ScanReport."""

from __future__ import annotations

from .diff import ScanDiff, compute_diff, to_diff_json
from .html_report import render_html
from .json_report import to_json
from .junit_report import to_junit
from .model import ScanReport
from .pdf_report import html_to_pdf, render_pdf
from .sarif_report import to_sarif

__all__ = [
    "ScanDiff",
    "ScanReport",
    "compute_diff",
    "html_to_pdf",
    "render_html",
    "render_pdf",
    "to_diff_json",
    "to_json",
    "to_junit",
    "to_sarif",
]
