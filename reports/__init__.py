"""Report generators — JSON, HTML, and SARIF from a normalized ScanReport."""

from __future__ import annotations

from .diff import (
    ScanDiff,
    SeverityChange,
    SurfaceDiff,
    SurfaceEntry,
    compute_diff,
    compute_surface_diff,
    render_diff_html,
    render_surface_diff_html,
    to_diff_json,
    to_surface_diff_json,
)
from .html_report import render_html
from .json_report import to_json
from .junit_report import to_junit
from .model import ScanReport
from .pdf_report import html_to_pdf, render_compliance_pdf, render_pdf
from .prioritize import Priority, prioritize, rank
from .references import cve_ids, cwe_url, finding_references, owasp_url
from .reproduction import curl_command, reproduction_notes
from .sarif_report import to_sarif
from .share import (
    clamp_expiry,
    constant_time_matches,
    hash_share_token,
    new_share_token,
    share_response_headers,
)
from .trends import TrendPoint, compute_trend, mttr_days

__all__ = [
    "ScanDiff",
    "ScanReport",
    "SeverityChange",
    "SurfaceDiff",
    "SurfaceEntry",
    "Priority",
    "TrendPoint",
    "clamp_expiry",
    "compute_diff",
    "compute_surface_diff",
    "compute_trend",
    "constant_time_matches",
    "curl_command",
    "cve_ids",
    "cwe_url",
    "finding_references",
    "hash_share_token",
    "html_to_pdf",
    "mttr_days",
    "new_share_token",
    "owasp_url",
    "prioritize",
    "render_compliance_pdf",
    "render_diff_html",
    "render_html",
    "render_pdf",
    "render_surface_diff_html",
    "rank",
    "reproduction_notes",
    "share_response_headers",
    "to_diff_json",
    "to_surface_diff_json",
    "to_json",
    "to_junit",
    "to_sarif",
]
