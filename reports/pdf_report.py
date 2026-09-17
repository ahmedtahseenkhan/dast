"""PDF report — render the self-contained HTML report to PDF via headless Chromium.

Reusing the HTML renderer means the PDF matches the on-screen report exactly (badges,
grouping, By-type / By-OWASP panels) with zero second layout to maintain. Chromium is
the same optional dependency the dynamic crawler uses (``pip install '.[browser]' &&
playwright install chromium``); the import is lazy and :func:`available` lets callers
degrade gracefully when it's absent (e.g. a slim server image).

The compliance report goes through the same path (:func:`render_compliance_pdf`),
so an auditor-facing PDF is one call away from the HTML they already have.
"""

from __future__ import annotations

from html import escape
from typing import TYPE_CHECKING

from .html_report import render_html
from .model import ScanReport

if TYPE_CHECKING:
    from .compliance.model import ComplianceReport

_DEFAULT_FOOTER_BRAND = "NovaScan"


def _pdf_opts(footer_brand: str) -> dict:
    return {
        "format": "A4",
        "print_background": True,
        "margin": {"top": "14mm", "bottom": "16mm", "left": "12mm", "right": "12mm"},
        "display_header_footer": True,
        "header_template": "<div></div>",
        "footer_template": (
            '<div style="font-size:8px;color:#94a3b8;width:100%;padding:0 12mm;'
            'display:flex;justify-content:space-between">'
            f"<span>{escape(footer_brand)} — Authorized security testing only</span>"
            '<span class="pageNumber"></span>/<span class="totalPages"></span></div>'
        ),
    }


#: Kept for callers that read the default options (tests, docs).
_PDF_OPTS = _pdf_opts(_DEFAULT_FOOTER_BRAND)


def available() -> bool:
    try:
        import playwright.async_api  # noqa: F401
    except Exception:  # noqa: BLE001
        return False
    return True


async def render_pdf(report: ScanReport) -> bytes:
    """Render ``report`` to PDF bytes. Requires Chromium (see module docstring).

    The page footer carries the white-label ``org_name`` when the report has one."""
    return await html_to_pdf(render_html(report), footer_brand=report.brand_name)


async def render_compliance_pdf(
    report: ComplianceReport, *, main_report_href: str = ""
) -> bytes:
    """Render a compliance report to PDF through the same Chromium path.

    ``main_report_href`` is forwarded to the HTML renderer so the per-control
    finding links point at the main report file rather than at the PDF itself."""
    # Lazy: reports.compliance imports reports.model, and this module is imported
    # by the reports package __init__ — a top-level import would be circular.
    from .compliance.html_report import render_compliance_html

    html = render_compliance_html(report, main_report_href=main_report_href)
    return await html_to_pdf(html, footer_brand=report.scan.brand_name)


async def html_to_pdf(html: str, *, footer_brand: str = _DEFAULT_FOOTER_BRAND) -> bytes:
    from playwright.async_api import async_playwright

    async with async_playwright() as p:
        browser = await p.chromium.launch()
        try:
            page = await browser.new_page()
            await page.set_content(html, wait_until="load")
            return await page.pdf(**_pdf_opts(footer_brand or _DEFAULT_FOOTER_BRAND))
        finally:
            await browser.close()
