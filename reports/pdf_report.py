"""PDF report — render the self-contained HTML report to PDF via headless Chromium.

Reusing the HTML renderer means the PDF matches the on-screen report exactly (badges,
grouping, By-type / By-OWASP panels) with zero second layout to maintain. Chromium is
the same optional dependency the dynamic crawler uses (``pip install '.[browser]' &&
playwright install chromium``); the import is lazy and :func:`available` lets callers
degrade gracefully when it's absent (e.g. a slim server image).
"""

from __future__ import annotations

from .html_report import render_html
from .model import ScanReport

_PDF_OPTS = {
    "format": "A4",
    "print_background": True,
    "margin": {"top": "14mm", "bottom": "16mm", "left": "12mm", "right": "12mm"},
    "display_header_footer": True,
    "header_template": "<div></div>",
    "footer_template": (
        '<div style="font-size:8px;color:#94a3b8;width:100%;padding:0 12mm;'
        'display:flex;justify-content:space-between">'
        "<span>DAST Scanner — Authorized security testing only</span>"
        '<span class="pageNumber"></span>/<span class="totalPages"></span></div>'
    ),
}


def available() -> bool:
    try:
        import playwright.async_api  # noqa: F401
    except Exception:  # noqa: BLE001
        return False
    return True


async def render_pdf(report: ScanReport) -> bytes:
    """Render ``report`` to PDF bytes. Requires Chromium (see module docstring)."""
    return await html_to_pdf(render_html(report))


async def html_to_pdf(html: str) -> bytes:
    from playwright.async_api import async_playwright

    async with async_playwright() as p:
        browser = await p.chromium.launch()
        try:
            page = await browser.new_page()
            await page.set_content(html, wait_until="load")
            return await page.pdf(**_PDF_OPTS)
        finally:
            await browser.close()
