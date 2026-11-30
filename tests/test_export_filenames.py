"""Every export is named novascan-<target>-<what>-<when> (reports/filenames.py):
the product, the scanned host, the document, and when the scan started, never an
internal name or a bare scan id."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace

from reports.filenames import disposition, export_filename, target_label

STARTED = datetime(2026, 11, 29, 18, 4, tzinfo=UTC)


def _report(target: str | None, seed: str = "https://app.example.com/login") -> SimpleNamespace:
    return SimpleNamespace(target=target, seed_url=seed, started_at=STARTED)


def test_the_name_carries_product_target_document_and_time() -> None:
    assert export_filename(_report("app.example.com"), "report", "html") == (
        "novascan-app.example.com-report-2026-11-29-1804.html")
    assert export_filename(_report("app.example.com"), "compliance", ".pdf") == (
        "novascan-app.example.com-compliance-2026-11-29-1804.pdf")


def test_the_host_comes_from_the_seed_when_the_target_is_a_url_or_missing() -> None:
    assert target_label(None, "https://shop.example.com:8443/a?b=1") == "shop.example.com"
    assert target_label("https://api.example.com/v1", None) == "api.example.com"
    assert target_label("", "") == "scan"


def test_nothing_unsafe_reaches_the_header() -> None:
    name = export_filename(_report('evil"; x=1\r\n'), "report", "json")
    assert '"' not in name and "\r" not in name and "\n" not in name and " " not in name
    assert name.startswith("novascan-") and "dast" not in name


def test_without_a_start_time_there_is_no_stamp() -> None:
    report = SimpleNamespace(target="app.example.com", seed_url="", started_at=None)
    assert export_filename(report, "report", "json") == "novascan-app.example.com-report.json"


def test_disposition_inline_or_attachment() -> None:
    assert disposition("a.html", attachment=False) == 'inline; filename="a.html"'
    assert disposition("a.pdf") == 'attachment; filename="a.pdf"'
