"""Report email delivery — message assembly, oversized attachments, SMTP, summary body."""

from __future__ import annotations

import smtplib
import threading
from datetime import UTC, datetime

import pytest

from integrations.report_delivery import (
    LINK_PLACEHOLDER,
    OMITTED_HEADER,
    DeliveryResult,
    build_report_email,
    deliver_report,
    fill_link_placeholder,
    render_report_summary,
)


def _email(**kw):
    base = dict(
        subject="Scan report", recipients=["a@example.com"], from_addr="scan@novascan.io",
        body_text="hello", body_html="<html><body><p>hello</p></body></html>",
        attachments=[("report.pdf", b"%PDF-1.7 small", "application/pdf")],
    )
    base.update(kw)
    return build_report_email(**base)


def _texts(msg) -> dict[str, str]:
    return {
        p.get_content_subtype(): p.get_content()
        for p in msg.walk()
        if p.get_content_maintype() == "text" and not p.get_filename()
    }


def test_builds_multipart_with_attachment() -> None:
    msg = _email(recipients=["a@example.com", "A@example.com", "Bob <b@example.com>"])
    assert msg["Subject"] == "Scan report"
    assert msg["To"] == "a@example.com, Bob <b@example.com>"
    atts = list(msg.iter_attachments())
    assert len(atts) == 1
    assert atts[0].get_filename() == "report.pdf"
    assert atts[0].get_content_type() == "application/pdf"
    assert atts[0].get_content() == b"%PDF-1.7 small"
    assert set(_texts(msg)) == {"plain", "html"}
    assert OMITTED_HEADER not in msg


def test_oversized_attachment_replaced_by_note_and_placeholder() -> None:
    big = b"x" * 2_000
    msg = _email(
        attachments=[
            ("report.pdf", big, "application/pdf"), ("data.json", b"{}", "application/json"),
        ],
        max_attachment_bytes=1_000,
    )
    names = [a.get_filename() for a in msg.iter_attachments()]
    assert names == ["data.json"]
    assert msg[OMITTED_HEADER] == "report.pdf"
    texts = _texts(msg)
    assert "report.pdf (2 KB)" in texts["plain"] and LINK_PLACEHOLDER in texts["plain"]
    assert LINK_PLACEHOLDER in texts["html"] and texts["html"].rstrip().endswith("</html>")

    fill_link_placeholder(msg, "https://nova.example/r?a=1&b=2")
    texts = _texts(msg)
    assert "https://nova.example/r?a=1&b=2" in texts["plain"]
    assert 'href="https://nova.example/r?a=1&amp;b=2"' in texts["html"]
    assert LINK_PLACEHOLDER not in texts["plain"] + texts["html"]
    with pytest.raises(ValueError):
        fill_link_placeholder(msg, "javascript:alert(1)")


def test_text_only_message() -> None:
    msg = _email(body_html=None, attachments=None)
    assert msg.get_content_type() == "text/plain"


@pytest.mark.parametrize(
    "kw",
    [
        {"recipients": []},
        {"recipients": ["not-an-address"]},
        {"recipients": ["a@example.com\r\nBcc: evil@example.com"]},
        {"subject": "hi\nBcc: evil@example.com"},
        {"from_addr": "nobody"},
        {"attachments": [("a\r\n.pdf", b"x", "application/pdf")]},
    ],
)
def test_rejects_bad_input(kw) -> None:
    with pytest.raises(ValueError):
        _email(**kw)


_CONFIG = {
    "host": "smtp.example.com", "port": 587, "username": "mailer-bot",
    "password": "hunter2-secret", "starttls": True, "from_addr": "scan@novascan.io",
}


async def test_deliver_runs_send_in_thread() -> None:
    calls = []

    def send(config, message):
        calls.append((config["host"], message["To"], threading.current_thread()))

    msg = _email(recipients=["a@example.com", "b@example.com"])
    result = await deliver_report(_CONFIG, msg, send=send)
    assert result == DeliveryResult(True, "sent to 2 recipient(s) via smtp.example.com")
    assert calls[0][2] is not threading.main_thread()


async def test_deliver_never_raises_and_redacts() -> None:
    def send(config, message):
        raise smtplib.SMTPAuthenticationError(535, b"bad login mailer-bot/hunter2-secret")

    result = await deliver_report(_CONFIG, _email(), send=send)
    assert result.ok is False
    assert "SMTPAuthenticationError" in result.detail
    assert "hunter2-secret" not in result.detail and "mailer-bot" not in result.detail

    missing = await deliver_report({"port": 25}, _email(), send=send)
    assert missing == DeliveryResult(False, "SMTP config is missing 'host'")


async def test_deliver_with_real_smtp_function_connection_refused() -> None:
    config = {"host": "127.0.0.1", "port": 1, "starttls": False, "timeout": 2}
    result = await deliver_report(config, _email())
    assert result.ok is False and result.detail


def test_summary_escapes_target_and_drops_bad_links() -> None:
    text, html = render_report_summary(
        {"target": "<script>alert(1)</script>.example", "finished_at": datetime(
            2026, 9, 17, 10, 30, tzinfo=UTC)},
        {"critical": 1, "high": 2, "low": 3, "total": 999},
        scan_url="https://nova.example/scans/1?x=1&y=\"2\"",
        share_url="javascript:alert(1)",
        since_last={"new": 2, "fixed": 4, "regressed": 1},
    )
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "found 6 issue(s), 3 of them critical or high" in text
    assert "By severity: 1 critical, 2 high, 3 low." in text
    assert "Since the last scan: 2 new, 4 fixed, 1 came back." in text
    assert "2026-09-17T10:30+00:00" in text
    assert 'href="https://nova.example/scans/1?x=1&amp;y=&quot;2&quot;"' in html
    assert "javascript:" not in html and "javascript:" not in text
    assert "Read-only report link" not in text


def test_summary_clean_scan_and_no_since_last() -> None:
    text, html = render_report_summary(
        {"seed_url": "https://app.example.com/"}, {}, scan_url=None,
        share_url="https://nova.example/share/tok", since_last=None,
    )
    assert text.startswith("The scan of https://app.example.com/ found no vulnerabilities.")
    assert "Since the last scan" not in text
    assert "Read-only report link: https://nova.example/share/tok" in text
    assert 'href="https://nova.example/share/tok"' in html


def test_summary_medium_only() -> None:
    text, _ = render_report_summary(
        {"target": "t"}, {"medium": "2"}, scan_url=None, share_url=None, since_last=None
    )
    assert "found 2 issue(s), none critical or high." in text
