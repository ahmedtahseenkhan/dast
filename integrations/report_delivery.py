"""Email a scan report — message assembly, best-effort SMTP delivery, summary body.

Call surface::

    build_report_email(*, subject: str, recipients: list[str], from_addr: str,
                       body_text: str, body_html: str | None = None,
                       attachments: list[tuple[str, bytes, str]] | None = None,
                       max_attachment_bytes: int = 10_000_000) -> EmailMessage
    fill_link_placeholder(message: EmailMessage, url: str) -> EmailMessage
    async deliver_report(config: Mapping, message: EmailMessage, *,
                         send: Callable[[Mapping, EmailMessage], None] = send_via_smtp)
        -> DeliveryResult                          # DeliveryResult(ok: bool, detail: str)
    render_report_summary(report_stats: Mapping, findings_by_severity: Mapping, *,
                          scan_url: str | None, share_url: str | None,
                          since_last: Mapping | None) -> tuple[str, str]   # (text, html)

``config`` is the email notification channel's SMTP config::

    {"host": str, "port"?: int, "username"?: str, "password"?: str,
     "starttls"?: bool (default True), "ssl"?: bool, "from_addr": str, "timeout"?: float}

Attachments larger than ``max_attachment_bytes`` are not attached; the body gains a
note naming them and containing :data:`LINK_PLACEHOLDER`, which the caller replaces
with a download URL via :func:`fill_link_placeholder` (the omitted filenames are also
listed in the ``X-NovaScan-Omitted-Attachments`` header).
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import parseaddr
from html import escape
from typing import Any
from urllib.parse import urlsplit

from .notifications import send_via_smtp

#: Token left in the body where a download link for an omitted attachment belongs.
LINK_PLACEHOLDER = "{{NOVASCAN_REPORT_LINK}}"
OMITTED_HEADER = "X-NovaScan-Omitted-Attachments"

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEV_COLOR = {
    "critical": "#d03b3b", "high": "#ec835a", "medium": "#b7860b", "low": "#4f9dd6",
    "info": "#6b6a66",
}
_MAX_DETAIL = 300


@dataclass(frozen=True)
class DeliveryResult:
    ok: bool
    detail: str


# ------------------------------------------------------------------ building
def _header_safe(value: str, name: str) -> str:
    value = str(value or "")
    if "\r" in value or "\n" in value:
        raise ValueError(f"{name} must not contain line breaks")
    return value


def _address(value: str, name: str) -> str:
    value = _header_safe(value, name).strip()
    _, addr = parseaddr(value)
    if not addr or "@" not in addr or any(c in addr for c in " ,;<>"):
        raise ValueError(f"{name} is not a valid email address")
    return value


def _human_size(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f} MB"
    if n >= 1_000:
        return f"{n / 1_000:.0f} KB"
    return f"{n} B"


def build_report_email(
    *,
    subject: str,
    recipients: list[str],
    from_addr: str,
    body_text: str,
    body_html: str | None = None,
    attachments: list[tuple[str, bytes, str]] | None = None,
    max_attachment_bytes: int = 10_000_000,
) -> EmailMessage:
    """Assemble a multipart report email.

    ``attachments`` are ``(filename, data, mime)`` with ``mime`` like
    ``"application/pdf"``. Recipients are de-duplicated (case-insensitive) in order.
    ``ValueError`` for no recipients, invalid addresses, or line breaks in the
    subject/addresses (header injection). ``body_html`` is trusted as-is — escape
    target-derived strings before passing it (see :func:`render_report_summary`).
    """
    subject = _header_safe(subject, "subject").strip() or "NovaScan report"
    sender = _address(from_addr, "from_addr")
    seen: set[str] = set()
    to: list[str] = []
    for r in recipients or []:
        addr = _address(r, "recipient")
        key = parseaddr(addr)[1].lower()
        if key not in seen:
            seen.add(key)
            to.append(addr)
    if not to:
        raise ValueError("at least one recipient is required")

    kept: list[tuple[str, bytes, str]] = []
    omitted: list[tuple[str, int]] = []
    for filename, data, mime in attachments or []:
        name = _header_safe(filename, "attachment filename").replace("/", "_").strip()
        name = name or "attachment"
        data = bytes(data)
        if len(data) > max_attachment_bytes:
            omitted.append((name, len(data)))
        else:
            kept.append((name, data, mime or "application/octet-stream"))

    text = body_text or ""
    html = body_html
    if omitted:
        names = ", ".join(f"{n} ({_human_size(s)})" for n, s in omitted)
        text += (
            f"\n\nToo large to attach: {names}.\nDownload the report here: {LINK_PLACEHOLDER}\n"
        )
        if html is not None:
            note = (
                f"<p style='font-family:sans-serif'>Too large to attach: {escape(names)}. "
                f"<a href=\"{LINK_PLACEHOLDER}\">Download the report</a>.</p>"
            )
            html = html.replace("</body>", note + "</body>") if "</body>" in html else html + note

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg["X-NovaScan-Event"] = "report.delivery"
    if omitted:
        msg[OMITTED_HEADER] = ", ".join(n for n, _ in omitted)
    msg.set_content(text)
    if html is not None:
        msg.add_alternative(html, subtype="html")
    for name, data, mime in kept:
        maintype, _, subtype = mime.partition("/")
        if not subtype:
            maintype, subtype = "application", "octet-stream"
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return msg


def fill_link_placeholder(message: EmailMessage, url: str) -> EmailMessage:
    """Replace :data:`LINK_PLACEHOLDER` in every text part with ``url`` (in place).

    ``url`` must be http(s); it is HTML-escaped in HTML parts. Returns ``message``.
    """
    parts = urlsplit(str(url or ""))
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("link must be an absolute http(s) URL")
    for part in message.walk():
        if part.get_content_maintype() != "text" or part.get_filename():
            continue
        content = part.get_content()
        if LINK_PLACEHOLDER not in content:
            continue
        subtype = part.get_content_subtype()
        value = escape(url, quote=True) if subtype == "html" else url
        part.set_content(content.replace(LINK_PLACEHOLDER, value), subtype=subtype)
    return message


# ------------------------------------------------------------------ delivery
def _redact(text: str, config: Mapping) -> str:
    for key in ("password", "username"):
        secret = config.get(key)
        if secret and isinstance(secret, str) and len(secret) >= 3:
            text = text.replace(secret, "[redacted]")
    return text


async def deliver_report(
    config: Mapping,
    message: EmailMessage,
    *,
    send: Callable[[Mapping, EmailMessage], None] = send_via_smtp,
) -> DeliveryResult:
    """Send ``message`` over SMTP in a worker thread. Never raises.

    Returns ``DeliveryResult(True, "sent to N recipient(s) via host")`` or
    ``DeliveryResult(False, reason)``; credentials never appear in ``detail``.
    """
    try:
        if not isinstance(config, Mapping) or not config.get("host"):
            return DeliveryResult(False, "SMTP config is missing 'host'")
        host = str(config["host"])
        to = str(message.get("To") or "")
        count = len([a for a in to.split(",") if a.strip()])
        await asyncio.to_thread(send, config, message)
        return DeliveryResult(True, f"sent to {count} recipient(s) via {host}")
    except Exception as exc:  # noqa: BLE001 — delivery is best-effort
        safe_config = config if isinstance(config, Mapping) else {}
        detail = _redact(f"{type(exc).__name__}: {exc}", safe_config)
        if len(detail) > _MAX_DETAIL:
            detail = detail[:_MAX_DETAIL] + "…"
        return DeliveryResult(False, detail)


# ------------------------------------------------------------------ summary body
def _safe_link(url: str | None) -> str | None:
    if not url:
        return None
    parts = urlsplit(str(url))
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    return str(url)


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def render_report_summary(
    report_stats: Mapping,
    findings_by_severity: Mapping,
    *,
    scan_url: str | None,
    share_url: str | None,
    since_last: Mapping | None,
    incomplete: str = "",
) -> tuple[str, str]:
    """Short plain-language email body for a report. Returns ``(text, html)``.

    ``incomplete``: why the scan did not finish (``ScanReport.completeness.reason``),
    or "" when it did. A scan that did not finish is never summarised as having
    found no vulnerabilities (report-claims R36).

    ``report_stats`` (all optional): ``target``, ``seed_url``, ``scan_id``, ``status``,
    ``finished_at`` (datetime or str), ``requests``, ``endpoints``.
    ``findings_by_severity``: ``{"critical": n, "high": n, ...}`` (``total`` ignored —
    recomputed). ``since_last`` (optional, e.g. ``ScanDiff.summary()``): ``new``,
    ``fixed``, ``regressed``. Links that are not absolute http(s) URLs are dropped.
    Every interpolated string is HTML-escaped in the HTML part.
    """
    target = str(report_stats.get("target") or report_stats.get("seed_url") or "your target")
    finished = report_stats.get("finished_at")
    finished_txt = ""
    if finished:
        iso = getattr(finished, "isoformat", None)
        finished_txt = str(iso(timespec="minutes") if callable(iso) else finished)
    counts = {s: _int(findings_by_severity.get(s)) for s in _SEVERITIES}
    total = sum(counts.values())
    urgent = counts["critical"] + counts["high"]

    if total == 0 and incomplete:
        headline = (f"The scan of {target} did not complete, so finding nothing does not "
                    "mean there is nothing to find.")
    elif total == 0:
        headline = f"The scan of {target} found no vulnerabilities."
    elif urgent:
        headline = (
            f"The scan of {target} found {total} issue(s), {urgent} of them critical or high "
            "and worth fixing first."
        )
    else:
        headline = f"The scan of {target} found {total} issue(s), none critical or high."

    breakdown = [f"{counts[s]} {s}" for s in _SEVERITIES if counts[s]]
    change = ""
    if since_last:
        new, fixed, regressed = (_int(since_last.get(k)) for k in ("new", "fixed", "regressed"))
        bits = [f"{new} new", f"{fixed} fixed"]
        if regressed:
            bits.append(f"{regressed} came back")
        not_retested = _int(since_last.get("not_retested"))
        if not_retested:
            bits.append(f"{not_retested} not re-tested")
        change = "Since the last scan: " + ", ".join(bits) + "."

    scan_link = _safe_link(scan_url)
    share_link = _safe_link(share_url)

    lines = [headline]
    if incomplete:
        lines.append(incomplete)
    if breakdown:
        lines.append("By severity: " + ", ".join(breakdown) + ".")
    if change:
        lines.append(change)
    if finished_txt:
        lines.append(f"Finished: {finished_txt}")
    lines.append("")
    if scan_link:
        lines.append(f"Open the scan in NovaScan: {scan_link}")
    if share_link:
        lines.append(f"Read-only report link: {share_link}")
    lines.append("The full report is attached.")
    text = "\n".join(lines) + "\n"

    cells = "".join(
        f"<td style='padding:6px 12px;text-align:center'>"
        f"<div style='font-size:20px;font-weight:bold;color:{_SEV_COLOR[s]}'>{counts[s]}</div>"
        f"<div style='font-size:12px;color:#555'>{escape(s.capitalize())}</div></td>"
        for s in _SEVERITIES
    )
    html_parts = [
        "<html><body style='font-family:sans-serif;color:#1a1a19'>",
        f"<p style='font-size:16px'>{escape(headline)}</p>",
    ]
    if incomplete:
        html_parts.append(f"<p style='color:#8a4b00'>{escape(incomplete)}</p>")
    html_parts.append(f"<table role='presentation'><tr>{cells}</tr></table>")
    if change:
        html_parts.append(f"<p>{escape(change)}</p>")
    if finished_txt:
        html_parts.append(f"<p style='color:#555'>Finished: {escape(finished_txt)}</p>")
    if scan_link:
        html_parts.append(
            f"<p><a href=\"{escape(scan_link, quote=True)}\">Open the scan in NovaScan</a></p>"
        )
    if share_link:
        html_parts.append(
            f"<p><a href=\"{escape(share_link, quote=True)}\">Read-only report link</a></p>"
        )
    html_parts.append("<p style='color:#555'>The full report is attached.</p></body></html>")
    return text, "".join(html_parts)


__all__ = [
    "LINK_PLACEHOLDER",
    "OMITTED_HEADER",
    "DeliveryResult",
    "build_report_email",
    "deliver_report",
    "fill_link_placeholder",
    "render_report_summary",
]
