"""File names for everything a scan exports.

One rule, so a folder of downloads reads at a glance and never carries an internal
name: ``novascan-<target>-<what>-<YYYY-MM-DD-HHMM>.<ext>`` — the product, the host
that was scanned, which document, and when the scan started (UTC).
``novascan-app.example.com-report-2026-11-29-1804.html``.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def target_label(target: str | None, seed_url: str | None = None) -> str:
    """The scanned host, safe in a file name; ``scan`` when there is none."""
    host = (target or "").strip()
    if not host or "/" in host:
        try:
            host = urlsplit(seed_url or host).hostname or host
        except ValueError:
            pass
    host = _UNSAFE.sub("-", host.lower()).strip(".-")
    return host[:80] or "scan"


def export_filename(report: Any, what: str, ext: str) -> str:
    """The download name for ``report`` (a :class:`reports.model.ScanReport`, or
    anything with ``target``, ``seed_url`` and ``started_at``)."""
    label = target_label(getattr(report, "target", None), getattr(report, "seed_url", None))
    when = getattr(report, "started_at", None) or getattr(report, "generated_at", None)
    stamp = f"-{when:%Y-%m-%d-%H%M}" if isinstance(when, datetime) else ""
    what = _UNSAFE.sub("-", what).strip("-")
    return f"novascan-{label}-{what}{stamp}.{ext.lstrip('.')}"


def disposition(filename: str, *, attachment: bool = True) -> str:
    """A Content-Disposition value. ``inline`` keeps a report viewable in the
    browser while still naming the file the UI saves it as."""
    return f'{"attachment" if attachment else "inline"}; filename="{filename}"'
