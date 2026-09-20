"""Read-only share links for a report — token minting, expiry clamping, response headers.

A share link hands a report to someone without a NovaScan account. The contract:

* The **token** is shown to the user exactly once (in the link). Only its SHA-256
  hex digest is stored; lookups hash the presented token and compare digests in
  constant time, so a database leak does not leak working links.
* **Expiry** is always bounded: the caller asks for a lifetime in hours and
  :func:`clamp_expiry` pins it into ``[min_hours, max_hours]``.
* The public response is served with :func:`share_response_headers`, a strict
  header set: no scripts, no framing, no referrer leakage, no caching, no indexing.

Everything here is pure; persistence and routing live in the API layer.

Call surface::

    new_share_token() -> tuple[str, str]                       # (token, token_hash)
    hash_share_token(token: str) -> str                        # sha256 hex, 64 chars
    constant_time_matches(token: str, token_hash: str) -> bool
    clamp_expiry(expires_in_hours: float | int | None, *, max_hours: int = 720,
                 min_hours: int = 1, default_hours: int = 168) -> timedelta
    share_response_headers(format: str, *, filename: str = "novascan-report")
        -> dict[str, str]                                      # format: html | pdf | json
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
from datetime import timedelta

#: Bytes of entropy in a share token (``secrets.token_urlsafe(32)`` → 43 chars).
TOKEN_BYTES = 32

SHARE_FORMATS = ("html", "pdf", "json")

#: CSP for a public report. The HTML report is self-contained (inline CSS, data: or
#: https: images such as a white-label logo) and needs no script at all.
SHARE_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data: https:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

_EXTENSIONS = {"pdf": "pdf", "json": "json"}
_SAFE_FILENAME = re.compile(r"[^A-Za-z0-9._-]+")


def hash_share_token(token: str) -> str:
    """SHA-256 hex digest of a share token — the only form that is ever stored."""
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def new_share_token() -> tuple[str, str]:
    """Mint a fresh token. Returns ``(token, token_hash)``; persist only the hash."""
    token = secrets.token_urlsafe(TOKEN_BYTES)
    return token, hash_share_token(token)


def constant_time_matches(token: str, token_hash: str) -> bool:
    """Whether ``token`` hashes to ``token_hash``, compared in constant time.

    False (never an exception) for empty or non-string inputs.
    """
    if not isinstance(token, str) or not isinstance(token_hash, str):
        return False
    if not token or not token_hash:
        return False
    return hmac.compare_digest(
        hash_share_token(token).encode("ascii"), token_hash.strip().lower().encode("utf-8")
    )


def clamp_expiry(
    expires_in_hours: float | int | None,
    *,
    max_hours: int = 720,
    min_hours: int = 1,
    default_hours: int = 168,
) -> timedelta:
    """Bound a requested link lifetime to ``[min_hours, max_hours]``.

    ``None`` means "no preference" and yields ``default_hours`` (also clamped).
    Non-numeric input, booleans and NaN raise ``ValueError``; +/-infinity clamp.
    """
    if min_hours <= 0 or max_hours < min_hours:
        raise ValueError("need 0 < min_hours <= max_hours")
    if expires_in_hours is None:
        expires_in_hours = default_hours
    if isinstance(expires_in_hours, bool) or not isinstance(expires_in_hours, (int, float)):
        raise ValueError("expires_in_hours must be a number of hours")
    hours = float(expires_in_hours)
    if math.isnan(hours):
        raise ValueError("expires_in_hours must be a number of hours")
    hours = min(max(hours, float(min_hours)), float(max_hours))
    return timedelta(hours=hours)


def share_response_headers(format: str, *, filename: str = "novascan-report") -> dict[str, str]:
    """Strict response headers for a publicly shared report.

    ``format`` is ``html``, ``pdf`` or ``json`` (case-insensitive; ``ValueError``
    otherwise). PDF and JSON are served as downloads (``Content-Disposition:
    attachment``) with ``filename`` sanitised to ``[A-Za-z0-9._-]`` and the right
    extension; HTML is rendered inline. ``Content-Type`` is not included — the
    response class sets it.
    """
    fmt = str(format or "").strip().lower()
    if fmt not in SHARE_FORMATS:
        raise ValueError(f"unknown share format {format!r}; expected one of {SHARE_FORMATS}")
    headers = {
        "Content-Security-Policy": SHARE_CSP,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
        "X-Robots-Tag": "noindex, nofollow",
        "X-Frame-Options": "DENY",
        "Cross-Origin-Resource-Policy": "same-origin",
    }
    if fmt in _EXTENSIONS:
        ext = _EXTENSIONS[fmt]
        stem = _SAFE_FILENAME.sub("-", str(filename or "")).strip(".-") or "novascan-report"
        stem = stem[:100]
        if stem.lower().endswith(f".{ext}"):
            stem = stem[: -(len(ext) + 1)] or "novascan-report"
        headers["Content-Disposition"] = f'attachment; filename="{stem}.{ext}"'
    return headers


__all__ = [
    "SHARE_CSP",
    "SHARE_FORMATS",
    "TOKEN_BYTES",
    "clamp_expiry",
    "constant_time_matches",
    "hash_share_token",
    "new_share_token",
    "share_response_headers",
]
