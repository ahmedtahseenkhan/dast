"""Share-link token helpers — minting, hashing, expiry clamping, public headers."""

from __future__ import annotations

import hashlib
from datetime import timedelta

import pytest

from reports.share import (
    SHARE_CSP,
    clamp_expiry,
    constant_time_matches,
    hash_share_token,
    new_share_token,
    share_response_headers,
)


def test_new_token_is_urlsafe_and_hash_matches() -> None:
    token, token_hash = new_share_token()
    assert len(token) >= 43
    assert all(c.isalnum() or c in "-_" for c in token)
    assert token_hash == hashlib.sha256(token.encode()).hexdigest()
    assert len(token_hash) == 64


def test_tokens_are_unique() -> None:
    assert len({new_share_token()[0] for _ in range(50)}) == 50


def test_hash_is_deterministic() -> None:
    assert hash_share_token("abc") == hash_share_token("abc")
    assert hash_share_token("abc") != hash_share_token("abd")


def test_constant_time_matches() -> None:
    token, token_hash = new_share_token()
    assert constant_time_matches(token, token_hash)
    assert constant_time_matches(token, token_hash.upper())
    assert not constant_time_matches(token + "x", token_hash)
    assert not constant_time_matches("", token_hash)
    assert not constant_time_matches(token, "")
    assert not constant_time_matches(None, token_hash)  # type: ignore[arg-type]
    assert not constant_time_matches(token, "ünïcode")


@pytest.mark.parametrize(
    ("requested", "expected"),
    [
        (24, timedelta(hours=24)),
        (0, timedelta(hours=1)),
        (-5, timedelta(hours=1)),
        (10_000, timedelta(hours=720)),
        (1.5, timedelta(hours=1.5)),
        (None, timedelta(hours=168)),
        (float("inf"), timedelta(hours=720)),
    ],
)
def test_clamp_expiry(requested, expected) -> None:
    assert clamp_expiry(requested) == expected


def test_clamp_expiry_custom_bounds_and_errors() -> None:
    assert clamp_expiry(100, max_hours=48) == timedelta(hours=48)
    assert clamp_expiry(1, min_hours=6) == timedelta(hours=6)
    assert clamp_expiry(None, max_hours=24) == timedelta(hours=24)
    for bad in ("24", True, float("nan"), [1]):
        with pytest.raises(ValueError):
            clamp_expiry(bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        clamp_expiry(5, min_hours=10, max_hours=5)


def test_html_headers_are_strict() -> None:
    h = share_response_headers("html")
    assert h["Content-Security-Policy"] == SHARE_CSP
    csp = h["Content-Security-Policy"]
    for directive in (
        "default-src 'none'", "style-src 'unsafe-inline'", "img-src data: https:",
        "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'",
    ):
        assert directive in csp
    assert "script-src" not in csp
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "no-referrer"
    assert h["Cache-Control"] == "no-store"
    assert h["X-Robots-Tag"].startswith("noindex")
    assert "Content-Disposition" not in h


def test_pdf_and_json_are_attachments() -> None:
    assert share_response_headers("PDF")["Content-Disposition"] == (
        'attachment; filename="novascan-report.pdf"'
    )
    assert share_response_headers("json", filename="scan 42.json")["Content-Disposition"] == (
        'attachment; filename="scan-42.json"'
    )


def test_filename_cannot_inject_header() -> None:
    cd = share_response_headers("pdf", filename='x"\r\nSet-Cookie: a=b')["Content-Disposition"]
    assert "\r" not in cd and "\n" not in cd and cd.count('"') == 2
    assert share_response_headers("pdf", filename="../..")["Content-Disposition"].endswith(
        'filename="novascan-report.pdf"'
    )


def test_unknown_format() -> None:
    with pytest.raises(ValueError):
        share_response_headers("xml")
