"""Open redirect past a substring/prefix allow-list (recall suite, 2026-11-28: OWASP
Juice Shop's /redirect?to= checks only that the URL *contains* an allowed one)."""

from __future__ import annotations

from urllib.parse import urlsplit

from detection.payloads.redirect import MARKER_HOST, allowlist_bypass_payloads


def test_bypasses_carry_the_allowed_url_but_lead_to_our_host() -> None:
    allowed = "https://github.com/juice-shop/juice-shop"
    payloads = allowlist_bypass_payloads(allowed)
    assert len(payloads) == 3
    for p in payloads:
        assert urlsplit(p).hostname == MARKER_HOST
    assert any(allowed in p for p in payloads)          # passes url.includes(allowed)
    assert any("github.com@" in p for p in payloads)    # passes startswith(host)


def test_no_bypass_without_an_absolute_url_to_build_on() -> None:
    for observed in ("", "/home", "dashboard", "javascript:alert(1)"):
        assert allowlist_bypass_payloads(observed) == ()
