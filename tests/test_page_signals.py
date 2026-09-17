"""Seed-page signals: SPA shells and WAF bot-challenge interstitials (pure)."""

from __future__ import annotations

from scanner.crawler.page_signals import detect_challenge, looks_like_spa

_REACT_SHELL = """<!doctype html><html><head><title>App</title>
<script defer src="/static/js/main.3f2a9c1e.js"></script></head>
<body><noscript>You need to enable JavaScript.</noscript><div id="root"></div></body></html>"""

_NEXT_SHELL = """<html><body><div id="__next"><div class="hero"></div></div>
<script id="__NEXT_DATA__" type="application/json">{}</script>
<script src="/_next/static/chunks/main-abc.js"></script></body></html>"""

_SERVER_PAGE = """<html><body><h1>Shop</h1><script src="/js/analytics.js"></script>
<a href="/products">Products</a><a href="/about">About</a><a href="/contact">Contact</a>
<a href="/blog">Blog</a><a href="/login">Login</a></body></html>"""


def test_react_and_next_shells_are_spas() -> None:
    assert looks_like_spa(_REACT_SHELL)
    assert looks_like_spa(_NEXT_SHELL)


def test_server_rendered_page_with_links_is_not_a_spa() -> None:
    assert not looks_like_spa(_SERVER_PAGE)
    assert not looks_like_spa("")
    # A mount point alone, with no scripts, is just an empty div.
    assert not looks_like_spa('<html><body><div id="root"></div></body></html>')


def test_cloudflare_challenge_detected_by_header_or_body() -> None:
    assert detect_challenge(403, {"cf-mitigated": "challenge"}, "") == "Cloudflare"
    body = "<title>Just a moment...</title><script src='/cdn-cgi/challenge-platform/h/b'>"
    assert detect_challenge(503, {"Server": "cloudflare"}, body) == "Cloudflare"
    # A normal page that merely embeds Cloudflare's script is not an interstitial.
    normal = "<html><body>Welcome<script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js'>"
    assert detect_challenge(200, {}, normal) is None


def test_other_vendors_and_plain_403() -> None:
    assert detect_challenge(403, {}, "<h1>Access Denied</h1>Reference #18.abc") == "Akamai"
    assert detect_challenge(403, {}, "Incapsula incident ID: 123") == "Imperva"
    # A locked-down page is not a challenge.
    assert detect_challenge(403, {}, "<h1>Forbidden</h1>") is None
