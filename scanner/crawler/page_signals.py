"""Pure signals read off a fetched page that change how a scan's result should be read.

Two situations turn a scan into a confident-looking blank: the seed is a JavaScript
single-page app fetched without a browser (the raw HTML has a mount point and no
links, so the crawler stops at page one), or the "page" is a WAF's bot-challenge
interstitial (Cloudflare's "Just a moment…", Akamai's reference page, Imperva's
incident page) rather than the application. Both produce a plausible report about
the wrong thing. These detectors are heuristics, network-free and cheap, and feed
coverage warnings — never findings.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

_ANCHOR_RE = re.compile(r"<a\b[^>]*\bhref\s*=\s*['\"]?(?!#|javascript:)([^'\"\s>]+)", re.I)
_MOUNT_RE = re.compile(
    r"<(?:div|main|section|body)\b[^>]*\bid\s*=\s*['\"](?:root|app|__next|__nuxt|"
    r"main|application|spa|q-app|svelte)['\"]",
    re.I,
)
_FRAMEWORK_RE = re.compile(
    r"data-reactroot|data-react-helmet|ng-app|ng-version|data-v-app|__NEXT_DATA__|"
    r"__NUXT__|window\.__INITIAL_STATE__|<app-root|<router-outlet|data-server-rendered|"
    r"_app\.js|/static/js/main\.[0-9a-f]+\.js|/assets/index-[0-9a-zA-Z_-]+\.js|"
    r"runtime\.[0-9a-f]+\.js|chunk\.js|<script[^>]+type\s*=\s*['\"]module['\"]",
    re.I,
)
_SCRIPT_SRC_RE = re.compile(r"<script\b[^>]*\bsrc\s*=", re.I)


def looks_like_spa(html: str) -> bool:
    """True when the raw HTML is a client-rendered shell: a framework mount point or
    bundle signature, external scripts, and almost no real links to follow."""
    if not html:
        return False
    head = html[:200_000]  # a shell is small; never scan a multi-MB body
    anchors = {m.group(1) for m in _ANCHOR_RE.finditer(head)}
    if len(anchors) > 3:
        return False
    has_scripts = _SCRIPT_SRC_RE.search(head) is not None
    framework = _MOUNT_RE.search(head) is not None or _FRAMEWORK_RE.search(head) is not None
    return has_scripts and framework


# (vendor, header-based test, body-based test). Body tests are case-insensitive substrings.
_CHALLENGE_BODY: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Cloudflare", ("challenge-platform", "cf-chl-", "just a moment...", "cf_chl_opt",
                    "checking your browser before accessing", "cf-browser-verification")),
    ("Akamai", ("akamai bot manager", "_abck", "reference #18.", "reference&#32;&#35;18")),
    ("Imperva", ("incapsula incident id", "_incapsula_resource", "visid_incap")),
    ("AWS WAF", ("awswaf", "aws-waf-token", "challenge.js\" async")),
    ("DataDome", ("datadome", "captcha-delivery.com")),
    ("PerimeterX", ("_pxhc", "px-captcha", "perimeterx")),
)


def detect_challenge(status: int, headers: Mapping[str, str], body: str) -> str | None:
    """The WAF/bot-mitigation vendor whose challenge page this response is, or None.

    A challenge is asserted only on the vendor's own markers, never on a bare 403 —
    a locked-down page is not an interstitial. The header check is authoritative
    (Cloudflare sets ``cf-mitigated: challenge``); body markers cover vendors that
    do not label the response."""
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    if lower.get("cf-mitigated", "").lower() == "challenge":
        return "Cloudflare"
    if "x-datadome" in lower and status in (401, 403):
        return "DataDome"
    text = (body or "")[:100_000].lower()
    if not text:
        return None
    for vendor, markers in _CHALLENGE_BODY:
        if any(m in text for m in markers):
            # Cloudflare markers appear on real pages that merely embed its scripts;
            # require the interstitial's status or its title to avoid flagging them.
            interstitial = status in (403, 429, 503) or "just a moment" in text
            if vendor == "Cloudflare" and not interstitial:
                continue
            return vendor
    return None


__all__ = ["detect_challenge", "looks_like_spa"]
