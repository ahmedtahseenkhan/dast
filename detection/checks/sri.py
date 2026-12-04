"""Passive check: external scripts / stylesheets loaded without Subresource Integrity.

An external ``<script src>`` or ``<link rel=stylesheet href>`` without an
``integrity`` attribute means the page trusts whatever the third party (or a MITM
on a plaintext hop) serves. Flags one finding per page, listing the resources.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from scanner.transport import HttpTransaction

from ..cvss import WEAK_HARDENING
from ..engine import Finding, Severity
from ._reader_text import page_markup
from .base import PassiveCheck

_SCRIPT = re.compile(r"<script\b[^>]*>", re.IGNORECASE)
_LINK = re.compile(r"<link\b[^>]*>", re.IGNORECASE)
_SRC = re.compile(r"""\bsrc\s*=\s*['"]?([^'"\s>]+)""", re.IGNORECASE)
_HREF = re.compile(r"""\bhref\s*=\s*['"]?([^'"\s>]+)""", re.IGNORECASE)
_REL_STYLE = re.compile(r"""\brel\s*=\s*['"]?[^'">]*stylesheet""", re.IGNORECASE)
_HAS_INTEGRITY = re.compile(r"\bintegrity\s*=", re.IGNORECASE)


#: Third-party resources whose content changes by design, so no integrity hash can
#: stay valid: Google Fonts serves different CSS to each browser (it was reported on
#: a site that can do nothing about it); the others are loaders their vendors update
#: in place and tell sites not to pin or self-host. (host, path prefix).
_NO_SRI_POSSIBLE: tuple[tuple[str, str], ...] = (
    ("fonts.googleapis.com", "/"),
    # Bunny Fonts, the Google Fonts drop-in Laravel's starter pages load by default: the
    # same generated, per-request CSS (a clean Laravel app was reported on every page).
    ("fonts.bunny.net", "/"),
    ("maps.googleapis.com", "/maps/api/js"),
    ("www.googletagmanager.com", "/"),
    ("www.google-analytics.com", "/"),
    ("js.stripe.com", "/"),
    ("www.google.com", "/recaptcha/"),
    ("www.gstatic.com", "/recaptcha/"),
    ("www.recaptcha.net", "/recaptcha/"),
    ("challenges.cloudflare.com", "/turnstile/"),
    ("js.hcaptcha.com", "/"),
    ("connect.facebook.net", "/"),
    ("use.typekit.net", "/"),
)


def _sri_possible(url: str) -> bool:
    parts = urlsplit(url if not url.startswith("//") else "https:" + url)
    host = (parts.hostname or "").lower()
    path = parts.path or "/"
    return not any(host == h and path.startswith(prefix) for h, prefix in _NO_SRI_POSSIBLE)


def _is_external(url: str, page_host: str) -> bool:
    if url.startswith("//"):
        return True
    parts = urlsplit(url)
    if parts.scheme in ("http", "https") and parts.netloc:
        return parts.netloc != page_host
    return False  # relative / same-origin path


class SriCheck(PassiveCheck):
    check_id = "missing-sri"
    name = "Unverifiable subresource integrity"
    cwe = "CWE-353"
    also_emits = ("missing-sri-script", "missing-sri-stylesheet")
    owasp = "A08:2021 Software and Data Integrity Failures"
    severity = Severity.LOW
    cvss = WEAK_HARDENING

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        if "html" not in tx.response_headers.get("content-type", "html").lower():
            return []
        page_host = urlsplit(tx.url).netloc
        # Read the markup with comments (and script/style *contents*) stripped: a
        # <script src=…> inside an HTML comment is not loaded by the browser, so it
        # carries no SRI risk — select2 commented out on a Laravel app was reported.
        markup = page_markup(tx)
        scripts = self._collect(_SCRIPT, _SRC, markup, page_host)
        styles = self._collect_styles(markup, page_host)
        findings: list[Finding] = []
        if scripts:
            findings.append(self._finding(tx, "script", scripts))
        if styles:
            findings.append(self._finding(tx, "stylesheet", styles))
        return findings

    def _collect(self, tag: re.Pattern, attr: re.Pattern, html: str, host: str) -> list[str]:
        out = []
        for m in tag.finditer(html):
            frag = m.group(0)
            if _HAS_INTEGRITY.search(frag):
                continue
            src = attr.search(frag)
            if src and _is_external(src.group(1), host) and _sri_possible(src.group(1)):
                out.append(src.group(1))
        return out

    def _collect_styles(self, html: str, host: str) -> list[str]:
        out = []
        for m in _LINK.finditer(html):
            frag = m.group(0)
            if not _REL_STYLE.search(frag) or _HAS_INTEGRITY.search(frag):
                continue
            href = _HREF.search(frag)
            if href and _is_external(href.group(1), host) and _sri_possible(href.group(1)):
                out.append(href.group(1))
        return out

    def _finding(self, tx: HttpTransaction, kind: str, resources: list[str]) -> Finding:
        title = (
            "Unverifiable script integrity"
            if kind == "script"
            else "Unverifiable integrity of the style sheet"
        )
        return Finding(
            check_id=f"{self.check_id}-{kind}",
            title=title,
            severity=Severity.LOW,
            confidence=0.9,
            cwe=self.cwe,
            target_url=tx.url,
            location="body",
            method=tx.method,
            owasp=self.owasp,
            evidence={"resources_without_integrity": resources[:20], "count": len(resources)},
            remediation=(
                "Add a Subresource Integrity (integrity=\"sha384-…\") attribute and "
                "crossorigin to external <script>/<link> tags so a tampered resource "
                "is rejected by the browser."
            ),
            verified=True,  # the tags without integrity= are in the markup
        )
