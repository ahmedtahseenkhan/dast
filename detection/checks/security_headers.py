"""Passive check: missing / weak security headers and insecure cookies.

Deterministic → confidence 1.0, no verification pass needed. Emits at most two
findings per endpoint (one for headers, one for cookies) to stay low-noise.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from scanner.transport import HttpTransaction

from ..cvss import WEAK_HARDENING
from ..engine import Finding, Severity
from .base import PassiveCheck

_REMEDIATION = (
    "Set the missing response headers at the edge (reverse proxy / framework "
    "middleware). At minimum: Content-Security-Policy, Strict-Transport-Security "
    "(HTTPS), X-Content-Type-Options: nosniff, and a framing policy "
    "(X-Frame-Options or CSP frame-ancestors)."
)
_COOKIE_REMEDIATION = (
    "Set Secure, HttpOnly, and SameSite attributes on session cookies. Secure "
    "prevents transport over plaintext; HttpOnly blocks JS access; SameSite "
    "mitigates CSRF."
)


class SecurityHeadersCheck(PassiveCheck):
    check_id = "security-headers"
    name = "Missing or weak security headers"
    cwe = "CWE-693"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = WEAK_HARDENING

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        findings: list[Finding] = []
        h = tx.response_headers  # already lower-cased by the executor
        is_https = urlsplit(tx.url).scheme == "https"

        missing: list[str] = []
        if "content-security-policy" not in h:
            missing.append("Content-Security-Policy")
        if is_https and "strict-transport-security" not in h:
            missing.append("Strict-Transport-Security")
        if h.get("x-content-type-options", "").lower() != "nosniff":
            missing.append("X-Content-Type-Options: nosniff")
        csp = h.get("content-security-policy", "")
        if "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
            missing.append("X-Frame-Options / CSP frame-ancestors")
        if "referrer-policy" not in h:
            missing.append("Referrer-Policy")
        if "permissions-policy" not in h:
            missing.append("Permissions-Policy")
        if "content-type" not in h:
            missing.append("Content-Type")

        if missing:
            # Missing security headers are configuration hygiene, not directly
            # exploitable — always rated Low so the summary reserves Medium/High
            # for verified, exploitable findings (SQLi, XSS, cmdi, SSTI, SSRF).
            findings.append(
                Finding(
                    check_id=self.check_id,
                    title="Missing or weak security headers",
                    severity=Severity.LOW,
                    confidence=1.0,
                    cwe=self.cwe,
                    target_url=tx.url,
                    location="header",
                    method=tx.method,
                    owasp=self.owasp,
                    evidence={"missing": missing, "present_headers": sorted(h.keys())},
                    remediation=_REMEDIATION,
                    verified=True,  # observed absence in the response headers
                )
            )

        cookie_issue = self._cookie_issue(h.get("set-cookie", ""))
        if cookie_issue:
            findings.append(
                Finding(
                    check_id="insecure-cookie",
                    title="Cookie set without recommended security attributes",
                    severity=Severity.LOW,
                    confidence=1.0,
                    cwe="CWE-614",
                    target_url=tx.url,
                    location="cookie",
                    method=tx.method,
                    owasp=self.owasp,
                    evidence={"missing_attributes": cookie_issue},
                    remediation=_COOKIE_REMEDIATION,
                    verified=True,
                )
            )
        return findings

    def _cookie_issue(self, set_cookie: str) -> list[str]:
        if not set_cookie:
            return []
        low = set_cookie.lower()
        missing = []
        if "secure" not in low:
            missing.append("Secure")
        if "httponly" not in low:
            missing.append("HttpOnly")
        if "samesite" not in low:
            missing.append("SameSite")
        return missing
