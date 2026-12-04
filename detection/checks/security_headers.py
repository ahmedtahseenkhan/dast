"""Passive check: missing / weak security headers and insecure cookies.

Deterministic → confidence 1.0, no verification pass needed. Emits one headers
finding per endpoint and one per cookie set without its security attributes; the
orchestrator reports each once per host (detection/aggregation.py).
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from scanner.transport import HttpTransaction, cookie_parts, set_cookies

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
    also_cwes = ("CWE-1004", "CWE-1275", "CWE-614")
    also_emits = ("insecure-cookie",)
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = WEAK_HARDENING

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        findings: list[Finding] = []
        h = tx.response_headers  # already lower-cased by the executor
        is_https = urlsplit(tx.url).scheme == "https"

        # A header is missing only where it does something. A redirect is never
        # rendered, so the page policies (CSP, framing, permissions) do not apply to
        # it, and a response with no body has nothing to type or sniff. "Missing
        # Content-Type" was reported for two sites' login redirects (proof run).
        # HSTS and Referrer-Policy act on a redirect too.
        has_body = bool(tx.text) or h.get("content-length", "0").strip() not in ("", "0")
        rendered = not 300 <= tx.status_code < 400
        missing: list[str] = []
        if rendered and "content-security-policy" not in h:
            # A Report-Only policy is a rollout in progress: say so, rather than call
            # the policy missing (an owner read "missing CSP" as the scan being stale).
            missing.append(
                "Content-Security-Policy (only Report-Only is set: it reports, it does "
                "not block)" if "content-security-policy-report-only" in h
                else "Content-Security-Policy")
        if is_https and "strict-transport-security" not in h:
            missing.append("Strict-Transport-Security")
        if has_body and h.get("x-content-type-options", "").lower() != "nosniff":
            missing.append("X-Content-Type-Options: nosniff")
        csp = h.get("content-security-policy", "")
        if rendered and "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
            missing.append("X-Frame-Options / CSP frame-ancestors")
        if "referrer-policy" not in h:
            missing.append("Referrer-Policy")
        if rendered and "permissions-policy" not in h:
            missing.append("Permissions-Policy")
        if has_body and "content-type" not in h:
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

        # One judgement per cookie. The executor hands over every Set-Cookie of the
        # response merged into one value; judged as a whole, one cookie's flags
        # covered all the others (``sid=…; Secure; HttpOnly; SameSite=Lax`` hid a
        # ``tracking`` cookie with none of them).
        for set_cookie in set_cookies(tx):
            name, _, attrs = cookie_parts(set_cookie)
            missing_attrs = [a for a, key in _COOKIE_ATTRS if key not in attrs]
            # A double-submit anti-CSRF cookie (Laravel/Angular XSRF-TOKEN, Django
            # csrftoken) is read back by the page's own JavaScript and echoed in a
            # header, so it CANNOT carry HttpOnly — that is the design, not a defect.
            # Secure and SameSite still apply to it.
            if name and _JS_READABLE_CSRF.match(name):
                missing_attrs = [a for a in missing_attrs if a != "HttpOnly"]
            if not name or not missing_attrs:
                continue
            findings.append(
                Finding(
                    check_id="insecure-cookie",
                    title=f"Cookie {name!r} set without {', '.join(missing_attrs)}",
                    severity=Severity.LOW,
                    confidence=1.0,
                    # The weakness the most important missing attribute names: Secure
                    # (plaintext transport), else HttpOnly (script access), else
                    # SameSite (cross-site sending).
                    cwe=_COOKIE_CWE[missing_attrs[0]],
                    target_url=tx.url,
                    param=name,
                    location="cookie",
                    method=tx.method,
                    owasp=self.owasp,
                    evidence={"cookie": name, "missing_attributes": missing_attrs},
                    remediation=_COOKIE_REMEDIATION,
                    verified=True,
                )
            )
        return findings


#: Cookie attributes, in order of importance, and their parsed (lower-case) name.
_COOKIE_ATTRS = (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite"))
_COOKIE_CWE = {"Secure": "CWE-614", "HttpOnly": "CWE-1004", "SameSite": "CWE-1275"}
#: Anti-CSRF cookies a front end reads from JavaScript and echoes in a request header
#: (the double-submit pattern): Laravel/Angular ``XSRF-TOKEN``, Django ``csrftoken``.
#: HttpOnly on these would break the defense, so its absence is not a finding.
_JS_READABLE_CSRF = re.compile(r"^(?:x[-_]?)?(?:xsrf|csrf)[-_]?token$", re.IGNORECASE)
