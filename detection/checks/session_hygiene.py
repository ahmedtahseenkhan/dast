"""Passive checks: session-cookie lifetime and caching of session-bearing responses.

Two checklist items that are observable from a single response's headers:

  * **#43 Persistent session identifier (WSTG-SESS-07, CWE-613)** — a session-id
    cookie carrying ``Max-Age``/``Expires`` survives the browser closing, so the
    session outlives the window it was created in and weakens any server-side idle
    timeout. A true *session* cookie (no persistence attribute) is the correct shape;
    a persistent one is flagged. Long-lived "remember me" tokens under a distinct
    name are not session identifiers and are not matched.
  * **#42 Session-bearing response is cacheable (WSTG-ATHN-06, CWE-525)** — a response
    that establishes a session but lacks ``Cache-Control: no-store``/``private`` can
    be retained in the shared/browser cache and read back after logout (the classic
    back-button-after-logout exposure).

Passive and precise: both key on a *session-identifier* Set-Cookie, so an ordinary
response with cache headers is never flagged.
"""

from __future__ import annotations

import re

from scanner.transport import HttpTransaction

from ..cvss import INFO_DISCLOSURE, WEAK_HARDENING
from ..engine import Finding, Severity
from .base import PassiveCheck

# Session-identifier cookie names (aligns with transport_security._SESSION_PARAMS).
_SESSION_COOKIE = re.compile(
    r"^(?:jsessionid|phpsessid|asp\.?net_sessionid|sessionid|session_id|sessid|sid|"
    r"connect\.sid|session|_session_id|ci_session|laravel_session)$",
    re.IGNORECASE,
)
_PERSIST_ATTR = re.compile(r";\s*(max-age|expires)\s*=", re.IGNORECASE)
_NO_STORE = re.compile(r"no-store|private", re.IGNORECASE)


def _session_setcookies(tx: HttpTransaction) -> list[str]:
    """Set-Cookie values (one per header) whose name is a session identifier."""
    out: list[str] = []
    for name, value in tx.response_headers.items():
        if name.lower() != "set-cookie":
            continue
        # httpx flattens multiple Set-Cookie into one comma-joined value; split safely
        # on the cookie-pair boundary (", name=") rather than every comma.
        for part in re.split(r",(?=\s*[\w.\-]+=)", value):
            cookie_name = part.split("=", 1)[0].strip()
            if _SESSION_COOKIE.match(cookie_name):
                out.append(part.strip())
    return out


class SessionHygieneCheck(PassiveCheck):
    check_id = "session-hygiene"
    name = "Session cookie lifetime and caching"
    cwe = "CWE-613"
    owasp = "A07:2021 Identification and Authentication Failures"
    severity = Severity.LOW
    cvss = WEAK_HARDENING

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        session_cookies = _session_setcookies(tx)
        if not session_cookies:
            return []
        findings: list[Finding] = []

        persistent = [c for c in session_cookies if _PERSIST_ATTR.search(c)]
        if persistent:
            findings.append(
                Finding(
                    check_id="persistent-session-cookie",
                    title="Session identifier persists beyond the browser session",
                    severity=Severity.LOW,
                    confidence=0.85,
                    cwe="CWE-613",
                    cvss=WEAK_HARDENING,
                    target_url=tx.url,
                    location="cookie",
                    method=tx.method,
                    owasp=self.owasp,
                    evidence={
                        "cookies": [c.split(";")[0] for c in persistent],
                        "note": "A session-identifier cookie carries Max-Age/Expires, so "
                        "it survives the browser closing and outlives its window — "
                        "weakening idle/absolute session timeout.",
                    },
                    remediation=(
                        "Issue session identifiers as session cookies (no Max-Age/Expires) "
                        "and enforce idle and absolute timeouts server-side. Use a separate, "
                        "revocable token for opt-in 'remember me'."
                    ),
                    verified=True,  # the attribute is on the Set-Cookie
                )
            )

        cache = tx.response_headers.get("cache-control") or tx.response_headers.get(
            "Cache-Control", ""
        )
        # A response that sets a session cookie but is not marked no-store/private is
        # cacheable — retained and readable after logout.
        if not _NO_STORE.search(cache):
            findings.append(
                Finding(
                    check_id="sensitive-response-cacheable",
                    title="Session-bearing response is cacheable (missing no-store)",
                    severity=Severity.LOW,
                    confidence=0.8,
                    cwe="CWE-525",
                    cvss=INFO_DISCLOSURE,
                    target_url=tx.url,
                    location="header",
                    method=tx.method,
                    owasp=self.owasp,
                    evidence={
                        "cache_control": cache or "(absent)",
                        "note": "The response establishes a session but is not marked "
                        "Cache-Control: no-store/private, so it can be retained in the "
                        "browser/shared cache and read back after logout.",
                    },
                    remediation=(
                        "Send 'Cache-Control: no-store' (and 'Pragma: no-cache') on any "
                        "authenticated or session-establishing response so it is not "
                        "retained in caches."
                    ),
                    verified=True,
                )
            )
        return findings
