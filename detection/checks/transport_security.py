"""Passive checks: insecure transport and secrets exposed in URLs.

  * plaintext HTTP access (no TLS),
  * mixed content — an HTTPS page pulling sub-resources or posting forms over HTTP,
  * credentials/secrets carried in the URL (userinfo or password-like query params).
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from scanner.transport import HttpTransaction

from ..cvss import INFO_DISCLOSURE, PASSIVE_INTERCEPTION
from ..engine import Finding, Severity
from .base import PassiveCheck

_HTTP_FORM_ACTION = re.compile(
    r"""<form\b[^>]*\baction\s*=\s*['"]?(http://[^'"\s>]+)""", re.IGNORECASE
)
_HTTP_RESOURCE = re.compile(
    r"""\b(?:src|href)\s*=\s*['"]?(http://[^'"\s>]+)""", re.IGNORECASE
)
_SECRET_PARAMS = {"password", "passwd", "pwd", "pass", "secret", "token", "apikey", "api_key"}
# Session-identifier parameter names. A session id in the URL leaks the live session
# via browser history, proxy/server logs, and the Referer header — WSTG-SESS-04.
_SESSION_PARAMS = {
    "sid", "sessid", "sessionid", "session_id", "session", "jsessionid", "phpsessid",
    "aspsessionid", "asp.net_sessionid", "auth", "authtoken", "auth_token",
    "access_token", "sessiontoken", "session_token",
}


class InsecureTransportCheck(PassiveCheck):
    check_id = "insecure-transport"
    name = "Insecure transport"
    cwe = "CWE-319"
    owasp = "A02:2021 Cryptographic Failures"
    cvss = PASSIVE_INTERCEPTION

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        parts = urlsplit(tx.url)
        findings: list[Finding] = []
        if parts.scheme == "http":
            findings.append(
                self._finding(
                    tx,
                    "Access using insecure protocol",
                    {"url": tx.url},
                    "Serve the site exclusively over HTTPS and redirect HTTP to HTTPS "
                    "with HSTS enabled.",
                )
            )
        elif parts.scheme == "https":
            mixed_forms = _HTTP_FORM_ACTION.findall(tx.text)
            mixed_res = _HTTP_RESOURCE.findall(tx.text)
            if mixed_forms:
                findings.append(
                    self._finding(
                        tx,
                        "Mismatching protocol for sending forms",
                        {"http_form_actions": mixed_forms[:10]},
                        "Point form actions at HTTPS endpoints; a plaintext POST from a "
                        "secure page exposes submitted data.",
                    )
                )
            if mixed_res:
                findings.append(
                    self._finding(
                        tx,
                        "Mixed content — insecure resources on a secure page",
                        {"http_resources": mixed_res[:10]},
                        "Load all sub-resources over HTTPS; browsers may block or "
                        "downgrade mixed content.",
                    )
                )
        return findings

    def _finding(
        self, tx: HttpTransaction, title: str, evidence: dict, remediation: str
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=Severity.LOW,
            confidence=0.9,
            cwe=self.cwe,
            target_url=tx.url,
            location="transport",
            method=tx.method,
            owasp=self.owasp,
            evidence=evidence,
            remediation=remediation,
            verified=True,  # the scheme / markup is what it is
        )


class SecretInUrlCheck(PassiveCheck):
    check_id = "secret-in-url"
    name = "Sensitive data in URL"
    cwe = "CWE-598"
    owasp = "A04:2021 Insecure Design"
    cvss = INFO_DISCLOSURE

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        parts = urlsplit(tx.url)
        reasons: dict[str, object] = {}
        if "@" in parts.netloc and ":" in parts.netloc.split("@")[0]:
            reasons["userinfo"] = "credentials embedded in URL authority"
        params = parse_qsl(parts.query, keep_blank_values=True)
        leaked = [k for k, v in params if k.lower() in _SECRET_PARAMS and v]
        sessions = [k for k, v in params if k.lower() in _SESSION_PARAMS and v]
        if leaked:
            reasons["secret_parameters"] = leaked
        if sessions:
            reasons["session_parameters"] = sessions
        if not reasons:
            return []
        title = (
            "URL contains a session identifier"
            if sessions and not leaked
            else "URL contains a credential or secret"
        )
        return [
            Finding(
                check_id=self.check_id,
                title=title,
                severity=Severity.LOW,
                confidence=0.85,
                cwe=self.cwe,
                target_url=tx.url,
                location="url",
                method=tx.method,
                owasp=self.owasp,
                evidence=reasons,
                remediation=(
                    "Never place credentials or secrets in URLs — they land in browser "
                    "history, proxy and server logs, and Referer headers. Use POST "
                    "bodies or Authorization headers over HTTPS."
                ),
                verified=True,  # the parameter is in the URL
            )
        ]
