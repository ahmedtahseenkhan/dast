"""Passive check: excessive data exposure / Broken Object Property Level
Authorization (CWE-213, OWASP API3).

The object-level sibling of this — one user reading another's object — is the IDOR
check. This is the *property*-level case: an API that serializes an entire model to
the client leaks fields it should strip (password hashes, secrets, internal flags,
full PANs). It inspects JSON response bodies for property *names* that must never
reach a client, matching on the parsed key set so a mention of the word in free text
does not trip it.
"""

from __future__ import annotations

import json
from typing import Any

from scanner.transport import HttpTransaction

from ..cvss import REMOTE_FILE_READ
from ..engine import Finding, Severity
from .base import PassiveCheck

# Property names that should never be serialized to an API client. Kept narrow and
# unambiguous — each is sensitive regardless of value.
_SENSITIVE_KEYS = {
    "password", "passwd", "pwd", "password_hash", "passwordhash", "pwd_hash",
    "hashed_password", "secret", "client_secret", "private_key", "privatekey",
    "api_secret", "apisecret", "ssn", "social_security_number", "cvv", "card_number",
    "cardnumber", "credit_card", "creditcard", "pan", "security_answer", "mfa_secret",
    "totp_secret", "session_token", "refresh_token",
}
_MAX_DEPTH = 6


def _collect_keys(obj: Any, out: set[str], depth: int = 0) -> None:
    if depth > _MAX_DEPTH:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(str(k).lower())
            _collect_keys(v, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:50]:
            _collect_keys(item, out, depth + 1)


class ExcessiveDataExposureCheck(PassiveCheck):
    check_id = "excessive-data-exposure"
    name = "Excessive data exposure (API)"
    cwe = "CWE-213"
    owasp = "API3:2023 Broken Object Property Level Authorization"
    severity = Severity.MEDIUM
    cvss = REMOTE_FILE_READ

    def applies_to_endpoint(self, url: str) -> bool:  # noqa: ARG002
        return True

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        ctype = tx.response_headers.get("content-type", "")
        body = tx.text or ""
        if "json" not in ctype and body.lstrip()[:1] not in ("{", "["):
            return []
        try:
            parsed = json.loads(body)
        except (ValueError, TypeError):
            return []
        keys: set[str] = set()
        _collect_keys(parsed, keys)
        leaked = sorted(keys & _SENSITIVE_KEYS)
        if not leaked:
            return []
        return [
            Finding(
                check_id=self.check_id,
                title="API response exposes sensitive object properties",
                severity=Severity.MEDIUM,
                confidence=0.7,
                cwe=self.cwe,
                target_url=tx.url,
                location="body",
                method=tx.method,
                owasp=self.owasp,
                evidence={
                    "sensitive_properties": leaked,
                    "note": "The JSON response includes property names that should be "
                    "stripped server-side before serialization.",
                },
                verified=True,  # the property names are in the response body
                remediation=(
                    "Serialize an explicit response schema per consumer; never return the "
                    "whole model. Strip secrets, hashes, tokens, and internal flags at the "
                    "API boundary and enforce property-level authorization."
                ),
            )
        ]
