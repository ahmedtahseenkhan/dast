"""Passive check: serialized objects exposed to the client (CWE-502).

Detects native serialized-object blobs where the *client* can see and tamper with
them — cookies and URL parameters above all. When an application round-trips a Java /
PHP / .NET / Python serialized object through the browser and deserializes it on the
way back, an attacker who rewrites that blob can often reach insecure-deserialization
gadget chains (RCE, auth bypass, DoS).

This is a signature-only indicator — it never sends a deserialization payload (that
would be exploitation, which is a non-goal). It flags the *exposure*: a serialized
object under client control is a real, high-signal attack surface. The magic-byte
signatures below are specific enough to keep false positives low; free-form response
bodies are deliberately not scanned (too noisy).
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, unquote, urlsplit

from scanner.transport import HttpTransaction, cookie_parts, set_cookies

from ..cvss import DESERIALIZATION_EXPOSURE
from ..engine import Finding, Severity
from .base import PassiveCheck

# Each signature: (label, compiled pattern matched at the *start* of the decoded value).
# A serialized blob begins with its magic bytes; searched for anywhere, the two or
# three characters of a base64 signature turn up by chance inside any long random
# token. An Auth.js session cookie (an encrypted JWE, ``eyJhbGciOiJkaXIi…``) was
# reported as a "Python pickle" that way on a Node.js app.
_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    # Java: raw stream is AC ED 00 05 → base64 begins "rO0AB"; hex form "aced0005".
    ("Java serialized object", re.compile(r"rO0AB|\xac\xed\x00\x05|aced0005", re.IGNORECASE)),
    # .NET BinaryFormatter: base64 begins "AAEAAAD/////".
    (".NET BinaryFormatter object", re.compile(r"AAEAAAD/////")),
    # PHP serialized object/array: O:<len>:"Class": or a:<len>:{ (structured form).
    ("PHP serialized object", re.compile(r'O:\d+:"[^"]+":\d+:\{|a:\d+:\{[^}]*[si]:\d+')),
    # Python pickle (protocol 2+): base64 of \x80\x02..\x2e → "gAK"/"gAJ"/"gAM" … "gAS".
    ("Python pickle", re.compile(r"gA[JKMNS][A-Za-z0-9+/=]{8,}")),
)

_REMEDIATION = (
    "Do not deserialize data that has crossed the client. Replace native "
    "serialization with a data-only format (JSON) and a strict schema, or sign and "
    "verify the blob (HMAC) before deserializing so it cannot be tampered with. "
    "Prefer allow-list-based, gadget-free deserializers."
)


class DeserializationCheck(PassiveCheck):
    check_id = "insecure-deserialization-exposure"
    name = "Serialized object exposed to the client"
    cwe = "CWE-502"
    owasp = "A08:2021 Software and Data Integrity Failures"
    severity = Severity.MEDIUM
    cvss = DESERIALIZATION_EXPOSURE

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for value, location in self._client_values(tx):
            decoded = unquote(value).strip().strip('"')
            for label, pattern in _SIGNATURES:
                if pattern.match(decoded):
                    key = f"{label}:{location}"
                    if key in seen:
                        break
                    seen.add(key)
                    findings.append(self._finding(tx, label, location, value))
                    break
        return findings

    def _client_values(self, tx: HttpTransaction) -> list[tuple[str, str]]:
        """(value, location) pairs the client controls: cookies and URL params."""
        out: list[tuple[str, str]] = []
        # Cookies the server set (round-tripped back on the next request).
        for cookie in set_cookies(tx):
            name, val, _ = cookie_parts(cookie)
            if val:
                out.append((val, f"Set-Cookie {name}"))
        # Cookies the client is already sending.
        req = {k.lower(): v for k, v in tx.request_headers.items()}
        for pair in req.get("cookie", "").split(";"):
            name, _, val = pair.partition("=")
            if val.strip():
                out.append((val.strip(), f"cookie {name.strip()}"))
        # URL query parameters.
        for name, val in parse_qsl(urlsplit(tx.url).query, keep_blank_values=False):
            if val:
                out.append((val, f"query {name}"))
        return out

    def _finding(self, tx: HttpTransaction, label: str, location: str, value: str) -> Finding:
        preview = value[:24] + "…" if len(value) > 24 else value
        return Finding(
            check_id=self.check_id,
            title=f"{label} exposed to the client",
            severity=self.severity,
            confidence=0.75,
            cwe=self.cwe,
            target_url=tx.url,
            location="cookie" if "ookie" in location else "query",
            method=tx.method,
            owasp=self.owasp,
            evidence={
                "serialization_format": label,
                "where": location,
                "value_preview": preview,
                "detail": (
                    f"A {label} was found in a client-controlled location ({location}). If "
                    "the server deserializes it, a tampered blob can reach deserialization "
                    "gadget chains."
                ),
                "verification": "Send a corrupted copy of the blob and look for a "
                "deserialization error (the active deserialization check does this "
                "for query/body parameters).",
            },
            remediation=_REMEDIATION,
            verified=False,  # exposure is observed; that it is deserialized is not
        )
