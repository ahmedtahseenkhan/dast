"""Site check: dangerous HTTP methods enabled (WSTG-CONF-06, CWE-650).

Sends ``OPTIONS`` to the host root and reads the ``Allow`` header to enumerate the
methods the server admits. Write/verb methods — ``PUT``, ``DELETE``, ``PATCH`` — and
the WebDAV verbs are reported: enabled on a content host they allow uploading or
deleting resources.

Read-only by construction: only ``OPTIONS`` is sent, never the dangerous verbs
themselves, so nothing is created or destroyed. That keeps the check safe to run in
the default (non-destructive) profile while still enumerating what *would* be
possible. Verification is the two-request rule: the ``Allow`` header must report the
method AND a second ``OPTIONS`` must reproduce it, ruling out a fluke header.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from scanner.transport import Prober, ProbeRequest

from ..cvss import AttackComplexity, CvssMetrics, Impact
from ..engine import Finding, Severity
from ..responder import is_application
from .base import SiteCheck

# Methods that mutate server state or aid attacks when exposed on a web host.
_DANGEROUS = ("PUT", "DELETE", "PATCH", "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE")

# What reading an Allow header shows: the server *advertises* write verbs. Whether they
# work, and without authentication, is not shown, so the score is not write access
# (C:L/I:H, 8.2) but the possibility of it: hard to exploit, limited integrity impact.
_ADVERTISED_WRITE_METHODS = CvssMetrics(
    attack_complexity=AttackComplexity.HIGH, integrity=Impact.LOW
)

_REMEDIATION = (
    "Disable HTTP methods the application does not use. A static or read-only host "
    "should permit only GET/HEAD/OPTIONS; write verbs (PUT/DELETE/PATCH) and WebDAV "
    "methods must be turned off at the server or gateway unless explicitly required "
    "and access-controlled."
)


class HttpMethodsCheck(SiteCheck):
    check_id = "dangerous-http-methods"
    name = "Dangerous HTTP methods advertised"
    cwe = "CWE-650"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = _ADVERTISED_WRITE_METHODS

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        parts = urlsplit(base_url)
        root = f"{parts.scheme}://{parts.netloc}/"

        allowed = await self._allowed_methods(prober, root)
        if allowed is None:
            return []
        # Verify: a second OPTIONS must advertise them again. Only the verbs both
        # answers name are reported, not the whole first list.
        again = await self._allowed_methods(prober, root)
        if again is None:
            return []
        dangerous = sorted(m for m in _DANGEROUS if m in allowed and m in again)
        if not dangerous:
            return []

        return [
            Finding(
                check_id=self.check_id,
                title=f"Dangerous HTTP methods advertised: {', '.join(dangerous)}",
                severity=self.severity,
                confidence=0.9,
                cwe=self.cwe,
                cvss=self.cvss,
                target_url=root,
                location="server",
                method="OPTIONS",
                owasp=self.owasp,
                evidence={
                    "allowed_methods": sorted(allowed),
                    "dangerous_methods": dangerous,
                    "note": "Reported from the OPTIONS Allow header; the dangerous verbs "
                    "themselves were not sent.",
                    "verification": "Send PUT/DELETE (or a WebDAV verb) to a throwaway "
                    "path and confirm the server acts on it — destructive, so manual.",
                },
                remediation=_REMEDIATION,
                # The Allow header is observed; that the verbs actually work is inferred.
                verified=False,
            )
        ]

    @staticmethod
    async def _allowed_methods(prober: Prober, root: str) -> set[str] | None:
        res = await prober.send(ProbeRequest("OPTIONS", root))
        if not res.ok or res.transaction is None:
            return None
        # The application's own successful answer to OPTIONS. An Allow header on a 405,
        # a 403 or a WAF page says what that refusal lists, not what the app accepts.
        tx = res.transaction
        if not 200 <= tx.status_code < 300 or not is_application(tx):
            return None
        allow = ""
        for name, value in res.transaction.response_headers.items():
            if name.lower() == "allow":
                allow = value
                break
        if not allow:
            return None
        return {m.strip().upper() for m in allow.split(",") if m.strip()}
