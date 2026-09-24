"""Passive check: an API endpoint that fails on its own documented request (CWE-388).

The active :class:`~detection.checks.malformed_input.MalformedInputCheck` provokes
errors with type-confused and oversized values — it *needs* a working baseline and
explicitly refuses to flag an endpoint that is always 500. This is the case that one
excludes by construction: the endpoint was asked for exactly what its definition says
it accepts, and answered with a server error.

Two reasons that matters more on an API scan than it looks:

  * It is a finding. A 5xx on a well-formed request is an unhandled path in the
    application, reachable by anyone who reads the spec, and usually the same code
    path an attacker probes next.
  * It is a **coverage** signal. Every payload the scanner sends to that endpoint
    afterwards lands on the same broken handler, so "no findings here" means "not
    tested", not "clean". Reporting the 5xx is what stops that reading as a pass.

Read-only and free: it inspects the baseline response the passive pass already
fetched, and sends nothing of its own.
"""

from __future__ import annotations

from scanner.transport import HttpTransaction

from ..cvss import INFO_DISCLOSURE
from ..engine import Finding, Severity
from .base import PassiveCheck

_REMEDIATION = (
    "Fix the unhandled failure on this endpoint, and return a structured 4xx for input "
    "the handler cannot process rather than letting the exception reach the client. "
    "While it 5xxs, treat any clean scan result for this endpoint as untested."
)


class ApiServerErrorCheck(PassiveCheck):
    check_id = "api-server-error"
    name = "Endpoint returns a server error to a well-formed request"
    cwe = "CWE-388"
    owasp = "API8:2023 Security Misconfiguration"
    severity = Severity.LOW
    cvss = INFO_DISCLOSURE

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        if not 500 <= tx.status_code < 600:
            return []
        # 501/505 are the server declining a method or HTTP version — a statement of
        # capability, not a crash, and not evidence of an unhandled path.
        if tx.status_code in {501, 505}:
            return []
        return [Finding(
            check_id=self.check_id,
            title=f"Endpoint returned {tx.status_code} to a well-formed request",
            severity=self.severity,
            confidence=0.9,
            cwe=self.cwe,
            owasp=self.owasp,
            target_url=tx.url,
            method=tx.method,
            evidence={
                "status": tx.status_code,
                "note": (
                    f"A plain {tx.method} to this endpoint returned {tx.status_code}. "
                    "Nothing was injected — this is the endpoint's response to its own "
                    "documented request. Checks that probe this endpoint are testing an "
                    "already-failing handler, so a clean result for it is not evidence "
                    "that it is secure."
                ),
                "verification_proof": str(tx.status_code),
            },
            remediation=_REMEDIATION,
            transaction=tx,
            verified=True,
        )]
