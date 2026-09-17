"""Passive check: absence of legacy/deprecated security headers (informational).

X-XSS-Protection and Feature-Policy are **deprecated** — modern browsers ignore the
first (rely on CSP instead) and renamed the second to Permissions-Policy. Their
*absence* is not a real risk, so these are reported at **INFO** purely for
compliance/parity checklists, with honest remediation. Flagging them Low or higher
would be padding; keeping them INFO preserves an honest severity profile.

Feature-Policy is only noted when Permissions-Policy is also absent, so we never
contradict ourselves by nagging about a header that has a present replacement.
Emitted only for HTML responses to avoid firing on every asset.
"""

from __future__ import annotations

from scanner.transport import HttpTransaction

from ..cvss import NO_IMPACT
from ..engine import Finding, Severity
from .base import PassiveCheck


class LegacyHeadersCheck(PassiveCheck):
    check_id = "legacy-headers"
    name = "Legacy security headers absent"
    cwe = "CWE-693"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.INFO
    cvss = NO_IMPACT

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        if "html" not in tx.response_headers.get("content-type", "html").lower():
            return []
        h = tx.response_headers
        findings: list[Finding] = []

        if "x-xss-protection" not in h:
            findings.append(
                self._finding(
                    tx,
                    check_id="missing-x-xss-protection",
                    title="No X-XSS-Protection header",
                    remediation=(
                        "This header is deprecated and ignored by modern browsers; the "
                        "recommended value is 'X-XSS-Protection: 0'. Rely on a strong "
                        "Content-Security-Policy for XSS defense. Reported for parity only."
                    ),
                )
            )
        if "feature-policy" not in h and "permissions-policy" not in h:
            findings.append(
                self._finding(
                    tx,
                    check_id="missing-feature-policy",
                    title="No Feature-Policy header",
                    remediation=(
                        "Feature-Policy is deprecated; use its replacement "
                        "Permissions-Policy to restrict powerful browser features."
                    ),
                )
            )
        return findings

    def _finding(
        self, tx: HttpTransaction, *, check_id: str, title: str, remediation: str
    ) -> Finding:
        return Finding(
            check_id=check_id,
            title=title,
            severity=Severity.INFO,
            confidence=1.0,
            cwe=self.cwe,
            target_url=tx.url,
            location="header",
            method=tx.method,
            owasp=self.owasp,
            evidence={"note": "Deprecated header; absence is informational, not a risk."},
            remediation=remediation,
            verified=True,  # observed absence
        )
