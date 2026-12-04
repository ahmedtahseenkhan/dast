"""Site check: Host-header validation weakness (CWE-350).

**DNS rebinding** — the server returns the app for a *forged* Host header, i.e. it
does not tie responses to an expected hostname. An attacker who rebinds a DNS name to
the target's IP can then drive the app from a page they control, bypassing same-origin
assumptions.

Safe and minimal: we only vary the Host *header* on requests to the already
in-scope, authorized URL — the connection still goes to the authorized target.
Runs once per host.
"""

from __future__ import annotations

from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import WEAK_HARDENING
from ..engine import Finding, Severity
from ..responder import is_application, serves_catch_all
from .base import SiteCheck

_FORGED_HOST = "dast-rebind-probe.invalid"


def _similar(a: HttpTransaction, b: HttpTransaction) -> bool:
    """Same status and comparable body size → effectively the same page."""
    if a.status_code != b.status_code:
        return False
    la, lb = len(a.text), len(b.text)
    longest = max(la, lb, 1)
    return abs(la - lb) / longest <= 0.15


class HostHeaderCheck(SiteCheck):
    check_id = "host-header-validation"
    name = "Host header validation"
    cwe = "CWE-16"
    also_cwes = ("CWE-350",)
    also_emits = ("dns-rebinding",)
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = WEAK_HARDENING

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        base = await prober.send(ProbeRequest("GET", base_url))
        # Content, not a redirect: a root that redirects to its login page (307 for the
        # real Host and for a forged one) serves nothing a rebinding page could read,
        # and two redirects were reported as "served the app for an arbitrary Host"
        # on a Next.js app.
        if not base.ok or base.transaction is None or not 200 <= base.transaction.status_code < 300:
            return []
        if not is_application(base.transaction):
            return []
        baseline = base.transaction
        findings: list[Finding] = []

        # A host that serves one page for every path serves it for every Host too; the
        # forged-Host response proving "the same page" then proves nothing.
        catch_all = await serves_catch_all(base_url, prober)

        forged = await prober.send(
            ProbeRequest("GET", base_url, headers={"Host": _FORGED_HOST})
        )
        if (
            not catch_all
            and forged.ok
            and forged.transaction is not None
            and is_application(forged.transaction)
            and 200 <= forged.transaction.status_code < 300
            and _similar(baseline, forged.transaction)
        ):
            findings.append(
                Finding(
                    check_id="dns-rebinding",
                    title="DNS rebinding",
                    severity=Severity.LOW,
                    confidence=0.8,
                    cwe="CWE-350",
                    target_url=base_url,
                    location="header",
                    method="GET",
                    owasp=self.owasp,
                    evidence={
                        "forged_host": _FORGED_HOST,
                        "baseline_status": baseline.status_code,
                        "forged_status": forged.transaction.status_code,
                        "note": "Server served the app for an arbitrary Host header.",
                    },
                    remediation=(
                        "Validate the Host header against an allow-list of expected "
                        "hostnames and reject (400/421) anything else; do not derive "
                        "absolute URLs from the request Host."
                    ),
                    verified=True,
                )
            )
        # No "access by IP address" finding. It fired when the operator *scanned* by
        # IP, a fact about the scan's input, and never tested whether a hostname
        # target also answers by IP. Testing that would mean requesting an address
        # the operator has not authorized, so the check does not claim it.
        return findings
