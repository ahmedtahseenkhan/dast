"""Site check: Host-header validation weaknesses (CWE-16 / CWE-350).

Both findings come from one idea — the server does not tie responses to an expected
hostname:

  * **DNS rebinding** — the server returns the app for a *forged* Host header. An
    attacker who rebinds a DNS name to the target's IP can then drive the app from a
    page they control, bypassing same-origin assumptions.
  * **Access by IP address** — the site is reachable directly by IP (no virtual-host
    / hostname enforcement), which aids reconnaissance and rebinding.

Safe and minimal: we only vary the Host *header* on requests to the already
in-scope, authorized URL — the connection still goes to the authorized target.
Runs once per host.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import REDIRECT_PHISHING
from ..engine import Finding, Severity
from ..responder import is_application, serves_catch_all
from .base import SiteCheck

_FORGED_HOST = "dast-rebind-probe.invalid"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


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
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = REDIRECT_PHISHING

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        base = await prober.send(ProbeRequest("GET", base_url))
        if not base.ok or base.transaction is None or base.transaction.status_code >= 400:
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
            and forged.transaction.status_code < 400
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

        host = urlsplit(base_url).hostname or ""
        if _is_ip(host):
            findings.append(
                Finding(
                    check_id="access-by-ip",
                    title="Access by IP address",
                    severity=Severity.LOW,
                    confidence=0.9,
                    cwe="CWE-16",
                    target_url=base_url,
                    location="transport",
                    method="GET",
                    owasp=self.owasp,
                    evidence={
                        "ip": host,
                        "note": "Site responds when addressed directly by IP.",
                    },
                    remediation=(
                        "Serve the application only for expected hostnames; return an "
                        "error for direct-by-IP requests to hinder recon and rebinding."
                    ),
                    verified=True,
                )
            )
        return findings
