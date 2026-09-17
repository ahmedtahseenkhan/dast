"""Site check: potential subdomain takeover (dangling third-party service).

When a DNS record (usually a CNAME) still points at a third-party service the
organisation has since deprovisioned — a deleted GitHub Pages site, a released S3
bucket, a torn-down Heroku app — an attacker can re-register that resource and serve
their own content on the victim's domain (phishing, cookie theft, OAuth abuse).

From the outside, a dangling host answers with the *provider's* "unclaimed resource"
page. This check GETs the host and matches the response against a curated set of
those provider fingerprints. The signatures are specific strings (not generic 404
text), so a match is a strong indicator; ownership must still be confirmed before
remediation, so it is reported as *potential* at High severity.

Safe — a single GET per host, no payloads.
"""

from __future__ import annotations

from scanner.transport import Prober, ProbeRequest

from ..cvss import SUBDOMAIN_TAKEOVER
from ..engine import Finding, RiskClass, Severity
from .base import SiteCheck

# (provider, signature). Signatures are intentionally specific to keep FPs low.
_FINGERPRINTS: tuple[tuple[str, str], ...] = (
    ("GitHub Pages", "There isn't a GitHub Pages site here."),
    ("AWS S3", "The specified bucket does not exist"),
    ("AWS S3", "<Code>NoSuchBucket</Code>"),
    ("Heroku", "herokucdn.com/error-pages/no-such-app.html"),
    ("Heroku", "No such app"),
    ("Fastly", "Fastly error: unknown domain"),
    ("Shopify", "Sorry, this shop is currently unavailable"),
    ("Bitbucket", "Repository not found"),
    ("Ghost", "The thing you were looking for is no longer here"),
    ("Surge.sh", "project not found"),
    ("Tumblr", "Whatever you were looking for doesn't currently exist at this address."),
    ("Pantheon", "The gods are wise, but do not know of the site which you seek."),
    ("Zendesk", "Help Center Closed"),
    ("Readme.io", "Project doesnt exist... yet!"),
    ("Agile CRM", "Sorry, this page is no longer available."),
    ("Help Scout", "No settings were found for this company"),
)

_REMEDIATION = (
    "Remove the dangling DNS record, or re-claim the third-party resource it points "
    "to. Audit CNAME/ALIAS records for services that have been decommissioned, and "
    "add DNS records to your deprovisioning checklist so they are deleted with the "
    "resource."
)


class SubdomainTakeoverCheck(SiteCheck):
    check_id = "subdomain-takeover"
    name = "Potential subdomain takeover"
    cwe = "CWE-16"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.HIGH
    cvss = SUBDOMAIN_TAKEOVER
    risk_class = RiskClass.SAFE  # a single GET, no payloads

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        result = await prober.send(ProbeRequest("GET", base_url))
        if not result.ok or result.transaction is None:
            return []
        body = result.transaction.text or ""
        for provider, signature in _FINGERPRINTS:
            if signature in body:
                return [self._finding(base_url, provider, signature, result.transaction)]
        return []

    def _finding(self, base_url: str, provider: str, signature: str, tx) -> Finding:  # type: ignore[no-untyped-def]
        return Finding(
            check_id=self.check_id,
            title=f"Potential subdomain takeover ({provider})",
            severity=self.severity,
            confidence=0.7,
            cwe=self.cwe,
            target_url=base_url,
            location="body",
            method="GET",
            owasp=self.owasp,
            evidence={
                "provider": provider,
                "matched_signature": signature,
                "status_code": tx.status_code,
                "detail": (
                    f"The host serves {provider}'s unclaimed-resource page, which means a "
                    "DNS record still points at a resource that no longer exists. An "
                    f"attacker who re-registers it on {provider} can serve content on this "
                    "domain. Confirm the dangling record before remediation."
                ),
                "verification": "Confirm the DNS CNAME/ALIAS points at a resource on "
                f"{provider} that is unclaimed and can be registered by a third party.",
            },
            remediation=_REMEDIATION,
            transaction=tx,
            # The provider's "unclaimed" page is observed; that the record is
            # claimable by an attacker is inferred — hence "potential".
            verified=False,
        )
