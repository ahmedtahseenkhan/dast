"""Site check: potential subdomain takeover (dangling third-party service).

When a DNS record (usually a CNAME) still points at a third-party service the
organisation has since deprovisioned — a deleted GitHub Pages site, a released S3
bucket, a torn-down Heroku app — an attacker can re-register that resource and serve
their own content on the victim's domain (phishing, cookie theft, OAuth abuse).

Two facts make the finding, and the check needs both:

  * the host answers with a provider's "unclaimed resource" page, and
  * the host's CNAME points at that provider.

The page alone is not enough. Several provider pages say things any application
says ("Repository not found", "No such app", "project not found", "Help Center
Closed"), and an i18n bundle or a help article carries them on a live site; matched
on the body alone they were High findings on sites with no third-party CNAME at all.
The CNAME comes from a resolver the scan passes in (the detection layer does no I/O
of its own). When the CNAME points elsewhere, or there is none, nothing is reported.
When DNS could not be checked, the page is reported at Low as unconfirmed.

Not covered: an apex domain, which cannot have a CNAME, dangling through an A or
ALIAS record (GitHub Pages apex IPs, Route 53 aliases).

Safe — a single GET per host, and one CNAME lookup when a provider page is seen.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import SUBDOMAIN_TAKEOVER
from ..engine import Finding, RiskClass, Severity
from .base import SiteCheck

#: (provider, page signature, the domains that provider's CNAME targets end in).
_FINGERPRINTS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("GitHub Pages", "There isn't a GitHub Pages site here.", ("github.io",)),
    ("AWS S3", "The specified bucket does not exist", ("amazonaws.com",)),
    ("AWS S3", "<Code>NoSuchBucket</Code>", ("amazonaws.com",)),
    ("Heroku", "herokucdn.com/error-pages/no-such-app.html",
     ("herokuapp.com", "herokudns.com", "herokussl.com")),
    ("Heroku", "No such app", ("herokuapp.com", "herokudns.com", "herokussl.com")),
    ("Fastly", "Fastly error: unknown domain", ("fastly.net",)),
    ("Shopify", "Sorry, this shop is currently unavailable", ("myshopify.com",)),
    ("Bitbucket", "Repository not found", ("bitbucket.io",)),
    ("Ghost", "The thing you were looking for is no longer here", ("ghost.io",)),
    ("Surge.sh", "project not found", ("surge.sh",)),
    ("Tumblr", "Whatever you were looking for doesn't currently exist at this address.",
     ("tumblr.com",)),
    ("Pantheon", "The gods are wise, but do not know of the site which you seek.",
     ("pantheonsite.io", "pantheon.io")),
    ("Zendesk", "Help Center Closed", ("zendesk.com",)),
    ("Readme.io", "Project doesnt exist... yet!", ("readme.io", "readmessl.com")),
    ("Agile CRM", "Sorry, this page is no longer available.", ("agilecrm.com",)),
    ("Help Scout", "No settings were found for this company", ("helpscoutdocs.com",)),
)

#: Resolves a host's CNAME chain: ``[]`` for none, ``None`` when the lookup failed.
CnameResolver = Callable[[str], Awaitable[list[str] | None]]

_REMEDIATION = (
    "Remove the dangling DNS record, or re-claim the third-party resource it points "
    "to. Audit CNAME/ALIAS records for services that have been decommissioned, and "
    "add DNS records to your deprovisioning checklist so they are deleted with the "
    "resource."
)


def _points_at(chain: list[str], domains: tuple[str, ...]) -> str | None:
    """The first CNAME target in ``chain`` under one of ``domains``."""
    for target in chain:
        if any(target == d or target.endswith("." + d) for d in domains):
            return target
    return None


class SubdomainTakeoverCheck(SiteCheck):
    check_id = "subdomain-takeover"
    name = "Potential subdomain takeover"
    cwe = "CWE-16"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.HIGH
    cvss = SUBDOMAIN_TAKEOVER
    risk_class = RiskClass.SAFE  # a single GET, no payloads

    def __init__(self, resolve_cname: CnameResolver | None = None) -> None:
        self._resolve_cname = resolve_cname

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        result = await prober.send(ProbeRequest("GET", base_url))
        if not result.ok or result.transaction is None:
            return []
        tx = result.transaction
        body = tx.text or ""
        seen = [(prov, sig, doms) for prov, sig, doms in _FINGERPRINTS if sig in body]
        if not seen:
            return []
        host = urlsplit(base_url).hostname or ""
        chain = await self._cname_chain(host)
        if chain is None:
            provider, signature, _ = seen[0]
            return [self._unconfirmed(base_url, provider, signature, tx)]
        for provider, signature, domains in seen:
            target = _points_at(chain, domains)
            if target is not None:
                return [self._finding(base_url, provider, signature, tx, chain, target)]
        return []  # the provider's words, but the host does not point at that provider

    async def _cname_chain(self, host: str) -> list[str] | None:
        if self._resolve_cname is None or not host:
            return None
        try:
            return await self._resolve_cname(host)
        except Exception:  # noqa: BLE001 — DNS trouble must not fail the scan
            return None

    def _finding(
        self, base_url: str, provider: str, signature: str, tx: HttpTransaction,
        chain: list[str], target: str,
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=f"Potential subdomain takeover ({provider})",
            severity=self.severity,
            confidence=0.8,
            cwe=self.cwe,
            target_url=base_url,
            location="dns",
            method="GET",
            owasp=self.owasp,
            evidence={
                "provider": provider,
                "matched_signature": signature,
                "status_code": tx.status_code,
                "cname_chain": chain,
                "points_at": target,
                "detail": (
                    f"The host's CNAME points at {target} ({provider}), and the host "
                    f"serves {provider}'s unclaimed-resource page: the DNS record still "
                    "points at a resource that no longer exists. An attacker who "
                    f"registers it on {provider} can serve content on this domain."
                ),
                "verification": f"Confirm that {target} is unclaimed on {provider} and "
                "can be registered by a third party.",
            },
            remediation=_REMEDIATION,
            transaction=tx,
            # The CNAME and the provider's "unclaimed" page are observed; that the
            # resource can be claimed by anyone is inferred — hence "potential".
            verified=False,
        )

    def _unconfirmed(
        self, base_url: str, provider: str, signature: str, tx: HttpTransaction
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=f"{provider} 'unclaimed resource' text served; DNS not checked",
            severity=Severity.LOW,
            confidence=0.3,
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
                    f"The page contains {provider}'s unclaimed-resource text. The host's "
                    "CNAME could not be looked up, so whether it points at "
                    f"{provider} (a dangling record) or this is the site's own text is "
                    "unknown."
                ),
                "verification": "Look up the host's CNAME. Only if it points at "
                f"{provider} is this a takeover candidate.",
            },
            remediation=_REMEDIATION,
            transaction=tx,
            verified=False,
        )
