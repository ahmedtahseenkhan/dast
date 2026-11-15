"""Site check: CORS misconfiguration (CWE-942).

Sends a forged ``Origin`` header to a bounded sample of the host's endpoints and
reads the CORS response headers back. The dangerous shapes:

  * ACAO reflects an arbitrary attacker origin **with** credentials allowed →
    cross-origin credentialed reads → High.
  * ACAO trusts ``null`` **with** credentials → trivially forgeable via a sandboxed
    iframe → High.
  * ACAO reflects an arbitrary origin without credentials → Medium.
  * ACAO ``*`` (wildcard, no credentials) → Low (permissive but not credentialed).

Deterministic header assertions, so confidence is high. Bounded to keep traffic
small: the site root plus up to a few unique endpoints.
"""

from __future__ import annotations

from scanner.inputs import canonical_endpoint
from scanner.transport import Prober, ProbeRequest

from ..cvss import CORS_UNCREDENTIALED
from ..engine import Finding, Severity
from .base import SiteCheck

_EVIL_ORIGIN = "https://dast-cors-probe.example"
_MAX_ENDPOINTS = 8

_REMEDIATION = (
    "Do not reflect the request Origin into Access-Control-Allow-Origin and do not "
    "trust 'null'. Allow-list exact trusted origins, and only combine "
    "Allow-Credentials: true with a specific (never wildcard/reflected) origin."
)


class CorsCheck(SiteCheck):
    check_id = "cors-misconfiguration"
    name = "CORS misconfiguration"
    cwe = "CWE-942"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.MEDIUM
    cvss = CORS_UNCREDENTIALED

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        targets = self._sample(base_url, endpoints)
        findings: list[Finding] = []
        for url in targets:
            finding = await self._probe(url, prober)
            if finding is not None:
                findings.append(finding)
        return findings

    def _sample(self, base_url: str, endpoints: list[str]) -> list[str]:
        seen: list[str] = [base_url]
        for url in endpoints:
            canon = canonical_endpoint(url)
            if canon not in seen:
                seen.append(canon)
            if len(seen) >= _MAX_ENDPOINTS:
                break
        return seen

    async def _probe(self, url: str, prober: Prober) -> Finding | None:
        for origin in (_EVIL_ORIGIN, "null"):
            result = await prober.send(
                ProbeRequest("GET", url, headers={"Origin": origin})
            )
            if not result.ok or result.transaction is None:
                continue
            h = result.transaction.response_headers
            acao = h.get("access-control-allow-origin", "")
            acac = h.get("access-control-allow-credentials", "").lower() == "true"
            severity, detail = self._classify(acao, acac, origin)
            if severity is None:
                continue
            return Finding(
                check_id=self.check_id,
                title="Cross-origin resource sharing (CORS) misconfiguration",
                severity=severity,
                confidence=0.9,
                cwe=self.cwe,
                target_url=url,
                location="header",
                method="GET",
                owasp=self.owasp,
                evidence={
                    "sent_origin": origin,
                    "access-control-allow-origin": acao,
                    "access-control-allow-credentials": acac,
                    "detail": detail,
                },
                remediation=_REMEDIATION,
                verified=True,
            )
        return None

    def _classify(
        self, acao: str, acac: bool, origin: str
    ) -> tuple[Severity | None, str]:
        reflected = acao == origin
        if reflected and acac and origin == _EVIL_ORIGIN:
            return Severity.HIGH, "Arbitrary origin reflected with credentials allowed."
        if acao == "null" and acac and origin == "null":
            return Severity.HIGH, "'null' origin trusted with credentials allowed."
        if reflected and origin == _EVIL_ORIGIN:
            return Severity.MEDIUM, "Arbitrary origin reflected (no credentials)."
        if acao == "*" and acac:
            return Severity.MEDIUM, "Wildcard origin combined with credentials."
        if acao == "*":
            return Severity.LOW, "Wildcard Access-Control-Allow-Origin."
        return None, ""
