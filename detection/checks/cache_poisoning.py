"""Site check: web cache poisoning via an unkeyed request header (CWE-16).

Caches key entries on a subset of the request (method + URL + a few headers). If the
application reflects a header that is *not* part of the cache key — ``X-Forwarded-Host``
is the classic one — into a **cacheable** response, an attacker can send one poisoned
request and have the malicious response served from cache to every later visitor.

The check requires *both* conditions before reporting, which is what keeps it
low-false-positive:

  1. **Reflection** — a unique marker sent only in the unkeyed header comes back in
     the response body or a response header (e.g. an absolute URL / ``Location``).
  2. **Cacheability** — the response advertises that it can be cached (``Cache-Control:
     public``/``max-age``, an ``Age`` header, or an ``X-Cache: HIT``-style marker) and
     is not ``no-store``/``private``.

Reflection alone is only a mild issue; cacheable-but-unreflected is normal. Together
they are a poisoning primitive. Bounded to a small endpoint sample.
"""

from __future__ import annotations

from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import REQUEST_DESYNC
from ..engine import Finding, RiskClass, Severity
from .base import SiteCheck

# A unique, attacker-controlled-looking value that will not occur naturally.
_MARKER = "dast-cachepoison-9f31.example"
_UNKEYED_HEADERS = ("X-Forwarded-Host", "X-Host", "X-Forwarded-Scheme", "X-Forwarded-Server")
_MAX_ENDPOINTS = 6

_REMEDIATION = (
    "Do not reflect unkeyed request headers (X-Forwarded-Host, etc.) into responses. "
    "If reflection is required, include those headers in the cache key, or mark the "
    "affected responses uncacheable (Cache-Control: no-store). Strip untrusted "
    "X-Forwarded-* headers at the edge before they reach the origin."
)


class CachePoisoningCheck(SiteCheck):
    check_id = "web-cache-poisoning"
    name = "Web cache poisoning via unkeyed header"
    cwe = "CWE-16"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.HIGH
    cvss = REQUEST_DESYNC
    risk_class = RiskClass.INTRUSIVE  # sends crafted headers, non-destructive

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        findings: list[Finding] = []
        for url in self._sample(base_url, endpoints):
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
        for header in _UNKEYED_HEADERS:
            result = await prober.send(ProbeRequest("GET", url, headers={header: _MARKER}))
            if not result.ok or result.transaction is None:
                continue
            tx = result.transaction
            where = self._reflection_location(tx)
            if where is None:
                continue
            cache_reason = self._cacheability(tx)
            if cache_reason is None:
                continue
            return self._finding(url, header, where, cache_reason, tx)
        return None

    @staticmethod
    def _reflection_location(tx: HttpTransaction) -> str | None:
        if _MARKER in (tx.text or ""):
            return "response body"
        for name, value in tx.response_headers.items():
            if _MARKER in value:
                return f"response header {name}"
        return None

    @staticmethod
    def _cacheability(tx: HttpTransaction) -> str | None:
        h = tx.response_headers
        cc = h.get("cache-control", "").lower()
        if "no-store" in cc or "private" in cc:
            return None  # explicitly not shared-cacheable
        if "public" in cc:
            return "Cache-Control: public"
        if "max-age" in cc and "max-age=0" not in cc and "no-cache" not in cc:
            return f"Cache-Control: {cc}"
        if "age" in h:
            return "served from cache (Age header present)"
        for marker in ("x-cache", "cf-cache-status", "x-cache-hits"):
            if "hit" in h.get(marker, "").lower():
                return f"{marker}: {h[marker]}"
        return None

    def _finding(
        self, url: str, header: str, where: str, cache_reason: str, tx: HttpTransaction
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title="Web cache poisoning via unkeyed header",
            severity=self.severity,
            confidence=0.7,
            cwe=self.cwe,
            target_url=url,
            param=header,
            location="header",
            method="GET",
            owasp=self.owasp,
            evidence={
                "unkeyed_header": header,
                "reflected_in": where,
                "cacheability": cache_reason,
                "marker": _MARKER,
                "detail": (
                    f"The unkeyed header {header!r} was reflected into the {where} of a "
                    f"response that is cacheable ({cache_reason}). A single poisoned request "
                    "can therefore be cached and served to other users."
                ),
                "verification": "Re-request the URL without the header from a fresh "
                "client and confirm the marker is served back from cache.",
            },
            remediation=_REMEDIATION,
            transaction=tx,
            # Reflection and cacheability are observed; that the cache actually
            # serves the poisoned copy to someone else is inferred.
            verified=False,
        )
