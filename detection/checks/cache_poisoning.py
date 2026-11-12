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

**Safety — never poison the real page.** If the target *is* vulnerable, the probe itself
gets cached. So every probe goes to the endpoint with its own random cache-buster query
parameter, a URL no real visitor requests, and carries its own random marker. Before any
crafted header is sent, a plain request to a fresh cache-buster URL must come back as a
cache *miss*: a hit there means the cache ignores the query string, the buster would not
isolate anything, and the endpoint is skipped untested.

**Confirmation.** With the probe isolated, the check can do what the old version only
described: re-request the same cache-buster URL without the header. If the marker comes
back, the cache really served the poisoned copy — verified. If not, the finding stays an
unverified primitive (reflected + advertised as cacheable).
"""

from __future__ import annotations

import secrets

from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import REQUEST_DESYNC
from ..engine import Finding, RiskClass, Severity
from .base import SiteCheck

#: Prefix of the per-probe marker; the full marker adds random hex so a copy cached by
#: an earlier scan can never be mistaken for this probe's reflection.
_MARKER = "dast-cachepoison"
#: Query parameter carrying the per-probe cache-buster.
_BUSTER_PARAM = "dast_cb"
_UNKEYED_HEADERS = ("X-Forwarded-Host", "X-Host", "X-Forwarded-Scheme", "X-Forwarded-Server")
_MAX_ENDPOINTS = 6
#: CDN cache statuses that say "this response was not cached and will not be".
_NOT_CACHED_STATUSES = ("dynamic", "bypass")


def _token() -> str:
    return secrets.token_hex(6)


def _marker() -> str:
    return f"{_MARKER}-{_token()}.example"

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
        if not await self._buster_isolates(url, prober):
            return None  # the cache ignores the query string: probing could poison url
        for header in _UNKEYED_HEADERS:
            buster = {_BUSTER_PARAM: _token()}
            marker = _marker()
            result = await prober.send(
                ProbeRequest("GET", url, params=buster, headers={header: marker})
            )
            if not result.ok or result.transaction is None:
                continue
            tx = result.transaction
            where = self._reflection_location(tx, marker)
            if where is None:
                continue
            cache_reason = self._cacheability(tx)
            if cache_reason is None:
                continue
            served = await self._served_from_cache(url, buster, marker, prober)
            return self._finding(url, header, where, cache_reason, marker, tx, served)
        return None

    async def _buster_isolates(self, url: str, prober: Prober) -> bool:
        """A fresh cache-buster URL must be a cache miss before anything is sent with
        a crafted header. A hit means the query string is not in the cache key, so a
        poisoned copy would land on the real page every visitor gets.

        Two different busters are tried: on a cold cache the first is a miss either
        way, and only the second shows whether the buster made a new cache entry."""
        for _ in range(2):
            result = await prober.send(
                ProbeRequest("GET", url, params={_BUSTER_PARAM: _token()})
            )
            if not result.ok or result.transaction is None:
                return False
            if _was_cache_hit(result.transaction):
                return False
        return True

    async def _served_from_cache(
        self, url: str, buster: dict[str, str], marker: str, prober: Prober
    ) -> HttpTransaction | None:
        """Re-request the same isolated URL *without* the header: the marker coming
        back can only be the cache serving the poisoned copy."""
        result = await prober.send(ProbeRequest("GET", url, params=dict(buster)))
        if not result.ok or result.transaction is None:
            return None
        tx = result.transaction
        return tx if self._reflection_location(tx, marker) is not None else None

    @staticmethod
    def _reflection_location(tx: HttpTransaction, marker: str) -> str | None:
        if marker in (tx.text or ""):
            return "response body"
        for name, value in tx.response_headers.items():
            if marker in value:
                return f"response header {name}"
        return None

    @staticmethod
    def _cacheability(tx: HttpTransaction) -> str | None:
        h = tx.response_headers
        cc = h.get("cache-control", "").lower()
        if "no-store" in cc or "private" in cc:
            return None  # explicitly not shared-cacheable
        if h.get("cf-cache-status", "").lower() in _NOT_CACHED_STATUSES:
            return None  # the CDN says it did not, and will not, cache this response
        if "public" in cc:
            return "Cache-Control: public"
        if "max-age" in cc and "max-age=0" not in cc and "no-cache" not in cc:
            return f"Cache-Control: {cc}"
        # Note: an ``Age`` header alone is NOT taken as cacheability — it means the
        # response was served from a cache (a hit signal, used in _was_cache_hit),
        # which a freshly generated reflected response would not carry. Requiring an
        # explicit public/max-age or an X-Cache HIT keeps this from firing on any
        # proxied response.
        for marker in ("x-cache", "cf-cache-status", "x-cache-hits"):
            if "hit" in h.get(marker, "").lower():
                return f"{marker}: {h[marker]}"
        return None

    def _finding(
        self,
        url: str,
        header: str,
        where: str,
        cache_reason: str,
        marker: str,
        tx: HttpTransaction,
        served: HttpTransaction | None,
    ) -> Finding:
        evidence = {
            "unkeyed_header": header,
            "reflected_in": where,
            "cacheability": cache_reason,
            "marker": marker,
            "cache_buster": _BUSTER_PARAM,
        }
        if served is not None:
            evidence["detail"] = (
                f"The unkeyed header {header!r} was reflected into the {where}, and a "
                "second request for the same URL without the header was served the "
                "marker back from cache. A single poisoned request is served to later "
                "visitors."
            )
            evidence["verification_proof"] = marker
        else:
            evidence["detail"] = (
                f"The unkeyed header {header!r} was reflected into the {where} of a "
                f"response that advertises it is cacheable ({cache_reason}). A re-request "
                "without the header did not come back from cache, so poisoning is "
                "possible but not demonstrated."
            )
            evidence["verification"] = (
                "Re-request a cache-busted URL without the header from a fresh client "
                "and confirm the marker is served back from cache."
            )
        return Finding(
            check_id=self.check_id,
            title=(
                "Web cache poisoning via unkeyed header" if served is not None
                else "Possible web cache poisoning via unkeyed header"
            ),
            # Rated on what was shown: demonstrated poisoning is the class's High; the
            # bare primitive (reflected + advertised cacheable) is Medium.
            severity=self.severity if served is not None else Severity.MEDIUM,
            confidence=0.95 if served is not None else 0.6,
            cwe=self.cwe,
            target_url=url,
            param=header,
            location="header",
            method="GET",
            owasp=self.owasp,
            evidence=evidence,
            remediation=_REMEDIATION,
            # The proving response is the cache serving the marker to a request that
            # never sent it; without that, only the primitive was observed.
            transaction=served if served is not None else tx,
            verified=served is not None,
        )


def _was_cache_hit(tx: HttpTransaction) -> bool:
    """The response came from a cache rather than the origin."""
    h = tx.response_headers
    age = h.get("age", "").strip()
    if age.isdigit() and int(age) > 0:
        return True
    return any("hit" in h.get(name, "").lower()
               for name in ("x-cache", "cf-cache-status", "x-cache-hits"))
