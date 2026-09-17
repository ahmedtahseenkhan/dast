"""Site check: exposed API documentation / specification endpoints (CWE-200).

Modern targets ship an OpenAPI/Swagger spec or a GraphQL/API-docs UI, and it is
frequently left reachable in production. An exposed spec is a reconnaissance
goldmine — it enumerates every route, parameter, and auth scheme for an attacker.

This probes a small, curated list of well-known locations off the host root and
reports any that return a genuine spec (matched by content signature, not merely a
200, so an SPA catch-all cannot trip it). Discovering the spec here also tells the
operator to feed it in via ``--openapi`` so every active check fuzzes those
operations — the auto-feed into the input set is deliberately kept manual so an
enormous spec cannot silently explode the scan surface without the operator opting in.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from scanner.transport import Prober, ProbeRequest

from ..cvss import INFO_DISCLOSURE
from ..engine import Finding, Severity
from .base import SiteCheck

# JSON specs carry an unambiguous version marker; the UI pages carry their bundle
# name. Both signatures are specific enough to reject a generic HTML/JSON 200.
_SPEC_SIG = re.compile(r'"swagger"\s*:\s*"2\.|"openapi"\s*:\s*"3\.', re.IGNORECASE)
_UI_SIG = re.compile(r"swagger-ui|redoc|Swagger UI|ReDoc", re.IGNORECASE)

_SPEC_PATHS = (
    "swagger.json", "openapi.json", "swagger/v1/swagger.json", "v2/api-docs",
    "v3/api-docs", "api-docs", "api/swagger.json", "api/openapi.json",
    "openapi.yaml", "swagger.yaml",
)
_UI_PATHS = ("swagger-ui.html", "swagger/index.html", "swagger/", "api-docs/", "redoc")


class ApiDocsExposureCheck(SiteCheck):
    check_id = "api-docs-exposure"
    name = "Exposed API specification / docs"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = INFO_DISCLOSURE

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        parts = urlsplit(base_url)
        root = f"{parts.scheme}://{parts.netloc}/"
        findings: list[Finding] = []

        for path in _SPEC_PATHS:
            hit = await self._probe(root, path, _SPEC_SIG, prober)
            if hit is not None:
                findings.append(self._finding(hit[0], hit[1], is_spec=True))
                break  # one machine-readable spec is enough to make the point

        for path in _UI_PATHS:
            hit = await self._probe(root, path, _UI_SIG, prober)
            if hit is not None:
                findings.append(self._finding(hit[0], hit[1], is_spec=False))
                break
        return findings

    @staticmethod
    async def _probe(root: str, path: str, sig: re.Pattern, prober: Prober):  # type: ignore[no-untyped-def]
        url = urljoin(root, path)
        res = await prober.send(ProbeRequest("GET", url))
        if not res.ok or res.transaction is None:
            return None
        tx = res.transaction
        if tx.status_code != 200 or not tx.text or not sig.search(tx.text):
            return None
        return url, tx

    def _finding(self, url: str, tx, *, is_spec: bool) -> Finding:  # type: ignore[no-untyped-def]
        kind = "specification" if is_spec else "documentation UI"
        return Finding(
            check_id=self.check_id,
            title=f"Exposed API {kind}",
            severity=Severity.LOW,
            confidence=0.9,
            cwe=self.cwe,
            cvss=INFO_DISCLOSURE,
            target_url=url,
            location="path",
            method="GET",
            owasp=self.owasp,
            evidence={
                "url": url,
                "snippet": tx.text[:200],
                "note": "The API surface is publicly enumerable. Feed the spec to the "
                "scanner with --openapi to fuzz every declared operation.",
            },
            remediation=(
                "Do not expose API specs or docs UIs in production, or place them "
                "behind authentication. Keep them to internal/staging environments."
            ),
            transaction=tx,
            verified=True,  # the spec/UI signature is in the fetched body
        )
