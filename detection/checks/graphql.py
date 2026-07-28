"""Site check: GraphQL endpoint security posture.

Locates a GraphQL endpoint on the host, then probes three commonly-misconfigured
behaviours — each emitted as its own finding:

  * **Introspection enabled** (CWE-200) — anyone can download the full schema (every
    type, field, mutation): a reconnaissance goldmine that should be off in prod.
  * **Field suggestions enabled** (CWE-200) — even with introspection off, "Did you
    mean …" hints on a misspelled field leak schema names one guess at a time.
  * **Query batching enabled** (CWE-770) — the server processes an *array* of queries
    in one request, which amplifies brute-force (e.g. login/OTP) and enables
    denial-of-service by bypassing per-request rate limits.

All probes are read-only GraphQL queries — no mutations are sent.
"""

from __future__ import annotations

import json

from scanner.inputs import canonical_endpoint
from scanner.transport import Prober, ProbeRequest

from ..cvss import INFO_DISCLOSURE
from ..engine import Finding, Severity
from .base import SiteCheck

_PATHS = ("graphql", "api/graphql", "v1/graphql", "graphql/console", "query", "gql")
_HEADERS = {"Content-Type": "application/json", "Accept": "application/json"}
_PROBE_QUERY = '{"query":"{__typename}"}'
_INTROSPECTION = '{"query":"{__schema{queryType{name} types{name}}}"}'
# A deliberately-misspelled field: a server with suggestions replies "Did you mean …".
_TYPO_QUERY = '{"query":"{__typenam}"}'
# Two identical queries in one batch array; a server that runs both supports batching.
_BATCH_QUERY = '[{"query":"{__typename}"},{"query":"{__typename}"}]'

_REMEDIATION = (
    "Disable introspection and field suggestions in production, disable query "
    "batching (or cap batch size), and enforce query depth/complexity limits, "
    "authentication, and rate limits on the GraphQL endpoint."
)


class GraphqlIntrospectionCheck(SiteCheck):
    check_id = "graphql-introspection"
    name = "GraphQL endpoint misconfiguration"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.MEDIUM
    cvss = INFO_DISCLOSURE

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        endpoint = await self._find_endpoint(base_url, endpoints, prober)
        if endpoint is None:
            return []
        findings: list[Finding] = []
        if await self._introspection_enabled(endpoint, prober):
            findings.append(self._finding(
                endpoint, "graphql-introspection", "GraphQL introspection is enabled",
                "CWE-200", Severity.MEDIUM,
                "An introspection query returned a full __schema.",
            ))
        if await self._field_suggestions_enabled(endpoint, prober):
            findings.append(self._finding(
                endpoint, "graphql-field-suggestion", "GraphQL field suggestions are enabled",
                "CWE-200", Severity.LOW,
                "A misspelled field drew a 'Did you mean …' hint, leaking schema names.",
            ))
        if await self._batching_enabled(endpoint, prober):
            findings.append(self._finding(
                endpoint, "graphql-batching", "GraphQL query batching is enabled",
                "CWE-770", Severity.MEDIUM,
                "A batched array of queries was executed in one request, enabling "
                "rate-limit bypass and DoS amplification.",
            ))
        return findings

    async def _find_endpoint(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> str | None:
        for url in self._candidates(base_url, endpoints):
            body = await self._post(url, _PROBE_QUERY, prober)
            if body is not None and self._is_graphql(body):
                return url
        return None

    def _candidates(self, base_url: str, endpoints: list[str]) -> list[str]:
        root = base_url.rstrip("/") + "/"
        urls = [root + p for p in _PATHS]
        for e in endpoints:
            canon = canonical_endpoint(e)
            if "graphql" in canon.lower() and canon not in urls:
                urls.append(canon)
        return urls

    async def _post(self, url: str, content: str, prober: Prober) -> str | None:
        result = await prober.send(ProbeRequest("POST", url, headers=_HEADERS, content=content))
        if not result.ok or result.transaction is None:
            return None
        return result.transaction.text

    @staticmethod
    def _is_graphql(body: str) -> bool:
        try:
            doc = json.loads(body)
        except ValueError:
            return False
        return isinstance(doc, dict) and ("data" in doc or "errors" in doc)

    async def _introspection_enabled(self, url: str, prober: Prober) -> bool:
        body = await self._post(url, _INTROSPECTION, prober)
        if not body or "__schema" not in body:
            return False
        try:
            doc = json.loads(body)
        except ValueError:
            return False
        schema = doc.get("data", {}).get("__schema") if isinstance(doc, dict) else None
        return isinstance(schema, dict) and "types" in schema

    async def _field_suggestions_enabled(self, url: str, prober: Prober) -> bool:
        body = await self._post(url, _TYPO_QUERY, prober)
        if not body:
            return False
        try:
            doc = json.loads(body)
        except ValueError:
            return False
        messages = " ".join(
            str(e.get("message", "")) for e in doc.get("errors", []) if isinstance(e, dict)
        ).lower()
        return "did you mean" in messages

    async def _batching_enabled(self, url: str, prober: Prober) -> bool:
        body = await self._post(url, _BATCH_QUERY, prober)
        if not body:
            return False
        try:
            doc = json.loads(body)
        except ValueError:
            return False
        # A batched response is a JSON array with one result per query.
        return isinstance(doc, list) and len(doc) >= 2 and all(isinstance(x, dict) for x in doc)

    def _finding(
        self, url: str, check_id: str, title: str, cwe: str, severity: Severity, note: str
    ) -> Finding:
        return Finding(
            check_id=check_id,
            title=title,
            severity=severity,
            confidence=0.9,
            cwe=cwe,
            target_url=url,
            location="body",
            method="POST",
            owasp="A05:2021 Security Misconfiguration",
            evidence={"endpoint": url, "note": note},
            remediation=_REMEDIATION,
            verified=True,
        )
