"""Site check: GraphQL endpoint security posture.

Locates a GraphQL endpoint on the host, then probes commonly-misconfigured
behaviours — each emitted as its own finding:

  * **Introspection enabled** (CWE-200) — anyone can download the full schema (every
    type, field, mutation): a reconnaissance goldmine that should be off in prod.
  * **Field suggestions enabled** (CWE-200) — even with introspection off, "Did you
    mean …" hints on a misspelled field leak schema names one guess at a time.
  * **Query batching enabled** (CWE-770) — the server processes an *array* of queries
    in one request, which amplifies brute-force (e.g. login/OTP) and enables
    denial-of-service by bypassing per-request rate limits.

The posture probes above are all read-only GraphQL queries. A separate
:class:`GraphqlInjectionCheck` additionally tests whether user input inside a GraphQL
*argument* reaches a backend data store unsanitised (CWE-89 / CWE-943): it injects a
stray quote into common query fields and confirms a database error surfaces that a
benign value did not — the same error-based differential the SQL/NoSQL checks use.
No mutations are ever sent.
"""

from __future__ import annotations

import json

from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import (
    INFO_DISCLOSURE,
    INJECTION_DATA_ACCESS,
    MINOR_EXPOSURE,
    MISSING_THROTTLING,
    CvssMetrics,
)
from ..engine import Finding, Severity
from ..payloads.injection_misc import NOSQL_ERROR_SIGNATURES
from ..payloads.sqli import has_sql_error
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
_REMEDIATION_INJECTION = (
    "Never build backend queries by string-concatenating GraphQL argument values. "
    "Use parameterised queries / an ORM, validate and type-check every argument, and "
    "return generic errors so database messages do not leak to the client."
)


def _candidates(base_url: str, endpoints: list[str]) -> list[str]:
    root = base_url.rstrip("/") + "/"
    urls = [root + p for p in _PATHS]
    for e in endpoints:
        canon = canonical_endpoint(e)
        if "graphql" in canon.lower() and canon not in urls:
            urls.append(canon)
    return urls


async def _post_tx(url: str, content: str, prober: Prober) -> HttpTransaction | None:
    result = await prober.send(ProbeRequest("POST", url, headers=_HEADERS, content=content))
    if not result.ok or result.transaction is None:
        return None
    return result.transaction


async def _post(url: str, content: str, prober: Prober) -> str | None:
    tx = await _post_tx(url, content, prober)
    return tx.text if tx is not None else None


def _is_graphql(body: str) -> bool:
    try:
        doc = json.loads(body)
    except ValueError:
        return False
    return isinstance(doc, dict) and ("data" in doc or "errors" in doc)


async def find_graphql_endpoint(
    base_url: str, endpoints: list[str], prober: Prober
) -> str | None:
    """The first candidate URL that answers like a GraphQL endpoint, or None."""
    for url in _candidates(base_url, endpoints):
        body = await _post(url, _PROBE_QUERY, prober)
        if body is not None and _is_graphql(body):
            return url
    return None


def _has_db_error(text: str) -> str | None:
    """A SQL *or* NoSQL backend error signature in ``text``, or None."""
    sig = has_sql_error(text)
    if sig is not None:
        return sig
    for pattern in NOSQL_ERROR_SIGNATURES:
        m = pattern.search(text)
        if m:
            return m.group(0)
    return None


class GraphqlIntrospectionCheck(SiteCheck):
    check_id = "graphql-introspection"
    name = "GraphQL endpoint misconfiguration"
    cwe = "CWE-200"
    also_cwes = ("CWE-770",)
    also_emits = ("graphql-batching", "graphql-field-suggestion")
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.MEDIUM
    cvss = INFO_DISCLOSURE

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        endpoint = await find_graphql_endpoint(base_url, endpoints, prober)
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
                cvss=MINOR_EXPOSURE,
            ))
        if await self._batching_enabled(endpoint, prober):
            findings.append(self._finding(
                endpoint, "graphql-batching", "GraphQL query batching is enabled",
                "CWE-770", Severity.MEDIUM,
                "A batched array of queries was executed in one request, enabling "
                "rate-limit bypass and DoS amplification.",
                cvss=MISSING_THROTTLING,
            ))
        return findings

    async def _introspection_enabled(self, url: str, prober: Prober) -> bool:
        body = await _post(url, _INTROSPECTION, prober)
        if not body or "__schema" not in body:
            return False
        try:
            doc = json.loads(body)
        except ValueError:
            return False
        schema = doc.get("data", {}).get("__schema") if isinstance(doc, dict) else None
        return isinstance(schema, dict) and "types" in schema

    async def _field_suggestions_enabled(self, url: str, prober: Prober) -> bool:
        body = await _post(url, _TYPO_QUERY, prober)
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
        body = await _post(url, _BATCH_QUERY, prober)
        if not body:
            return False
        try:
            doc = json.loads(body)
        except ValueError:
            return False
        # A batched response is a JSON array with one result per query.
        return isinstance(doc, list) and len(doc) >= 2 and all(isinstance(x, dict) for x in doc)

    def _finding(
        self, url: str, check_id: str, title: str, cwe: str, severity: Severity, note: str,
        cvss: CvssMetrics | None = None,
    ) -> Finding:
        return Finding(
            check_id=check_id,
            cvss=cvss,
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


# Common query fields and the argument we inject through, so we can probe injection
# without the schema. Each entry is a query template with a ``{v}`` value slot.
_INJECTION_TEMPLATES = (
    '{{"query":"{{ user(id: \\"{v}\\") {{ id }} }}"}}',
    '{{"query":"{{ users(filter: \\"{v}\\") {{ id }} }}"}}',
    '{{"query":"{{ node(id: \\"{v}\\") {{ id }} }}"}}',
    '{{"query":"{{ search(query: \\"{v}\\") {{ id }} }}"}}',
    '{{"query":"{{ product(id: \\"{v}\\") {{ id }} }}"}}',
)
_BENIGN_VALUE = "dast1"
_QUOTE_PAYLOAD = "dast1'"


class GraphqlInjectionCheck(SiteCheck):
    """Error-based injection through a GraphQL argument (CWE-89 / CWE-943).

    Mirrors the SQL/NoSQL error-based discipline: for a set of common query fields,
    send a benign argument then the same argument with a stray quote, and flag only
    when the quote makes a *database* error surface that the benign value did not —
    proof the argument reaches a data store unsanitised. Read-only queries only.
    """

    check_id = "graphql-injection"
    name = "GraphQL injection (argument reaches a data store)"
    cwe = "CWE-89"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = INJECTION_DATA_ACCESS

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        endpoint = await find_graphql_endpoint(base_url, endpoints, prober)
        if endpoint is None:
            return []
        for template in _INJECTION_TEMPLATES:
            finding = await self._probe(endpoint, template, prober)
            if finding is not None:
                return [finding]
        return []

    async def _probe(
        self, endpoint: str, template: str, prober: Prober
    ) -> Finding | None:
        benign = await _post(endpoint, template.format(v=_BENIGN_VALUE), prober)
        if benign is None or _has_db_error(benign) is not None:
            return None  # transport trouble, or already noisy → no clean differential
        attack_tx = await _post_tx(endpoint, template.format(v=_QUOTE_PAYLOAD), prober)
        if attack_tx is None:
            return None
        signature = _has_db_error(attack_tx.text or "")
        if signature is None:
            return None
        field = template.split("{{ ", 1)[-1].split("(", 1)[0].strip()
        return Finding(
            check_id=self.check_id,
            title="GraphQL injection (database error surfaced from an argument)",
            severity=Severity.HIGH,
            confidence=0.9,
            cwe=self.cwe,
            cvss=INJECTION_DATA_ACCESS,
            target_url=endpoint,
            param=field,
            location="body",
            method="POST",
            owasp=self.owasp,
            evidence={
                "endpoint": endpoint,
                "field": field,
                "payload": _QUOTE_PAYLOAD,
                "error_signature": signature,
                "detail": (
                    f"A stray quote in the '{field}' argument produced a backend "
                    f"database error ({signature!r}) that the benign value did not, so "
                    "the argument is concatenated into a data-store query unsanitised."
                ),
            },
            remediation=_REMEDIATION_INJECTION,
            transaction=attack_tx,
            verified=True,  # quote-driven DB error the benign value did not raise
        )
