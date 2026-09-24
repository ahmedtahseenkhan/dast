"""Flow check: a GraphQL server with no query depth or complexity limit
(CWE-770 / OWASP API4 — Unrestricted Resource Consumption).

GraphQL lets a client choose the shape of the response, which is the point of it and
also the problem. Where a schema has a cycle — an author with books with an author —
a short document asks for an exponential amount of work:

    { author { books { author { books { author { … } } } } } }

Fifteen levels of that is a handful of bytes out and a database melting down. Unlike
REST there is no endpoint to rate-limit differently: every query is a POST to the same
URL, so per-route limits and WAF rules see one ordinary request.

**The test has to distinguish a limit from a small dataset**, the same trap as the
pagination check. Asking once and getting a 200 proves nothing: the server may have a
depth limit the query never reached, or the traversal may terminate because there is
no data. So it asks twice, with the *same* cycle at two depths:

* shallow — establishes the endpoint answers this shape at all;
* deep — the same query nested far past any sane limit.

A server that answers both has no ceiling. One that rejects the deep query, or errors
on it, has a limit and is not reported. If the shallow query fails there is nothing to
compare and the check stays quiet rather than guessing.

Read-only: both probes are queries, never mutations. The deep query is deliberately
built from a cycle the schema itself declares — an invented one would be a syntax
error, and a valid-looking query the server rejects for the wrong reason tells us
nothing.
"""

from __future__ import annotations

import json

from scanner.importers import Operation
from scanner.inputs import InjectableInput
from scanner.transport import Prober, ProbeRequest

from ..cvss import MISSING_THROTTLING
from ..engine import Finding, Severity
from .base import FlowCheck

#: Shallow and deep repetitions of the schema's own cycle. 12 is far past any
#: deliberate limit (libraries default to 5–10) and still one small request.
_SHALLOW = 2
_DEEP = 12

_REMEDIATION = (
    "Enforce a maximum query depth and a cost/complexity budget at the GraphQL layer — "
    "graphql-depth-limit, graphql-cost-analysis, or the equivalent for your server — and "
    "reject documents that exceed it before execution. A per-route rate limit cannot "
    "help here: every query is one POST to the same URL."
)


class GraphqlDepthLimitCheck(FlowCheck):
    """Probes a GraphQL endpoint for a depth or complexity ceiling.

    Needs the schema, because the nesting has to follow a cycle the schema actually
    declares; without one it is inert, which is every non-GraphQL scan.
    """

    check_id = "graphql-no-depth-limit"
    name = "GraphQL query depth is unlimited"
    cwe = "CWE-770"
    owasp = "API4:2023 Unrestricted Resource Consumption"
    severity = Severity.MEDIUM
    cvss = MISSING_THROTTLING

    def __init__(self, operations: list[Operation] | None = None,
                 schema: dict | None = None) -> None:
        self._operations = list(operations or [])
        self._schema = schema or {}

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del inputs, endpoints
        cycle = _find_cycle(self._schema)
        if cycle is None:
            return []
        endpoint = next(
            (op.url for op in self._operations if op.url and not op.writes), ""
        )
        if not endpoint:
            return []

        root_field, path = cycle
        shallow = await self._ask(prober, endpoint, root_field, path, _SHALLOW)
        if shallow is None:
            return []  # the endpoint does not answer this shape; nothing to compare

        deep = await self._ask(prober, endpoint, root_field, path, _DEEP)
        if deep is None:
            return []  # rejected the deep query — a limit exists

        return [Finding(
            check_id=self.check_id,
            title="GraphQL accepts arbitrarily deep queries",
            severity=self.severity,
            confidence=0.8,
            cwe=self.cwe,
            owasp=self.owasp,
            target_url=endpoint,
            method="POST",
            evidence={
                "root_field": root_field,
                "cycle": " → ".join(path),
                "shallow_depth": _SHALLOW,
                "deep_depth": _DEEP,
                "note": (
                    f"The schema's own cycle ({' → '.join(path)}) was requested at depth "
                    f"{_SHALLOW} and again at depth {_DEEP}; both were executed. A client "
                    "can therefore ask for an arbitrary amount of work in one small "
                    "request. Every query is a POST to one URL, so a per-route rate limit "
                    "does not see it."
                ),
                "verification_proof": str(_DEEP),
            },
            remediation=_REMEDIATION,
            transaction=deep,
            verified=True,
        )]

    @staticmethod
    async def _ask(prober: Prober, endpoint: str, root: str, path: list[str], depth: int):  # type: ignore[no-untyped-def]
        """Send the cycle nested ``depth`` times; None when the server refused it."""
        selection = "__typename"
        for _ in range(depth):
            for step in reversed(path):
                selection = f"{step} {{ {selection} }}"
        document = f"query probe {{ {root} {{ {selection} }} }}"
        result = await prober.send(ProbeRequest(
            method="POST", url=endpoint,
            content=json.dumps({"query": document}),
            headers={"Content-Type": "application/json"},
            marker=f"graphql-depth-{depth}",
        ))
        if not result.ok or result.transaction is None:
            return None
        tx = result.transaction
        if not (200 <= tx.status_code < 300):
            return None
        # GraphQL reports refusal in the body with a 200, so the status is not enough.
        try:
            body = json.loads(tx.text)
        except ValueError:
            return None
        if isinstance(body, dict) and body.get("errors"):
            return None
        return tx


def _find_cycle(schema: dict) -> tuple[str, list[str]] | None:
    """A root query field and a field path that returns to the same type.

    ``{"Query": [("author", "Author")], "Author": [("books", "Book")], ...}`` →
    ``("author", ["books", "author"])``. Without a real cycle the deep query cannot
    be built, and inventing field names would only produce a syntax error the server
    rejects for reasons that say nothing about its limits.
    """
    types = schema.get("types") or {}
    root = schema.get("query_type") or "Query"
    for field_name, field_type in types.get(root) or []:
        seen: dict[str, list[str]] = {field_type: []}
        stack = [(field_type, [])]
        while stack:
            current, path = stack.pop(0)
            if len(path) > 4:
                continue
            for name, target in types.get(current) or []:
                step = [*path, name]
                if target == field_type:
                    return field_name, step
                if target not in seen and target in types:
                    seen[target] = step
                    stack.append((target, step))
    return None
