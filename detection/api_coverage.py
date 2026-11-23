"""Per-endpoint coverage for an API scan: what was actually testable.

A DAST run against an API has a failure mode that looks exactly like success. The
importer builds a sample request from the schema; the API's validator rejects it with
``422``; every payload the scanner then sends to that endpoint is graded against the
*validator's* response, not the handler's. Nothing is found, and the report says
"clean". The endpoint was never tested at all.

That is not a rare edge: it is the normal outcome of a spec with a ``pattern``, an
unusual ``format``, a required field our sampler guessed wrong, or a base URL that is
one path segment off. It cannot be fixed by trying harder at sample generation — some
constraints are not solvable from the document — so the scan has to be able to *say*
which endpoints it reached.

This module sends one well-formed request per operation before the active pass and
records the answer. The result is used two ways: as a coverage table the operator
reads next to the findings, and as the honest denominator for "no issues found".

It is deliberately read-only. Only safe methods are baselined; a ``DELETE`` is not
sent to find out whether it would work.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from scanner.importers import Operation
from scanner.session_ending import ends_session
from scanner.transport import Prober, ProbeRequest

from .responder import not_application

#: Methods safe to send once, purely to observe. A write is not baselined: finding
#: out whether ``DELETE /orders/1`` works means deleting it.
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: What an operation's baseline tells us. Ordered worst-to-best for reporting.
TESTED = "tested"
NEEDS_CREDENTIALS = "needs_credentials"
NOT_FOUND = "not_found"
REJECTED = "rejected"
SERVER_ERROR = "server_error"
UNREACHABLE = "unreachable"
#: Answered by something in front of the API (a rate limiter, the CDN's error page, a
#: bot challenge or a WAF block) even after a retry. Before this existed a 429 fell
#: through to TESTED and a WAF 403 to NEEDS_CREDENTIALS.
REFUSED = "refused"
NOT_BASELINED = "not_baselined"

#: Short label for a coverage summary line ("3 rejected the sample, 1 not found").
API_COVERAGE_LABELS = {
    NEEDS_CREDENTIALS: "were refused (401/403)",
    NOT_FOUND: "were not found (404)",
    REJECTED: "rejected the request the definition describes",
    SERVER_ERROR: "failed with a server error",
    UNREACHABLE: "could not be reached",
    REFUSED: "were answered by a rate limiter, CDN or WAF, not the API",
}

#: Plain-English meaning, shown in the report beside each endpoint.
STATUS_MEANING = {
    TESTED: "Reached and testable — findings for this endpoint are meaningful.",
    NEEDS_CREDENTIALS: (
        "Answered 401/403. The scan was turned away, so no finding here means "
        "'not tested', not 'secure' — check the credentials."
    ),
    NOT_FOUND: (
        "Answered 404. The endpoint is not deployed at this base URL, or the base "
        "URL is wrong — nothing here was tested."
    ),
    REJECTED: (
        "Rejected the request the definition describes (400/422). Every payload sent "
        "here was graded by the validator, not the application — treat as untested."
    ),
    SERVER_ERROR: (
        "Failed with a server error on its own documented request. Later probes hit "
        "the same broken handler, so results for this endpoint are unreliable."
    ),
    UNREACHABLE: "Could not be reached at all (connection refused, DNS, timeout).",
    REFUSED: (
        "Answered by a rate limiter, the CDN's error page, a bot challenge or a WAF, "
        "not by the API, even after a retry. Nothing here was tested. Lower the scan "
        "rate, or allow-list the scanner at the edge."
    ),
    NOT_BASELINED: (
        "A write operation, not sent: confirming it would change real data. Its "
        "inputs were still fuzzed if you selected it."
    ),
}


@dataclass(frozen=True)
class EndpointCoverage:
    operation: str
    method: str
    path: str
    url: str
    status: str
    status_code: int | None = None
    content_type: str | None = None
    bytes: int | None = None
    elapsed_ms: float | None = None
    #: The validator's own words when it rejected us — the one thing that tells an
    #: operator how to fix the sample.
    detail: str = ""

    @property
    def testable(self) -> bool:
        return self.status == TESTED

    def to_dict(self) -> dict:
        return {
            "operation": self.operation,
            "method": self.method,
            "path": self.path,
            "url": self.url,
            "status": self.status,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "bytes": self.bytes,
            "elapsed_ms": round(self.elapsed_ms, 1) if self.elapsed_ms is not None else None,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class ApiCoverage:
    endpoints: list[EndpointCoverage] = field(default_factory=list)

    @property
    def tested(self) -> int:
        return sum(1 for e in self.endpoints if e.testable)

    @property
    def total(self) -> int:
        return len(self.endpoints)

    @property
    def untested(self) -> list[EndpointCoverage]:
        return [e for e in self.endpoints if not e.testable and e.status != NOT_BASELINED]

    def to_dict(self) -> dict:
        counts: dict[str, int] = {}
        for e in self.endpoints:
            counts[e.status] = counts.get(e.status, 0) + 1
        return {
            "tested": self.tested,
            "total": self.total,
            "counts": counts,
            "endpoints": [e.to_dict() for e in self.endpoints],
        }


def _is_readable(op: Operation) -> bool:
    """Whether sending this operation once only observes.

    ``mutates`` is authoritative when the transport set it — a GraphQL query is a
    POST that reads — and the HTTP method decides otherwise. A sign-out never only
    observes, whatever its method: a ``GET /logout`` ends the scan's session.
    """
    if ends_session(op.url or op.path or ""):
        return False
    if op.mutates is not None:
        return not op.mutates
    return op.method.upper() in _SAFE_METHODS


def _classify(status_code: int) -> str:
    if status_code in {401, 403}:
        return NEEDS_CREDENTIALS
    if status_code == 404:
        return NOT_FOUND
    if status_code in {400, 405, 406, 415, 422}:
        return REJECTED
    if 500 <= status_code < 600:
        return SERVER_ERROR
    return TESTED


def _graphql_errored(body: str) -> bool:
    try:
        parsed = json.loads(body)
    except ValueError:
        return False
    return isinstance(parsed, dict) and bool(parsed.get("errors"))


def _detail(body: str, limit: int = 300) -> str:
    """The first line of a rejection body — usually the validator naming the field it
    did not like, which is exactly what makes the sample fixable."""
    stripped = " ".join(body.split())
    return stripped[:limit]


async def measure(operations: list[Operation], prober: Prober) -> ApiCoverage:
    """Send one documented request per operation and record what came back."""
    results: list[EndpointCoverage] = []
    for op in operations:
        if not op.url:
            continue
        if not _is_readable(op):
            results.append(EndpointCoverage(
                operation=op.key, method=op.method, path=op.path, url=op.url,
                status=NOT_BASELINED,
            ))
            continue
        # A GraphQL query is a POST and is still a read; it carries the document that
        # exercises it. Judging it by the HTTP method would report a whole API as
        # unreachable while every one of its operations was in fact tested.
        probe = (
            ProbeRequest(method=op.method, url=op.url, content=op.sample_body,
                         headers={"Content-Type": "application/json"},
                         marker="api-baseline")
            if op.sample_body
            else ProbeRequest(method=op.method, url=op.url, marker="api-baseline")
        )
        result = await prober.send(probe)
        if not result.ok or result.transaction is None:
            results.append(EndpointCoverage(
                operation=op.key, method=op.method, path=op.path, url=op.url,
                status=UNREACHABLE, detail=result.error or "",
            ))
            continue
        tx = result.transaction
        refused_by = not_application(tx)
        if refused_by is not None:
            results.append(EndpointCoverage(
                operation=op.key, method=op.method, path=op.path, url=op.url,
                status=REFUSED, status_code=tx.status_code,
                content_type=tx.response_headers.get("content-type"),
                bytes=len(tx.text), elapsed_ms=tx.elapsed_ms,
                detail=f"answered by {refused_by.value}",
            ))
            continue
        status = _classify(tx.status_code)
        if status == TESTED and op.sample_body and _graphql_errored(tx.text):
            # GraphQL reports refusal in the body with a 200. Reading the status
            # alone would mark a rejected operation as reachable.
            status = REJECTED
        results.append(EndpointCoverage(
            operation=op.key, method=op.method, path=op.path, url=op.url,
            status=status, status_code=tx.status_code,
            content_type=tx.response_headers.get("content-type"),
            bytes=len(tx.text), elapsed_ms=tx.elapsed_ms,
            detail=_detail(tx.text) if status in {REJECTED, SERVER_ERROR} else "",
        ))
    return ApiCoverage(endpoints=results)
