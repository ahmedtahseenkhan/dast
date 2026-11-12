"""Flow check: a field the API's own contract says clients cannot write, written
(CWE-915 / OWASP API3 — Broken Object Property Level Authorization).

OpenAPI's ``readOnly: true`` is a statement by the API's authors: this property may
appear in a response, and must not be sent in a request. It is where `id`,
`created_at`, `owner_id`, `balance`, `role` and `verified` live. A server that binds
the request body straight onto its model accepts them anyway — and the client can
then set the fields the contract reserved for the server.

This is the spec-informed sibling of
:class:`~detection.checks.mass_assignment.MassAssignmentCheck`. That check guesses at
privileged field names (`role`, `is_admin`) because a crawled surface offers nothing
better. Here the document names them, so there is no guessing: every field probed is
one the API itself declared off-limits, which is also why a hit is unambiguous rather
than a heuristic.

Evidence is reflection of a unique sentinel. Sending `balance=999` and seeing `999`
back proves nothing — the value may be a coincidence or an echo of a rejected input.
A random marker returned in the response body is evidence the field was accepted and
bound.

Write methods only, and only when the scan opted into destructive checks: confirming
that a POST binds a read-only field means really creating the object.
"""

from __future__ import annotations

import json
import uuid

from scanner.importers import Operation
from scanner.inputs import InjectableInput
from scanner.transport import Prober, ProbeRequest, json_body

from ..cvss import BROKEN_ACCESS_CONTROL
from ..engine import Finding, Severity
from ..responder import is_application
from .base import FlowCheck

_WRITE = {"POST", "PUT", "PATCH"}

#: Operations probed per scan. Each costs one request.
_MAX_OPERATIONS = 40

_REMEDIATION = (
    "Bind an explicit allow-list of client-settable fields (a DTO, strong parameters, "
    "a serializer with read-only fields declared) rather than the raw request body. "
    "The API definition already names these properties as `readOnly`; enforce that in "
    "the handler, not only in the document."
)


class ApiReadOnlyWriteCheck(FlowCheck):
    """Probes each write operation whose body schema declares ``readOnly`` fields.

    Inert without the parsed operations, which is every non-API scan.
    """

    check_id = "api-read-only-field-writable"
    name = "Read-only field accepted in a request"
    cwe = "CWE-915"
    owasp = "API3:2023 Broken Object Property Level Authorization"
    severity = Severity.HIGH
    cvss = BROKEN_ACCESS_CONTROL

    def __init__(
        self,
        operations: list[Operation] | None = None,
        allow_destructive: bool = False,
    ) -> None:
        self._operations = list(operations or [])
        self._allow_destructive = allow_destructive

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        if not self._operations or not self._allow_destructive:
            return []
        # The ordinary body for each operation, so the probe differs from a valid
        # request only by the read-only fields it adds.
        bodies = _bodies_by_operation(inputs)
        findings: list[Finding] = []
        probed = 0
        for op in self._operations:
            if not op.read_only or op.method.upper() not in _WRITE or not op.url:
                continue
            if probed >= _MAX_OPERATIONS:
                break
            probed += 1
            finding = await self._probe(op, bodies.get(op.key, {}), prober)
            if finding is not None:
                findings.append(finding)
        return findings

    @staticmethod
    async def _send(op: Operation, fields: dict[str, str], prober: Prober):  # type: ignore[no-untyped-def]
        """The application's 2xx reply to the operation's request with ``fields``."""
        result = await prober.send(ProbeRequest(
            method=op.method, url=op.url, content=json.dumps(json_body(fields)),
            headers={"Content-Type": "application/json"}, marker="api-read-only",
        ))
        tx = result.transaction if result.ok else None
        if tx is None or not is_application(tx) or not 200 <= tx.status_code < 300:
            return None
        return tx

    async def _probe(
        self, op: Operation, base_body: dict[str, str], prober: Prober
    ) -> Finding | None:
        marker = f"dast{uuid.uuid4().hex[:12]}"
        # A sentinel where the field takes a string; the declared sample otherwise, so
        # a typed field is not rejected for the wrong reason.
        injected = {
            name: (marker if _is_stringy(value) else value) for name, value in op.read_only
        }
        reflected = [name for name, value in op.read_only if _is_stringy(value)]
        if not reflected:
            return None  # nothing whose acceptance we could prove by reflection

        tx = await self._send(op, {**base_body, **injected}, prober)
        if tx is None:
            return None
        reflected = [name for name in reflected if _value_returned(tx.text, name, marker)]
        if not reflected:
            return None  # the marker is not the value of a read-only field in the reply

        # Control: a field the definition does not have. A create that returns the
        # posted body verbatim returns this too, and then the read-only field coming
        # back is the request echoed, not the server honouring it.
        control = f"dast{uuid.uuid4().hex[:12]}"
        name = f"dast_unknown_{control[4:10]}"
        echo = await self._send(op, {**base_body, name: control}, prober)
        if echo is not None and _value_returned(echo.text, name, control):
            return None

        return Finding(
            check_id=self.check_id,
            title=(
                f"{op.method} {op.path} accepted {', '.join(reflected)}, which its "
                "definition marks read-only"
            ),
            severity=self.severity,
            confidence=0.9,
            cwe=self.cwe,
            owasp=self.owasp,
            target_url=op.url,
            method=op.method,
            evidence={
                "operation": op.key,
                "read_only_fields": [name for name, _ in op.read_only],
                "accepted": reflected,
                "status": tx.status_code,
                "note": (
                    "The API definition marks "
                    f"{', '.join(reflected)} as readOnly — a property that may appear "
                    "in a response and must not be sent in a request. The server "
                    "accepted the field and returned the value we supplied for it, while "
                    "a field the definition does not have, sent the same way, did not "
                    "come back: the server honoured the read-only field rather than "
                    "echoing the request, so a client can set what the contract "
                    "reserves for the server."
                ),
                "verification_proof": marker,
            },
            remediation=_REMEDIATION,
            transaction=tx,
            verified=True,
        )


def _value_returned(text: str, name: str, value: str) -> bool:
    """Whether the JSON reply holds ``value`` under the field ``name`` (a key, or a
    JSON pointer such as ``/owner/email``, matched on its last segment), at any depth:
    a created object is often wrapped, ``{"data": {...}}``. A non-JSON reply falls
    back to the value appearing at all."""
    try:
        parsed = json.loads(text or "")
    except ValueError:
        return value in (text or "")
    key = name.rstrip("/").rsplit("/", 1)[-1] if name.startswith("/") else name
    stack = [parsed]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if node.get(key) == value:
                return True
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return False


def _is_stringy(value: str) -> bool:
    """Whether a marker can stand in for this field's value.

    A numeric or boolean field would reject a random string on type grounds, and the
    rejection would say nothing about whether the field is writable.
    """
    if not value:
        return True
    lowered = value.strip().lower()
    if lowered in {"true", "false", "null"}:
        return False
    try:
        float(value)
    except ValueError:
        return True
    return False


def _bodies_by_operation(inputs: list[InjectableInput]) -> dict[str, dict[str, str]]:
    """The minimal valid JSON body per operation, rebuilt from its imported inputs.

    Probing with only the read-only fields would be rejected for missing required
    ones, and a 422 says nothing about read-only enforcement.
    """
    bodies: dict[str, dict[str, str]] = {}
    for inp in inputs:
        if not inp.operation or not inp.name.startswith("/"):
            continue
        body = bodies.setdefault(inp.operation, {})
        body.setdefault(inp.name, inp.example_value)
        for name, value in inp.siblings.items():
            if name.startswith("/"):
                body.setdefault(name, value)
    return bodies
