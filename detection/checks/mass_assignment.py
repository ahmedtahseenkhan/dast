"""Flow check: mass assignment / over-permissive object binding (CWE-915).

An API that binds a request body straight onto a model lets a client set fields it was
never meant to — ``role``, ``is_admin``, ``verified``, a balance. This injects such
privileged fields (a unique sentinel on ``role`` so reflection is unambiguous)
alongside the endpoint's normal fields, and reports when the response echoes the
sentinel back — evidence the extra field was accepted and bound.

A FlowCheck (not per-input) so each write endpoint is probed once, not once per body
field. Write methods only (POST/PUT/PATCH), body/JSON inputs only.
"""

from __future__ import annotations

import json
import uuid

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, ProbeRequest

from ..cvss import BROKEN_ACCESS_CONTROL
from ..engine import Finding, Severity
from .base import FlowCheck

_WRITE = {"POST", "PUT", "PATCH"}
_BODY_LOCATIONS = {InputLocation.BODY, InputLocation.JSON_POINTER}
_MAX_ENDPOINTS = 40

_REMEDIATION = (
    "Bind an explicit allow-list of client-settable fields (a DTO / strong parameters), "
    "never the raw request body. Set privileged attributes (role, permissions, balances, "
    "verified flags) server-side only."
)


def _privileged(marker: str) -> dict[str, str]:
    # A string sentinel on `role` gives an unambiguous reflection signal; the boolean-ish
    # flags widen coverage of common privileged field names.
    return {
        "role": marker,
        "is_admin": "true",
        "isAdmin": "true",
        "admin": "true",
        "is_superuser": "true",
        "verified": "true",
    }


class MassAssignmentCheck(FlowCheck):
    check_id = "mass-assignment"
    name = "Mass assignment / over-permissive binding"
    cwe = "CWE-915"
    owasp = "API6:2023 Mass Assignment"
    severity = Severity.HIGH
    cvss = BROKEN_ACCESS_CONTROL

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        # One representative input per (method, endpoint) among writable body inputs.
        by_endpoint: dict[tuple[str, str], InjectableInput] = {}
        for inp in inputs:
            if inp.location not in _BODY_LOCATIONS:
                continue
            if (inp.method or "").upper() not in _WRITE:
                continue
            by_endpoint.setdefault((inp.method.upper(), inp.url), inp)

        findings: list[Finding] = []
        for inp in list(by_endpoint.values())[:_MAX_ENDPOINTS]:
            finding = await self._probe(inp, prober)
            if finding is not None:
                findings.append(finding)
        return findings

    async def _probe(self, inp: InjectableInput, prober: Prober) -> Finding | None:
        marker = "ma" + uuid.uuid4().hex[:10]
        priv = _privileged(marker)
        base_fields = {**inp.siblings, inp.name: inp.example_value or "1"}
        merged = {**base_fields, **priv}
        method = inp.method.upper()

        if inp.location == InputLocation.JSON_POINTER:
            probe = ProbeRequest(
                method=method, url=inp.url, content=json.dumps(merged),
                headers={"Content-Type": "application/json"}, marker=marker,
            )
        else:
            probe = ProbeRequest(method=method, url=inp.url, data=merged, marker=marker)

        res = await prober.send(probe)
        if not res.ok or res.transaction is None:
            return None
        if marker not in (res.transaction.text or ""):
            return None  # privileged field not reflected → no evidence it was bound
        return Finding(
            check_id=self.check_id,
            title="Mass assignment — server accepted an unexpected privileged field",
            severity=Severity.HIGH,
            confidence=0.6,
            cwe=self.cwe,
            target_url=inp.url,
            param="role",
            location=str(inp.location),
            method=method,
            owasp=self.owasp,
            evidence={
                "injected_fields": sorted(priv.keys()),
                "sentinel": marker,
                "note": "The response echoed a privileged field the client injected, so the "
                "endpoint binds unlisted body fields. Confirm the field persists server-side.",
                "verification": "Re-fetch the object and confirm the injected role value "
                "was persisted, not merely echoed from the request.",
            },
            remediation=_REMEDIATION,
            transaction=res.transaction,
            verified=False,  # an echo is observed; binding/persistence is inferred
        )
