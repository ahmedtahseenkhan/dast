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
from ..responder import is_application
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
    # API6 was "Mass Assignment" in the 2019 list; in 2023 it is "Unrestricted Access to
    # Sensitive Business Flows". Mass assignment is part of API3:2023.
    owasp = "API3:2023 Broken Object Property Level Authorization"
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

    @staticmethod
    def _request(inp: InjectableInput, fields: dict[str, str], marker: str) -> ProbeRequest:
        method = inp.method.upper()
        if inp.location == InputLocation.JSON_POINTER:
            return ProbeRequest(
                method=method, url=inp.url, content=json.dumps(fields),
                headers={"Content-Type": "application/json"}, marker=marker,
            )
        return ProbeRequest(method=method, url=inp.url, data=fields, marker=marker)

    async def _comes_back(
        self, inp: InjectableInput, fields: dict[str, str], marker: str, prober: Prober
    ):  # type: ignore[no-untyped-def]
        """The response, if the application accepted the request (2xx) and its body
        carries ``marker``. A 4xx validation error quoting the rejected field, or a
        WAF page quoting the request, carries it too and proves the opposite."""
        res = await prober.send(self._request(inp, fields, marker))
        tx = res.transaction if res.ok else None
        if tx is None or not is_application(tx) or not 200 <= tx.status_code < 300:
            return None
        return tx if marker in (tx.text or "") else None

    async def _probe(self, inp: InjectableInput, prober: Prober) -> Finding | None:
        marker = "ma" + uuid.uuid4().hex[:10]
        priv = _privileged(marker)
        base_fields = {**inp.siblings, inp.name: inp.example_value or "1"}
        method = inp.method.upper()

        tx = await self._comes_back(inp, {**base_fields, **priv}, marker, prober)
        if tx is None:
            return None  # privileged field not accepted and returned → no evidence

        # Control: a field no model has. An endpoint that returns it too is echoing
        # its request (a create that returns the posted body, a debug endpoint), and
        # the privileged field coming back says nothing about it being bound.
        control = "dc" + uuid.uuid4().hex[:10]
        echoed = await self._comes_back(
            inp, {**base_fields, f"dast_unbound_{control[2:8]}": control}, control, prober
        )
        if echoed is not None:
            return None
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
                "note": "The server accepted (2xx) a request carrying privileged fields and "
                "returned the injected value, while a field no model has, sent the same way, "
                "did not come back: the endpoint binds unlisted privileged fields rather "
                "than echoing its request. Confirm the field persists server-side.",
                "verification": "Re-fetch the object and confirm the injected role value "
                "was persisted, not merely echoed from the request.",
            },
            remediation=_REMEDIATION,
            transaction=tx,
            verified=False,  # a return is observed; persistence is inferred
        )
