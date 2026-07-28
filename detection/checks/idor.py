"""Flow check: IDOR / Broken Object Level Authorization (CWE-639 / OWASP API1).

Authorization bugs can't be judged from one identity — you need two. This check runs
only when the scan is given a **second authenticated identity**. For each input that
looks like an object reference, it asks:

  * **A** (primary session) requests the object with its own id → substantive 200.
  * **B** (secondary session) requests the *same* id → if B gets the same object, B
    is reading A's data across the authorization boundary.
  * **control**: B requests an implausible id → must come back *different*. This
    rules out public/un-scoped endpoints (where everyone sees the same thing for any
    id) — those are not IDOR and are suppressed.

Only when B sees A's specific object but *not* a random one do we report BOLA.
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import BROKEN_ACCESS_CONTROL
from ..engine import Finding, Severity
from .base import FlowCheck

_ID_NAMES = {
    "id", "uid", "user", "user_id", "userid", "account", "account_id", "acct",
    "doc", "docid", "document", "file", "fileid", "order", "order_id", "pid",
    "item", "itemid", "record", "rid", "profile", "key", "ref",
}
_SAME = 0.95
_DIFFERENT = 0.90
_MIN_BODY = 64  # ignore trivially-short responses (errors, redirects)
_MAX_INPUTS = 40

_REMEDIATION = (
    "Enforce object-level authorization on every request: verify the authenticated "
    "user owns (or may access) the referenced object server-side, for every id, on "
    "every endpoint. Prefer unguessable identifiers as defense in depth, not as the "
    "control."
)


def _norm(body: str, value: str) -> str:
    return re.sub(r"\s+", " ", body.replace(value, "")).strip()[:20000]


def _ratio(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def _looks_like_object_ref(inp: InjectableInput) -> bool:
    if inp.location not in {InputLocation.QUERY, InputLocation.BODY}:
        return False
    value = inp.example_value or ""
    return value.isdigit() or inp.name.lower() in _ID_NAMES


def _alt_value(value: str) -> str:
    if value.isdigit():
        return str(int(value) + 90000001)
    return (value or "x") + "-dast404nonexistent"


class IdorCheck(FlowCheck):
    check_id = "idor-bola"
    name = "IDOR / Broken Object Level Authorization"
    cwe = "CWE-639"
    owasp = "A01:2021 Broken Access Control"
    severity = Severity.HIGH
    cvss = BROKEN_ACCESS_CONTROL

    def __init__(self, secondary: Prober | None = None) -> None:
        self._secondary = secondary

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        if self._secondary is None:
            return []
        findings: list[Finding] = []
        seen: set[tuple[str, str, str, str]] = set()
        for inp in inputs:
            if not _looks_like_object_ref(inp) or inp.key in seen:
                continue
            seen.add(inp.key)
            if len(seen) > _MAX_INPUTS:
                break
            finding = await self._probe(inp, prober)
            if finding is not None:
                findings.append(finding)
        return findings

    async def _probe(self, inp: InjectableInput, primary: Prober) -> Finding | None:
        value = inp.example_value or "1"
        a = await primary.send(mutate(inp, value))
        if not a.ok or a.transaction is None or a.transaction.status_code != 200:
            return None
        a_body = a.transaction.text
        if len(a_body) < _MIN_BODY:
            return None

        b = await self._secondary.send(mutate(inp, value))  # type: ignore[union-attr]
        if not b.ok or b.transaction is None or b.transaction.status_code != 200:
            return None

        a_norm = _norm(a_body, value)
        b_norm = _norm(b.transaction.text, value)
        if _ratio(a_norm, b_norm) < _SAME:
            return None  # B did not get A's object → properly authorized

        # Control: B on an implausible id must look different, else the endpoint is
        # not object-scoped (public) and this isn't IDOR.
        alt = _alt_value(value)
        ctrl = await self._secondary.send(mutate(inp, alt))  # type: ignore[union-attr]
        if not ctrl.ok or ctrl.transaction is None:
            return None
        ctrl_norm = _norm(ctrl.transaction.text, alt)
        if _ratio(b_norm, ctrl_norm) >= _DIFFERENT:
            return None  # random id returns the same page → public, not IDOR

        return Finding(
            check_id=self.check_id,
            title="IDOR / BOLA — second identity read another user's object",
            severity=Severity.HIGH,
            confidence=0.75,
            cwe=self.cwe,
            target_url=inp.url,
            param=inp.name,
            location=str(inp.location),
            method=(inp.method or "GET").upper(),
            owasp=self.owasp,
            evidence={
                "object_id": value,
                "similarity_A_vs_B": round(_ratio(a_norm, b_norm), 3),
                "similarity_B_vs_control": round(_ratio(b_norm, ctrl_norm), 3),
                "control_id": alt,
                "note": "A second, distinct identity retrieved the same object as the "
                "first, but a random id returned a different page — object-level "
                "authorization is missing.",
            },
            remediation=_REMEDIATION,
            verified=True,
        )
