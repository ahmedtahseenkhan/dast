"""Active check: numeric business-logic tampering (CWE-840). DESTRUCTIVE.

General business-logic testing needs a human who knows the app's rules, but one
common, mechanical slice is automatable: money/quantity fields that accept values they
never should — a **negative** price/quantity (refund/credit abuse) or a **zero** price
(free checkout). This targets inputs whose name looks like a price/quantity/amount and
checks whether a negative or zero value is *accepted* where a valid control value and
an obviously-invalid one are handled differently.

Low-confidence by nature (acceptance here is a strong hint, not proof of a booking),
so it is reported for manual confirmation and gated DESTRUCTIVE — submitting tampered
amounts can create real orders/transactions. Field-name-scoped to stay low-FP.
"""

from __future__ import annotations

import re

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, Prober, mutate

from ..cvss import BROKEN_ACCESS_CONTROL
from ..engine import Finding, Severity
from .base import ActiveCheck, finding_for_input

_MONEY_QTY = re.compile(
    r"price|amount|qty|quantity|count|total|cost|balance|credit|discount|fee|"
    r"sum|value|points|units|stock",
    re.IGNORECASE,
)
# Error/validation markers that mean the tampered value was rejected (good).
_REJECTED = re.compile(
    r"invalid|not allowed|must be|cannot be|negative|too (?:low|small|large)|"
    r"out of range|error|rejected|minimum|forbidden",
    re.IGNORECASE,
)

_REMEDIATION = (
    "Validate money and quantity fields server-side against business rules (reject "
    "negative and zero where invalid, enforce min/max), and re-derive prices/totals "
    "server-side from trusted data — never from client-supplied amounts."
)


class BusinessLogicNumericCheck(ActiveCheck):
    check_id = "business-logic-numeric-tampering"
    name = "Business logic — numeric field tampering"
    cwe = "CWE-840"
    owasp = "A04:2021 Insecure Design"
    severity = Severity.MEDIUM
    cvss = BROKEN_ACCESS_CONTROL

    def applies_to(self, inp: InjectableInput) -> bool:
        if inp.location not in {InputLocation.QUERY, InputLocation.BODY}:
            return False
        return bool(_MONEY_QTY.search(inp.name)) and (inp.example_value or "1").strip().lstrip(
            "-"
        ).replace(".", "", 1).isdigit()

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        # Control: an obviously-invalid non-numeric value should be rejected — if the
        # endpoint accepts anything, it isn't validating and we can't attribute meaning.
        control = await prober.send(mutate(inp, "notanumber"))
        if not control.ok or control.transaction is None:
            return []
        control_rejected = self._rejected(control.transaction)

        for tampered, label in (("-1", "negative"), ("0", "zero")):
            res = await prober.send(mutate(inp, tampered))
            if not res.ok or res.transaction is None:
                continue
            tx = res.transaction
            if tx.status_code >= 400 or self._rejected(tx):
                continue  # the tampered value was rejected → good
            # Accepted, and the endpoint DOES validate (it rejected the junk control):
            # accepting a negative/zero money-or-qty value is a real logic smell.
            if control_rejected:
                return [
                    finding_for_input(
                        self,
                        inp,
                        title=f"Business logic — {label} value accepted for '{inp.name}'",
                        confidence=0.45,
                        severity=Severity.MEDIUM,
                        evidence={
                            "field": inp.name,
                            "accepted_value": tampered,
                            "note": f"The endpoint validates input (it rejected a non-numeric "
                            f"control) yet accepted {tampered} for a money/quantity field. "
                            "Confirm manually whether this enables refund/credit abuse or a "
                            "free/underpriced transaction.",
                            "verification": "Complete the flow with the tampered value and "
                            "confirm the order/credit is actually recorded at that amount.",
                        },
                        remediation=_REMEDIATION,
                        transaction=tx,
                        # Acceptance of the value is observed; abuse is inferred.
                        verified=False,
                    )
                ]
        return []

    @staticmethod
    def _rejected(tx: HttpTransaction) -> bool:
        return tx.status_code >= 400 or bool(_REJECTED.search(tx.text or ""))
