"""Active check: XPath injection (CWE-643) — error-based and boolean-based.

XPath queries built from user input behave like SQL: an ``' or '1'='1`` disturbs the
node-set the same way. Error-based looks for XPath engine errors a stray token
produces; boolean-based confirms and reproduces a true/false differential.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import INJECTION_DATA_ACCESS
from ..engine import Finding, Severity
from ..payloads.injection_misc import (
    XPATH_BOOLEAN_PAIRS,
    XPATH_ERROR_SIGNATURES,
    XPATH_ERROR_TRIGGER,
)
from ._diff import confirm_boolean_pair, normalize
from .base import ActiveCheck, finding_for_input

_REMEDIATION = (
    "Use parameterized XPath (precompiled expressions with variable binding) instead "
    "of string-building queries, and validate/escape input against the XPath grammar."
)


def _has_error(text: str) -> str | None:
    for sig in XPATH_ERROR_SIGNATURES:
        m = sig.search(text)
        if m:
            return m.group(0)
    return None


class XPathInjectionCheck(ActiveCheck):
    check_id = "xpath-injection"
    name = "XPath Injection"
    cwe = "CWE-643"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = INJECTION_DATA_ACCESS

    def applies_to(self, inp: InjectableInput) -> bool:
        """XPath injection accepts query/body plus path segments and JSON fields —
        all reach the XPath expression the app builds. Cookies/headers are excluded:
        they seldom feed XML document queries, so accepting them would only add
        empty work."""
        return inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        base_value = inp.example_value or "1"
        base = await prober.send(mutate(inp, base_value))
        if not base.ok or base.transaction is None:
            return []
        base_text = base.transaction.text

        if _has_error(base_text) is None:
            trig = await prober.send(mutate(inp, base_value + XPATH_ERROR_TRIGGER))
            if trig.ok and trig.transaction is not None:
                sig = _has_error(trig.transaction.text)
                if sig:
                    return [self._finding(inp, "error-based", {"error_signature": sig,
                            "payload": base_value + XPATH_ERROR_TRIGGER}, 0.8,
                            # This response is where the XPath engine error surfaced,
                            # against a baseline that had none.
                            transaction=trig.transaction)]

        base_norm = normalize(base_text, base_value)
        for true_suffix, false_suffix in XPATH_BOOLEAN_PAIRS:
            confirmed = await confirm_boolean_pair(
                inp, prober, base_norm, base_value, true_suffix, false_suffix
            )
            if confirmed:
                evidence, proof = confirmed
                # The false-condition response from the reproducing run — what
                # visibly differs from the baseline.
                return [self._finding(inp, "boolean-based", evidence, 0.8, transaction=proof)]
        return []

    def _finding(self, inp, technique, evidence, confidence, *, transaction=None):  # type: ignore[no-untyped-def]
        return finding_for_input(
            self, inp,
            title=f"XPath injection ({technique})",
            confidence=confidence,
            evidence={"technique": technique, **evidence},
            remediation=_REMEDIATION,
            transaction=transaction,
        )
