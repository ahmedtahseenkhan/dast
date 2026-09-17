"""Active check: NoSQL injection (CWE-943) — error-based and boolean-based.

Mirrors the SQLi controls. Error-based: a brace/quote payload must surface a
NoSQL/BSON engine error the baseline lacked. Boolean-based: a JS/string always-true
payload keeps the page ~unchanged while always-false changes it, and the differential
reproduces. Both verify before reporting, so false positives stay low.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import INJECTION_DATA_ACCESS
from ..engine import Finding, Severity
from ..payloads.injection_misc import (
    NOSQL_BOOLEAN_PAIRS,
    NOSQL_ERROR_SIGNATURES,
    NOSQL_ERROR_TRIGGER,
)
from ._diff import confirm_boolean_pair, normalize
from .base import ActiveCheck, finding_for_input

_REMEDIATION = (
    "Treat user input as data, not query structure: use typed query builders, reject "
    "operator objects ($-prefixed keys) in scalar fields, and never pass user input "
    "into $where / mapReduce JavaScript."
)


def _has_error(text: str) -> str | None:
    for sig in NOSQL_ERROR_SIGNATURES:
        m = sig.search(text)
        if m:
            return m.group(0)
    return None


class NoSqlInjectionCheck(ActiveCheck):
    check_id = "nosql-injection"
    name = "NoSQL Injection"
    cwe = "CWE-943"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = INJECTION_DATA_ACCESS

    def applies_to(self, inp: InjectableInput) -> bool:
        """NoSQL injection accepts query/body plus path segments and JSON fields —
        all end up as document-query operands. Cookies and headers are left out: the
        operator-injection oracle needs a value the app treats as a structured query
        term, which those rarely are (and the header budget is better spent on the
        SQL/command/SSTI/XSS checks that headers genuinely reach)."""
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
            trig = await prober.send(mutate(inp, base_value + NOSQL_ERROR_TRIGGER))
            if trig.ok and trig.transaction is not None:
                sig = _has_error(trig.transaction.text)
                if sig:
                    return [self._finding(inp, "error-based", {"error_signature": sig,
                            "payload": base_value + NOSQL_ERROR_TRIGGER}, 0.75,
                            # This response is where the NoSQL engine error surfaced,
                            # against a baseline that had none.
                            transaction=trig.transaction)]

        base_norm = normalize(base_text, base_value)
        for true_suffix, false_suffix in NOSQL_BOOLEAN_PAIRS:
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
            title=f"NoSQL injection ({technique})",
            confidence=confidence,
            evidence={"technique": technique, **evidence},
            remediation=_REMEDIATION,
            transaction=transaction,
        )
