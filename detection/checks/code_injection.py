"""Active checks: server-side code injection in PHP and JavaScript (CWE-94).

Both work the way :mod:`detection.checks.ssti` does — inject an arithmetic expression
the interpreter evaluates, and confirm the *product* surfaces while the literal
expression does not. A two-round verification with a different product (191*7→1337,
then 193*7→1351) rules out a stray number already on the page. Distinct from SSTI:
these break out of raw language contexts (``eval``/``Function``/``preg_replace('/e')``)
rather than a template, so they catch code-eval sinks a template check would miss.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, Prober, mutate

from ..cvss import FULL_COMPROMISE
from ..engine import Finding, Severity
from ..payloads.code_injection import JS_TEMPLATES, PHP_TEMPLATES
from .base import ActiveCheck, finding_for_input

_REMEDIATION = (
    "Never pass user input to a code-evaluation sink (eval, assert, create_function, "
    "preg_replace with /e, Function(), vm.runInContext). Redesign to avoid dynamic "
    "code; where unavoidable, use a strict allow-list of operations, never raw input."
)


class _ArithmeticCodeInjection(ActiveCheck):
    """Shared detect+verify logic; subclasses supply the language and templates."""

    cwe = "CWE-94"
    owasp = "A03:2021 Injection"
    severity = Severity.CRITICAL
    cvss = FULL_COMPROMISE
    _templates: tuple[str, ...] = ()
    _language = ""

    def applies_to(self, inp: InjectableInput) -> bool:
        """Server-side code injection accepts query/body, path segments, JSON fields
        and cookies — any value that may reach ``eval``/template compilation. HEADER
        inputs are excluded: the arithmetic-echo oracle needs the evaluated value
        reflected back, which header sinks rarely do (blind header-to-eval is covered
        by the out-of-band command-injection tier instead)."""
        return inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
            InputLocation.COOKIE,
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        detected = await self._eval(inp, prober, "191*7", "1337")
        if detected is None:
            return []
        verified = await self._eval(inp, prober, "193*7", "1351")
        if verified is None:
            return []
        detect_payload, _ = detected
        verify_payload, proof = verified
        return [
            finding_for_input(
                self,
                inp,
                title=f"{self._language} code injection — expression evaluated",
                confidence=0.9,
                evidence={
                    "language": self._language,
                    "detection_payload": detect_payload,
                    "detection_result": "191*7 -> 1337",
                    "verification_payload": verify_payload,
                    "verification_result": "193*7 -> 1351",
                    "verification_proof": "1351",  # what a replay must show (verify.py)
                    "note": "Two arithmetic payloads evaluated to their products with the "
                    "literal expression absent — the interpreter ran our input.",
                },
                remediation=_REMEDIATION,
                transaction=proof,
            )
        ]

    async def _eval(
        self, inp: InjectableInput, prober: Prober, expr: str, expected: str
    ) -> tuple[str, HttpTransaction] | None:
        for template in self._templates:
            payload = template % expr
            r = await prober.send(mutate(inp, payload))
            if not r.ok or r.transaction is None:
                continue
            text = r.transaction.text
            if expected in text and expr not in text:
                return payload, r.transaction
        return None


class PhpCodeInjectionCheck(_ArithmeticCodeInjection):
    check_id = "php-code-injection"
    name = "PHP Code Injection"
    _templates = PHP_TEMPLATES
    _language = "PHP"


class JsCodeInjectionCheck(_ArithmeticCodeInjection):
    check_id = "js-code-injection"
    name = "JavaScript Code Injection"
    _templates = JS_TEMPLATES
    _language = "JavaScript"
