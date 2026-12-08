"""Active checks: server-side code injection in PHP and JavaScript (CWE-94).

Both work the way :mod:`detection.checks.ssti` does: inject a multiplication of two
random operands that the interpreter evaluates, and confirm the *product* surfaces
while the literal expression does not, then again with a second random multiplication
through the same breakout (:mod:`detection.checks._arith`). Distinct from SSTI:
these break out of raw language contexts (``eval``/``Function``/``preg_replace('/e')``)
rather than a template, so they catch code-eval sinks a template check would miss.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober

from ..cvss import FULL_COMPROMISE
from ..engine import Finding, Severity
from ..payloads.code_injection import JS_TEMPLATES, PHP_TEMPLATES
from ._arith import find_evaluation
from .base import ActiveCheck, finding_for_input

_REMEDIATION = (
    "Never pass user input to a code-evaluation sink (eval, assert, create_function, "
    "preg_replace with /e, Function(), vm.runInContext). Redesign to avoid dynamic "
    "code; where unavoidable, use a strict allow-list of operations, never raw input."
)


class _ArithmeticCodeInjection(ActiveCheck):
    """Shared detect+verify logic; subclasses supply the language and templates."""

    payload_limited = True  # tries only the policy's first N payloads (attack.limited)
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
        ev = await find_evaluation(inp, prober, self._templates)
        if ev is None:
            return []
        return [
            finding_for_input(
                self,
                inp,
                title=f"{self._language} code injection — expression evaluated",
                confidence=0.9,
                evidence={
                    "language": self._language,
                    "detection_payload": ev.detect_payload,
                    "detection_result": f"{ev.detect.expr} -> {ev.detect.product}",
                    "verification_payload": ev.verify_payload,
                    "verification_result": f"{ev.verify.expr} -> {ev.verify.product}",
                    "verification_proof": ev.proof,  # what a replay must show (verify.py)
                    "note": "Two multiplications of random operands came back computed, "
                    "with the literal expression absent: the interpreter ran our input.",
                },
                remediation=_REMEDIATION,
                transaction=ev.transaction,
            )
        ]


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
