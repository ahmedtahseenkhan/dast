"""Active check: server-side template injection (CWE-1336).

Detection: inject a multiplication of two operands picked at random for the probe
(``{{4821*57303}}``, and the other engines' syntaxes) and look for its product in the
response while the literal expression is absent: the template engine evaluated it
rather than echoing it. Verification repeats it with a second random multiplication
through the same syntax. See :mod:`detection.checks._arith` for why the operands are
random: a fixed ``191*7 = 1337`` is in hashed asset names on static pages.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober

from ..cvss import TEMPLATE_EVALUATION
from ..engine import Severity
from ..payloads.ssti import SSTI_TEMPLATES
from ._arith import find_evaluation
from .base import ActiveCheck, Finding, finding_for_input

_REMEDIATION = (
    "Do not build templates from user input. Treat user data strictly as template "
    "*data*, not template *source*, and use a sandboxed/auto-escaping engine."
)


class SstiCheck(ActiveCheck):
    check_id = "ssti"
    payload_limited = True  # tries only the policy's first N payloads (attack.limited)
    name = "Server-Side Template Injection"
    cwe = "CWE-1336"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = TEMPLATE_EVALUATION

    def applies_to(self, inp: InjectableInput) -> bool:
        """SSTI accepts query/body, path segments, JSON fields, cookies AND headers.
        Templates routinely interpolate user context that arrives in any of these —
        a greeting rendered from a cookie preference, an error page rendered with the
        User-Agent — and the arithmetic-evaluation oracle confirms the sink regardless
        of the input location."""
        return inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
            InputLocation.COOKIE,
            InputLocation.HEADER,
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        ev = await find_evaluation(inp, prober, SSTI_TEMPLATES)
        if ev is None:
            return []
        return [
            finding_for_input(
                self,
                inp,
                title="Server-side template injection — expression evaluated",
                confidence=0.9,
                evidence={
                    "detection_payload": ev.detect_payload,
                    "detection_result": f"{ev.detect.expr} -> {ev.detect.product}",
                    "verification_payload": ev.verify_payload,
                    "verification_result": f"{ev.verify.expr} -> {ev.verify.product}",
                    "verification_proof": ev.proof,  # what a replay must show (verify.py)
                },
                remediation=_REMEDIATION,
                # The verification response shows the engine-computed product of two
                # random operands with the literal expression absent: evaluation, not
                # reflection.
                transaction=ev.transaction,
            )
        ]
