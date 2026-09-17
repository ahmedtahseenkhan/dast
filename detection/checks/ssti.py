"""Active check: server-side template injection (CWE-1336).

Detection: inject ``{{191*7}}`` (and other engine syntaxes) and look for ``1337``
in the response while the literal ``191*7`` is absent — that gap means the template
engine evaluated the expression rather than echoing it. Verification: repeat with
``193*7 = 1351`` so a stray ``1337`` on the page can't cause a false positive.
"""

from __future__ import annotations

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import FULL_COMPROMISE
from ..engine import Severity
from ..payloads.ssti import SSTI_TEMPLATES
from .base import ActiveCheck, Finding, finding_for_input

_REMEDIATION = (
    "Do not build templates from user input. Treat user data strictly as template "
    "*data*, not template *source*, and use a sandboxed/auto-escaping engine."
)


class SstiCheck(ActiveCheck):
    check_id = "ssti"
    name = "Server-Side Template Injection"
    cwe = "CWE-1336"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = FULL_COMPROMISE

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
        detected = await self._eval(inp, prober, "191*7", "1337")
        if detected is None:
            return []
        verified = await self._eval(inp, prober, "193*7", "1351")
        if verified is None:
            return []
        detect, _ = detected
        verify, proof = verified
        return [
            finding_for_input(
                self,
                inp,
                title="Server-side template injection — expression evaluated",
                confidence=0.9,
                evidence={
                    "detection_payload": detect,
                    "detection_result": "191*7 -> 1337",
                    "verification_payload": verify,
                    "verification_result": "193*7 -> 1351",
                    "verification_proof": "1351",  # what a replay must show (verify.py)
                },
                remediation=_REMEDIATION,
                # The verification response shows the engine-computed 1351 with the
                # literal 193*7 absent — evaluation, not reflection.
                transaction=proof,
            )
        ]

    async def _eval(self, inp, prober, expr: str, expected: str):  # type: ignore[no-untyped-def]
        for template in SSTI_TEMPLATES:
            payload = template % expr
            r = await prober.send(mutate(inp, payload))
            if not r.ok or r.transaction is None:
                continue
            text = r.transaction.text
            if expected in text and expr not in text:
                return payload, r.transaction
        return None
