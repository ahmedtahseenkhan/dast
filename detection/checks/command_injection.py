"""Active check: OS command injection (CWE-78).

Detection distinguishes *execution* from mere *reflection* by injecting a shell
arithmetic expansion wrapped in unique markers: ``;echo A$((7*7))B``. If the
response contains ``A49B`` the shell evaluated the expression; if it contains the
literal ``A$((7*7))B`` the input was only reflected (no finding). Verification uses
a different computation (13*13 = 169) so a coincidence is essentially impossible.

Non-destructive by design: it only ever asks the shell to echo arithmetic.
"""

from __future__ import annotations

import uuid

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..engine import Severity
from ..payloads.cmdi import CMDI_SEPARATORS
from .base import ActiveCheck, Finding, finding_for_input

_REMEDIATION = (
    "Never build shell commands from user input. Use APIs that avoid a shell "
    "(e.g. exec with an argument array), or strictly allow-list values. Drop "
    "shell metacharacters."
)


class CommandInjectionCheck(ActiveCheck):
    check_id = "command-injection"
    name = "OS Command Injection"
    cwe = "CWE-78"
    owasp = "A03:2021 Injection"
    severity = Severity.CRITICAL

    def applies_to(self, inp: InjectableInput) -> bool:
        return inp.location in {InputLocation.QUERY, InputLocation.BODY}

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        detect = await self._echo_eval(inp, prober, 7, 7, "49")
        if detect is None:
            return []
        verify = await self._echo_eval(inp, prober, 13, 13, "169")
        if verify is None:
            return []
        return [
            finding_for_input(
                self,
                inp,
                title="OS command injection — shell evaluated injected expression",
                confidence=0.95,
                evidence={
                    "detection_payload": detect,
                    "verification_payload": verify,
                    "note": "Shell computed 7*7 and 13*13 inside unique markers "
                    "(execution, not reflection).",
                },
                remediation=_REMEDIATION,
            )
        ]

    async def _echo_eval(self, inp, prober, a, b, product) -> str | None:  # type: ignore[no-untyped-def]
        left = "DAST" + uuid.uuid4().hex[:6]
        right = uuid.uuid4().hex[:6] + "END"
        expected = f"{left}{product}{right}"
        for sep in CMDI_SEPARATORS:
            payload = f"{sep}echo {left}$(({a}*{b})){right}"
            r = await prober.send(mutate(inp, payload))
            if r.ok and r.transaction and expected in r.transaction.text:
                return payload
        return None
