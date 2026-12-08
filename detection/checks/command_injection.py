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

from ..attack import limited
from ..cvss import FULL_COMPROMISE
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
    payload_limited = True  # tries only the policy's first N payloads (attack.limited)
    name = "OS Command Injection"
    cwe = "CWE-78"
    owasp = "A03:2021 Injection"
    severity = Severity.CRITICAL
    cvss = FULL_COMPROMISE

    def applies_to(self, inp: InjectableInput) -> bool:
        """In-band command injection accepts query/body, path segments, JSON fields
        and cookies — any value that may be concatenated into a shell command. HEADER
        inputs are left to the out-of-band variant (blind shell execution from a
        header is real but has no reliable in-band echo oracle to key on)."""
        return inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
            InputLocation.COOKIE,
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        detected = await self._echo_eval(inp, prober, 7, 7, "49")
        if detected is None:
            return []
        verified = await self._echo_eval(inp, prober, 13, 13, "169")
        if verified is None:
            return []
        detect, _, _ = detected
        verify, proof, expected = verified
        return [
            finding_for_input(
                self,
                inp,
                title="OS command injection — shell evaluated injected expression",
                confidence=0.95,
                evidence={
                    "detection_payload": detect,
                    "verification_payload": verify,
                    # The shell-computed marker a replay must show (see verify.py).
                    "verification_proof": expected,
                    "note": "Shell computed 7*7 and 13*13 inside unique markers "
                    "(execution, not reflection).",
                },
                remediation=_REMEDIATION,
                # The verification response contains the shell-computed 169 — proof
                # the target evaluated the expression rather than echoing it.
                transaction=proof,
            )
        ]

    async def _echo_eval(self, inp, prober, a, b, product):  # type: ignore[no-untyped-def]
        left = "DAST" + uuid.uuid4().hex[:6]
        right = uuid.uuid4().hex[:6] + "END"
        expected = f"{left}{product}{right}"
        for sep in limited(CMDI_SEPARATORS):
            payload = f"{sep}echo {left}$(({a}*{b})){right}"
            r = await prober.send(mutate(inp, payload))
            if r.ok and r.transaction and expected in r.transaction.text:
                return payload, r.transaction, expected
        return None
