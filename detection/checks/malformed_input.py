"""Active check: improper error handling on malformed input (WSTG-ERRH-02, CWE-388).

Distinct from the passive ``error-message-disclosure`` check, which reads whatever
errors already appear. This one *provokes* them: it sends type-confusion and
malformed values an application should reject gracefully — an array where a scalar is
expected, an oversized value, a null byte, invalid UTF-8 — and reports when the app
answers with a 500 or an unhandled-exception stack trace that the ordinary value did
not produce.

Verification and false-positive control: a finding requires (a) a baseline request
with the normal value that does *not* error, (b) the malformed value producing a 5xx
or a language stack-trace signature, and (c) that failure reproducing on a second
send. An endpoint that is simply always-500 (no working baseline) is never flagged.
"""

from __future__ import annotations

import re

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import INFO_DISCLOSURE
from ..engine import Finding, Severity
from .base import ActiveCheck, finding_for_input

# Language-agnostic unhandled-exception / stack-trace signatures.
_STACK_TRACE = re.compile(
    r"Traceback \(most recent call last\)|"  # Python
    r"at [\w.$]+\([\w.]+\.java:\d+\)|"  # Java
    r"\.(java|py|rb|php|go|cs|ts|js):\d+|"  # generic file:line
    r"System\.\w+Exception|"  # .NET
    r"org\.\w+\.\w+Exception|"  # Java package exception
    r"Fatal error:|Uncaught \w+Error|"  # PHP / JS
    r"panic: |goroutine \d+",  # Go
    re.IGNORECASE,
)


def _malformed_values(base: str) -> list[tuple[str, str]]:
    """(label, value) pairs, each a differently-malformed version of the input."""
    return [
        ("oversized", "A" * 20000),
        ("null-byte", f"{base}\x00{base}"),
        ("invalid-utf8-escape", "%c0%ae%c0%ae"),
        ("deep-nesting", "[" * 500),
        ("format-string", "%n%n%s%s%x%x"),
    ]


class MalformedInputCheck(ActiveCheck):
    check_id = "malformed-input-handling"
    name = "Improper error handling on malformed input"
    cwe = "CWE-388"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = INFO_DISCLOSURE

    def applies_to(self, inp: InjectableInput) -> bool:
        return inp.location in {InputLocation.QUERY, InputLocation.BODY}

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        base_value = inp.example_value or "1"
        base = await prober.send(mutate(inp, base_value))
        if not base.ok or base.transaction is None:
            return []
        # A working baseline is required — an endpoint that already 5xxs or already
        # shows a stack trace on the normal value is out of scope for this check.
        if base.transaction.status_code >= 500 or _STACK_TRACE.search(base.transaction.text):
            return []

        for label, value in _malformed_values(base_value):
            hit = await self._provokes_error(inp, prober, value)
            if hit is None:
                continue
            # Verify: the failure must reproduce.
            confirm = await self._provokes_error(inp, prober, value)
            if confirm is None:
                continue
            return [
                finding_for_input(
                    self,
                    inp,
                    title="Improper error handling — malformed input triggers an unhandled error",
                    confidence=0.75,
                    evidence={
                        "malformed_kind": label,
                        "baseline_status": base.transaction.status_code,
                        "error_status": confirm.status_code,
                        "signal": "5xx" if confirm.status_code >= 500 else "stack-trace",
                        "note": "The normal value returned cleanly; the malformed value "
                        "produced an unhandled error, reproduced.",
                    },
                    remediation=(
                        "Validate and normalise input types and sizes at the boundary, "
                        "and return a controlled error (4xx) for malformed input rather "
                        "than letting it reach an unhandled exception. Never expose stack "
                        "traces to clients."
                    ),
                    transaction=confirm,
                )
            ]
        return []

    async def _provokes_error(self, inp, prober, value):  # type: ignore[no-untyped-def]
        r = await prober.send(mutate(inp, value))
        if not r.ok or r.transaction is None:
            return None
        tx = r.transaction
        if tx.status_code >= 500 or _STACK_TRACE.search(tx.text):
            return tx
        return None
