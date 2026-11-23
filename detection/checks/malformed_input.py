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

Two kinds of 5xx are *not* the application failing, and never count:

  * an error page a CDN or edge proxy generated itself (Cloudflare's 520-527 pages,
    CloudFront, Akamai, Fastly). It proves something between the edge and the app
    broke, not that the app mishandled the value — the request may never have
    reached it;
  * a 503 carrying ``Retry-After`` — the target throttling the scanner.

And the oversized value is sized to the input's position: in a URL it stays well
under the 8 KB request line nginx, Apache and most CDNs accept, because past that the
*web server* refuses the request (414, or a dropped connection a CDN reports as 520)
before the application sees it — a finding about infrastructure limits, not input
handling. A body carries no such limit, so there it stays large.
"""

from __future__ import annotations

import re

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import MINOR_EXPOSURE
from ..engine import Finding, Severity
from ..responder import is_application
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


#: Oversized value length per input position. 4000 characters still overflows the
#: column and buffer sizes apps really have (VARCHAR(255), fixed-size parsers) while
#: keeping the whole request line under the 8 KB servers and CDNs accept.
_OVERSIZED_IN_URL = 4000
_OVERSIZED_IN_BODY = 20000

def _app_error(tx) -> bool:  # type: ignore[no-untyped-def]
    """The application itself failed on the value: a stack trace in the body, or a 5xx.
    Only an application response counts — a CDN error page, a throttle (any 429/503,
    with or without Retry-After), a challenge or a WAF block is decided by the shared
    classifier (detection/responder.py) and never read as the app failing."""
    if not is_application(tx):
        return False
    if _STACK_TRACE.search(tx.text or ""):
        return True
    return tx.status_code >= 500


def _malformed_values(base: str, location: InputLocation | None = None) -> list[tuple[str, str]]:
    """(label, value) pairs, each a differently-malformed version of the input."""
    in_body = location in (InputLocation.BODY, InputLocation.JSON_POINTER)
    size = _OVERSIZED_IN_BODY if in_body else _OVERSIZED_IN_URL
    return [
        ("oversized", "A" * size),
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
    cvss = MINOR_EXPOSURE

    def applies_to(self, inp: InjectableInput) -> bool:
        # JSON body fields too: a NUL in one is sent as \u0000, which PostgreSQL's
        # driver refuses — a contracts API answered it with a 500 the scanner never
        # tried, because only query and form fields were tested (owner review,
        # 2026-11-23).
        return inp.location in {InputLocation.QUERY, InputLocation.BODY,
                                InputLocation.JSON_POINTER}

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        base_value = inp.example_value or "1"
        base = await prober.send(mutate(inp, base_value))
        if not base.ok or base.transaction is None:
            return []
        # The baseline must be the application answering; a challenge or block page
        # as the "normal" response makes every comparison against it meaningless.
        if not is_application(base.transaction):
            return []
        # A working baseline is required — an endpoint that already 5xxs or already
        # shows a stack trace on the normal value is out of scope for this check.
        if base.transaction.status_code >= 500 or _STACK_TRACE.search(base.transaction.text):
            return []

        for label, value in _malformed_values(base_value, inp.location):
            hit = await self._provokes_error(inp, prober, value)
            if hit is None:
                continue
            # Verify: the failure must reproduce.
            confirm = await self._provokes_error(inp, prober, value)
            if confirm is None:
                continue
            leaked = _STACK_TRACE.search(confirm.text or "") is not None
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
                        "signal": "stack-trace" if leaked else "5xx",
                        # Say what the error showed: the remediation's stack-trace line,
                        # read on a 500 that showed none, was taken as a claim that one
                        # leaked (analytics.shaheenom.com's handler returns a generic
                        # message and an opaque error id).
                        "note": "The normal value returned cleanly; the malformed value "
                        "produced an unhandled error, reproduced. " + (
                            "The error response exposes a stack trace."
                            if leaked else "The error response shows no stack trace or "
                            "internal detail: this is a robustness bug (it should be a "
                            "4xx), not an information leak."),
                    },
                    remediation=(
                        "Validate and normalise input types and sizes at the boundary, "
                        "and return a controlled error (4xx) for malformed input rather "
                        "than letting it reach an unhandled exception."
                        + (" Never expose stack traces to clients." if leaked else "")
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
        return tx if _app_error(tx) else None
