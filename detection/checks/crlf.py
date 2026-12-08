"""Active check: CRLF injection / HTTP response splitting (CWE-113).

Injects a CR-LF sequence followed by a unique header into a parameter. If the app
reflects the value into a response header without stripping CR-LF, our header appears
in the *response headers* — proof the attacker can split the response (set cookies,
poison caches, inject headers). We look at response headers, not the body, so a mere
reflected string can't cause a false positive. Confirmed with a second unique token.

Transport note: the raw CR-LF rides in the parameter value; the HTTP client
percent-encodes it on the wire (``%0D%0A``), and a vulnerable server URL-decodes it
back to CR-LF — so nothing malformed ever leaves the client.
"""

from __future__ import annotations

import uuid

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..attack import limited
from ..cvss import RESPONSE_SPLITTING
from ..engine import Finding, Severity
from .base import ActiveCheck, finding_for_input

_REMEDIATION = (
    "Strip or reject CR (\\r) and LF (\\n) in any user input that reaches a response "
    "header (redirect Location, Set-Cookie, custom headers). Prefer framework APIs "
    "that encode header values."
)


def _payloads(header: str) -> list[str]:
    return [
        f"dast\r\n{header}: injected",
        f"dast\r\n\r\n{header}: injected",
        f"dast%0d%0a{header}:%20injected",  # for apps that decode once more
    ]


class CrlfInjectionCheck(ActiveCheck):
    check_id = "crlf-injection"
    payload_limited = True  # tries only the policy's first N payloads (attack.limited)
    name = "CRLF Injection / HTTP Response Splitting"
    cwe = "CWE-113"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = RESPONSE_SPLITTING

    def applies_to(self, inp: InjectableInput) -> bool:
        """CRLF / response-header injection accepts query/body plus path segments and
        JSON fields — any value the app copies into a response header (a redirect
        Location, a Set-Cookie, a cache key) can carry the newline. Cookies/headers as
        the *source* are excluded: a value already arriving in a header is not the
        reflected-into-a-response-header pattern this check proves."""
        return inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        hit = await self._inject(inp, prober)
        if hit is None:
            return []
        payload, header, _ = hit
        # Verify with a fresh, independent header name.
        verified = await self._inject(inp, prober)
        if verified is None:
            return []
        return [
            finding_for_input(
                self, inp,
                title="CRLF injection — attacker-controlled response header",
                confidence=0.9,
                evidence={
                    "payload": payload,
                    "injected_header": header,
                    "verification_payload": verified[0],
                    # The header the saved (verification) response carries — what a
                    # replay of that request must show (verify.py). The detection
                    # probe's header has a different name and is not in it.
                    "verification_header": verified[1],
                    "note": "The injected header appeared in the response headers — the "
                    "response can be split.",
                },
                remediation=_REMEDIATION,
                # The verification response carries the injected header — the proof
                # is visible in its response headers.
                transaction=verified[2],
            )
        ]

    async def _inject(self, inp: InjectableInput, prober: Prober):  # type: ignore[no-untyped-def]
        header = f"x-dast-{uuid.uuid4().hex[:8]}"
        for payload in limited(_payloads(header)):
            r = await prober.send(mutate(inp, payload, marker=header))
            if r.ok and r.transaction is not None and header in r.transaction.response_headers:
                return payload, header, r.transaction
        return None
