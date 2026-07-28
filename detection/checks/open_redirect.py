"""Active check: open redirect (CWE-601).

Detection: inject a URL to a sentinel host and see whether it lands in the Location
header of a 3xx response. Verification: re-issue the payload and confirm the
redirect reproduces (guards against a transient/unrelated redirect). We never
follow the redirect — the engine has ``follow_redirects=False`` — so no request is
ever made to the sentinel host.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import REDIRECT_PHISHING
from ..engine import Severity
from ..payloads.redirect import MARKER_HOST, REDIRECT_PAYLOADS
from .base import ActiveCheck, Finding, finding_for_input

_REMEDIATION = (
    "Do not redirect to user-supplied URLs. Allow-list permitted destinations, or "
    "use server-side keys that map to fixed internal paths."
)


def _redirects_to_marker(status: int, location: str) -> bool:
    if not (300 <= status < 400) or not location:
        return False
    try:
        host = (urlsplit(location).hostname or "").lower()
    except ValueError:
        return False
    return host == MARKER_HOST


class OpenRedirectCheck(ActiveCheck):
    check_id = "open-redirect"
    name = "Open Redirect"
    cwe = "CWE-601"
    owasp = "A01:2021 Broken Access Control"
    severity = Severity.MEDIUM
    cvss = REDIRECT_PHISHING

    def applies_to(self, inp: InjectableInput) -> bool:
        return inp.location in {InputLocation.QUERY, InputLocation.BODY}

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        for payload in REDIRECT_PAYLOADS:
            if await self._redirects(inp, prober, payload) is None:
                continue
            # Verify: reproduce the redirect.
            proof = await self._redirects(inp, prober, payload)
            if proof is not None:
                return [
                    finding_for_input(
                        self,
                        inp,
                        title="Open redirect — attacker-controlled Location header",
                        confidence=0.9,
                        evidence={
                            "payload": payload,
                            "redirect_host": MARKER_HOST,
                            "note": "3xx redirect to an arbitrary external host; reproduced.",
                        },
                        remediation=_REMEDIATION,
                        # The reproduction response carries the attacker-controlled
                        # Location header.
                        transaction=proof,
                    )
                ]
        return []

    async def _redirects(self, inp, prober, payload):  # type: ignore[no-untyped-def]
        """Returns the proving transaction when the target redirects to our marker
        host, else ``None``."""
        r = await prober.send(mutate(inp, payload))
        if not r.ok or r.transaction is None:
            return None
        loc = r.transaction.response_headers.get("location", "")
        if _redirects_to_marker(r.transaction.status_code, loc):
            return r.transaction
        return None
