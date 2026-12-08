"""Active check: Server-Side Request Forgery (CWE-918), out-of-band.

Injects a unique collaborator URL and waits for the target to call back to it. A
callback is near-definitive proof: the server made an HTTP request to a URL only we
know, so confidence is very high and no separate verification pass is needed. The
payload only ever points at our own collaborator — never a third party, and never
cloud-metadata endpoints (that's an opt-in, higher-risk mode for later).
"""

from __future__ import annotations

from oast import Oast
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, expecting_delay, mutate

from ..cvss import SSRF
from ..engine import Severity
from ._oob import PROOF_BARE_FETCH, LateCallbacks, await_callback
from .base import ActiveCheck, Finding, finding_for_input

_REMEDIATION = (
    "Do not fetch user-supplied URLs. Allow-list destination hosts/schemes, resolve "
    "and re-validate the address (block private/link-local ranges), and disable "
    "unneeded URL schemes and redirects."
)


class SsrfCheck(ActiveCheck):
    check_id = "ssrf"
    name = "Server-Side Request Forgery (out-of-band)"
    cwe = "CWE-918"
    owasp = "A10:2021 Server-Side Request Forgery"
    severity = Severity.HIGH
    cvss = SSRF

    def __init__(self, oast: Oast, poll_attempts: int = 3, poll_delay: float = 0.2) -> None:
        self._oast = oast
        self._attempts = poll_attempts
        self._delay = poll_delay
        self.late = LateCallbacks(oast)

    def applies_to(self, inp: InjectableInput) -> bool:
        """SSRF accepts query/body plus path segments and JSON fields — any value the
        app may turn into a URL it fetches. It also accepts the ``X-Forwarded-Host``
        header, where an app that builds an absolute URL from the forwarded host can
        be steered to our collaborator. Other headers are excluded, and this does not
        duplicate ``HostHeaderCheck`` (host_validation.py), which only varies the
        ``Host`` header to test DNS-rebinding, not an outbound fetch."""
        if inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
        }:
            return True
        return inp.location == InputLocation.HEADER and inp.name.lower() == "x-forwarded-host"

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        token, url = self._oast.new_probe()
        # The server may hang fetching our URL: no answer is expected, the callback is
        # the verdict (scanner/transport.py).
        await prober.send(expecting_delay(mutate(inp, url)))

        interactions = await await_callback(
            self._oast, token, attempts=self._attempts, delay=self._delay
        )
        if not interactions:
            self.late.defer(token, lambda hits: self._report(inp, url, hits))
            return []
        return self._report(inp, url, interactions)

    def _report(self, inp: InjectableInput, url: str, interactions: list) -> list[Finding]:  # type: ignore[type-arg]
        first = interactions[0]
        return [
            finding_for_input(
                self,
                inp,
                title="Server-side request forgery — target fetched our OOB URL",
                confidence=0.98,
                evidence={
                    "oob_url": url,
                    "interactions": len(interactions),
                    "first_callback": {
                        "method": first.method,
                        "path": first.path,
                        "remote_addr": first.remote_addr,
                    },
                    "note": "The server made an HTTP request to a unique URL only the "
                    "scanner knew — out-of-band proof of SSRF.",
                    # A fetch is exactly what SSRF claims, so this is the family's
                    # least-assumptive reading (detection/checks/_oob.reconcile_oob).
                    "oob": {"sink": "ssrf", "proof": PROOF_BARE_FETCH},
                },
                remediation=_REMEDIATION,
                # No in-band transaction, but a callback only the scanner could
                # have triggered is a positive signal — verified by construction.
                verified=True,
                # Deliberately no transaction: this check is entirely blind. The proof
                # is the collaborator callback, and the target's own response to the
                # injected URL shows nothing of the fetch it made — attaching it would
                # give a reviewer a request whose response contains no evidence. The
                # callback detail above is the honest evidence.
            )
        ]
