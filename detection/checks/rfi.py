"""Active check: Remote File Inclusion (CWE-98), out-of-band.

RFI is the remote sibling of LFI: an ``include``/``require``/``file_get_contents`` on
user input that accepts a *URL* pulls in and (for PHP) executes attacker-hosted code.
Like SSRF, the proof is out-of-band — we inject a unique collaborator URL and wait for
the server to fetch it. A callback means the include target was dereferenced over the
network, which is RFI. The payload only ever points at our own collaborator.

What a callback actually proves is that the server fetched our URL — the same thing
:class:`SsrfCheck` proves. Over an HTTP-only collaborator there is no signal that
separates "included a remote file and executed it" from "made an outbound request":
the include-style path and wrappers are payload shape, not evidence the callback
carries. So this check no longer asserts confirmed remote code inclusion from a bare
fetch; it records the fetch of a remote include-style URL, and
``_oob.reconcile_oob`` drops it when SSRF already reports the same fetch, so one
injection point is not reported as both SSRF and RFI. Proving execution waits on a
second-stage/DNS collaborator (PLAN §5).
"""

from __future__ import annotations

from oast import Oast
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, expecting_delay, mutate

from ..attack import limited
from ..cvss import FULL_COMPROMISE
from ..engine import Finding, Severity
from ._oob import PROOF_BARE_FETCH, LateCallbacks, await_callback
from .base import ActiveCheck, finding_for_input

_REMEDIATION = (
    "Never include/require a path built from user input. Disable remote includes "
    "(PHP: allow_url_include=Off, allow_url_fopen=Off), and map user choices to a "
    "fixed server-side allow-list of local modules."
)


class RemoteFileInclusionCheck(ActiveCheck):
    check_id = "remote-file-inclusion"
    payload_limited = True  # tries only the policy's first N payloads (attack.limited)
    name = "Remote File Inclusion (out-of-band)"
    cwe = "CWE-98"
    owasp = "A03:2021 Injection"
    severity = Severity.CRITICAL
    cvss = FULL_COMPROMISE

    def __init__(self, oast: Oast, poll_attempts: int = 3, poll_delay: float = 0.2) -> None:
        self._oast = oast
        self._attempts = poll_attempts
        self._delay = poll_delay
        self.late = LateCallbacks(oast)

    def applies_to(self, inp: InjectableInput) -> bool:
        """Remote file inclusion accepts query/body plus path segments and JSON
        fields — any value that may reach an ``include``/``require`` of a remote URL.
        It also accepts the ``X-Forwarded-Host`` header, where an app that builds an
        include path from the forwarded host can be pointed at our collaborator. Other
        headers are excluded, and this does not duplicate ``HostHeaderCheck``
        (host_validation.py), which only varies the ``Host`` header for DNS-rebinding."""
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
        # Include-style payloads: bare URL, and a couple of wrappers a permissive PHP
        # include honours. All target our own collaborator.
        for payload in limited((url, f"{url}/shell.php", f"{url}?.php")):
            # An include of our URL can hang while the server fetches it: no answer is
            # expected, the callback is the verdict (scanner/transport.py).
            await prober.send(expecting_delay(mutate(inp, payload)))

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
                title="Remote file inclusion — server fetched a remote include URL",
                confidence=0.97,
                evidence={
                    "oob_url": url,
                    "interactions": len(interactions),
                    "first_callback": {
                        "method": first.method,
                        "path": first.path,
                        "remote_addr": first.remote_addr,
                    },
                    "note": "The server dereferenced a remote include-style URL only the "
                    "scanner knew. The callback proves an outbound fetch; over an "
                    "HTTP-only collaborator it does not prove the fetched content was "
                    "included and executed, which is why the fetch is the claim.",
                    # A bare fetch: reconcile_oob collapses this under SSRF when both
                    # report the same injection point, so one fetch is one finding.
                    "oob": {"sink": "rfi", "proof": PROOF_BARE_FETCH},
                },
                remediation=_REMEDIATION,
                # No in-band transaction, but a callback only the scanner could
                # have triggered is a positive signal — verified by construction.
                verified=True,
            )
        ]
