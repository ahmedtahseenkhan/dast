"""Active check: Remote File Inclusion (CWE-98), out-of-band.

RFI is the remote sibling of LFI: an ``include``/``require``/``file_get_contents`` on
user input that accepts a *URL* pulls in and (for PHP) executes attacker-hosted code.
Like SSRF, the proof is out-of-band — we inject a unique collaborator URL and wait for
the server to fetch it. A callback means the include target was dereferenced over the
network, which is RFI. The payload only ever points at our own collaborator.

Distinct from :class:`SsrfCheck`: the collaborator path carries an include-style
extension and the payloads use include wrappers, so a hit is attributable to a
file-inclusion sink rather than a generic URL fetch — but both being blind and
OOB-proven, they share the callback mechanism.
"""

from __future__ import annotations

import asyncio

from oast import Oast
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import FULL_COMPROMISE
from ..engine import Finding, Severity
from .base import ActiveCheck, finding_for_input

_REMEDIATION = (
    "Never include/require a path built from user input. Disable remote includes "
    "(PHP: allow_url_include=Off, allow_url_fopen=Off), and map user choices to a "
    "fixed server-side allow-list of local modules."
)


class RemoteFileInclusionCheck(ActiveCheck):
    check_id = "remote-file-inclusion"
    name = "Remote File Inclusion (out-of-band)"
    cwe = "CWE-98"
    owasp = "A03:2021 Injection"
    severity = Severity.CRITICAL
    cvss = FULL_COMPROMISE

    def __init__(self, oast: Oast, poll_attempts: int = 3, poll_delay: float = 0.2) -> None:
        self._oast = oast
        self._attempts = poll_attempts
        self._delay = poll_delay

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
        for payload in (url, f"{url}/shell.php", f"{url}?.php"):
            await prober.send(mutate(inp, payload))

        interactions = await self._await_callback(token)
        if not interactions:
            return []

        first = interactions[0]
        return [
            finding_for_input(
                self,
                inp,
                title="Remote file inclusion — target fetched our OOB include URL",
                confidence=0.97,
                evidence={
                    "oob_url": url,
                    "interactions": len(interactions),
                    "first_callback": {
                        "method": first.method,
                        "path": first.path,
                        "remote_addr": first.remote_addr,
                    },
                    "note": "The server dereferenced a remote include URL only the scanner "
                    "knew — out-of-band proof of remote file inclusion.",
                },
                remediation=_REMEDIATION,
                # No in-band transaction, but a callback only the scanner could
                # have triggered is a positive signal — verified by construction.
                verified=True,
            )
        ]

    async def _await_callback(self, token: str):  # type: ignore[no-untyped-def]
        for attempt in range(self._attempts):
            hits = self._oast.poll(token)
            if hits:
                return hits
            if attempt < self._attempts - 1:
                await asyncio.sleep(self._delay)
        return self._oast.poll(token)
