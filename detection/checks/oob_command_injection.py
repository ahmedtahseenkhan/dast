"""Active check: out-of-band OS command injection / blind RCE (CWE-78).

The in-band command-injection check needs the command's output reflected back. Many
real RCEs are *blind* — no output — so this variant proves execution differently: it
injects a shell fetch of a unique collaborator URL.

A callback alone is not that proof. An application that extracts a URL from its input
and fetches it (link previews, webhooks, importers) calls back too, and that is SSRF,
not a shell. So the fetch command also sets a per-probe nonce as its User-Agent
(``curl -A``, ``wget -U``). Only a shell executing *our command* puts that nonce on the
wire; an app fetching the URL it found sends its own client's User-Agent. Command
injection is reported only when a callback carries the nonce. A bare callback is left
to :class:`~detection.checks.ssrf.SsrfCheck`, which reports the fetch for what it is.

Only ever calls back to our own collaborator; the fetched URL is harmless.
"""

from __future__ import annotations

from oast import Oast
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, expecting_delay, mutate

from ..attack import limited
from ..cvss import FULL_COMPROMISE
from ..engine import Severity
from ._oob import (
    PROOF_SHELL_NONCE,
    LateCallbacks,
    await_callback,
    probe_nonce,
    shell_execution,
)
from .base import ActiveCheck, Finding, finding_for_input

_REMEDIATION = (
    "Never pass user input to a shell. Use exec-style APIs with an argument array, "
    "allow-list expected values, and drop shell metacharacters. Egress-filter the "
    "server so it cannot make arbitrary outbound requests."
)


def _payloads(url: str, nonce: str) -> list[str]:
    """Shell fetches of ``url`` whose User-Agent is ``nonce``. The nonce is a flag to
    the tool, not part of the URL, so a plain URL fetch cannot reproduce it."""
    curl = f"curl -A {nonce} {url}"
    return [
        f";{curl}",
        f"|{curl}",
        f"`{curl}`",
        f"$({curl})",
        f"& {curl}",
        f";wget -U {nonce} -qO- {url}",
        f"\n {curl}\n",
    ]


class OobCommandInjectionCheck(ActiveCheck):
    check_id = "command-injection-oob"
    payload_limited = True  # tries only the policy's first N payloads (attack.limited)
    name = "OS Command Injection (out-of-band / blind)"
    cwe = "CWE-78"
    owasp = "A03:2021 Injection"
    severity = Severity.CRITICAL
    cvss = FULL_COMPROMISE

    def __init__(self, oast: Oast, poll_attempts: int = 3, poll_delay: float = 0.25) -> None:
        self._oast = oast
        self._attempts = poll_attempts
        self._delay = poll_delay
        self.late = LateCallbacks(oast)

    def applies_to(self, inp: InjectableInput) -> bool:
        """Out-of-band command injection accepts query/body, path segments, JSON
        fields, cookies AND headers. It keys on an external callback rather than an
        in-band echo, so it works for blind sinks reached from a logged header
        (User-Agent, X-Forwarded-For) as well as from body/path/cookie values — the
        header case the in-band variant deliberately skips."""
        return inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
            InputLocation.COOKIE,
            InputLocation.HEADER,
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        token, url = self._oast.new_probe()
        nonce = probe_nonce()
        for payload in limited(_payloads(url, nonce)):
            await prober.send(expecting_delay(mutate(inp, payload)))

        interactions = await await_callback(
            self._oast, token, attempts=self._attempts, delay=self._delay
        )
        if not interactions:
            self.late.defer(token, lambda hits: self._report(inp, url, nonce, hits))
            return []
        return self._report(inp, url, nonce, interactions)

    def _report(self, inp: InjectableInput, url: str, nonce: str,
                interactions: list) -> list[Finding]:  # type: ignore[type-arg]
        executed = shell_execution(interactions, nonce)
        if executed is None:
            # No callback, or only a fetch without our nonce: the URL was fetched by
            # something other than our command. That is SSRF's to report, not ours.
            return []

        return [
            finding_for_input(
                self,
                inp,
                title="Blind OS command injection — the server ran an injected command",
                confidence=0.97,
                evidence={
                    "oob_url": url,
                    "interactions": len(interactions),
                    "first_callback": {
                        "method": executed.method,
                        "remote_addr": executed.remote_addr,
                    },
                    "user_agent_nonce": nonce,
                    "note": "An injected shell fetch reached a unique collaborator URL "
                    "with the per-probe User-Agent our command set. A server merely "
                    "fetching the URL would send its own User-Agent, so the nonce shows "
                    "a shell executed the command.",
                    "oob": {"sink": "shell", "proof": PROOF_SHELL_NONCE},
                },
                remediation=_REMEDIATION,
                # No in-band transaction, but the nonce-bearing callback could only
                # come from our command running: verified by construction.
                verified=True,
                # Deliberately no transaction: this is a blind finding. The proof is
                # the collaborator callback, not any response the target returned,
                # and we sent several payloads without knowing which one fired. A
                # request that may not be the triggering one would mislead a
                # reviewer trying to reproduce it — the callback detail above is the
                # honest evidence.
            )
        ]
