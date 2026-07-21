"""Active check: reflected XSS (CWE-79).

Detection: inject a tag-breaking payload with a unique token and see if it is
reflected into the response body verbatim (i.e. unencoded in an HTML context).

Verification (false-positive control): a *second*, structurally different payload
with a *different* token must also reflect unencoded. Requiring two independent
unencoded reflections rules out (a) coincidental pre-existing strings and (b)
endpoints that reflect but safely HTML-encode — those are never flagged.

Without a browser we cannot prove script execution, so confidence caps below 1.0;
DOM-level execution proof is the Playwright tier (Phase 7). Evidence includes the
reflected snippet so a human can confirm in seconds.
"""

from __future__ import annotations

import uuid

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..engine import Finding, Severity
from ..payloads.xss import breaking_payload, img_payload, is_unencoded_reflection
from .base import ActiveCheck, finding_for_input

_REMEDIATION = (
    "Contextually encode all user-controlled output (HTML-entity-encode for HTML "
    "body/attribute contexts). Prefer a framework auto-escaping template engine and "
    "a strict Content-Security-Policy as defense in depth."
)


def _token() -> str:
    return "dastx" + uuid.uuid4().hex[:10]


def _snippet(body: str, token: str, span: int = 60) -> str:
    idx = body.find(token)
    if idx < 0:
        return ""
    start = max(0, idx - span)
    return body[start : idx + len(token) + span]


class ReflectedXssCheck(ActiveCheck):
    check_id = "reflected-xss"
    name = "Reflected Cross-Site Scripting"
    cwe = "CWE-79"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH

    def applies_to(self, inp: InjectableInput) -> bool:
        return inp.location in {InputLocation.QUERY, InputLocation.BODY}

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        detected = await self._reflects_unencoded(inp, prober, breaking_payload)
        if detected is None:
            return []

        # Verification pass with a different payload + token.
        confirmed = await self._reflects_unencoded(inp, prober, img_payload)
        if confirmed is None:
            return []

        det_token, det_snip = detected
        conf_token, conf_snip = confirmed
        return [
            finding_for_input(
                self,
                inp,
                title="Reflected XSS — user input reflected unencoded in HTML context",
                confidence=0.9,
                evidence={
                    "detection_payload": breaking_payload(det_token),
                    "detection_reflection": det_snip,
                    "verification_payload": img_payload(conf_token),
                    "verification_reflection": conf_snip,
                    "note": "Two independent payloads reflected unencoded; "
                    "script execution not browser-confirmed (see Phase 7).",
                },
                remediation=_REMEDIATION,
            )
        ]

    async def _reflects_unencoded(self, inp, prober, make_payload) -> tuple[str, str] | None:  # type: ignore[no-untyped-def]
        token = _token()
        payload = make_payload(token)
        result = await prober.send(mutate(inp, payload, marker=token))
        if not result.ok or result.transaction is None:
            return None
        body = result.transaction.text
        if is_unencoded_reflection(payload, token, body):
            return token, _snippet(body, token)
        return None
