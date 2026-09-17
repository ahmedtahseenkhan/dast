"""Active check: mail header (SMTP/IMAP) injection (WSTG-INPV-09, CWE-93).

Fields that feed an email — contact forms, "email me a copy", password-reset
address — are a header-injection surface: a value carrying ``\\r\\n`` can add ``Bcc:``,
``Subject:`` or extra headers to the message the server sends.

Confirming that an email was *actually* sent to an injected recipient is out-of-band
over SMTP, which no HTTP collaborator observes, so this check does not claim it.
Instead it reports the *precondition* honestly: an email-shaped field that reflects a
CRLF-plus-header payload **with the CRLF intact and unencoded**. A field that strips
or encodes the newline cannot inject a header and is never flagged; one that echoes
it back verbatim demonstrably does not sanitise it. Reported at moderate confidence
as "confirm the field reaches an email header", not as a proven send.
"""

from __future__ import annotations

import uuid

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import CvssMetrics, Impact
from ..engine import Finding, Severity
from .base import ActiveCheck, finding_for_input

# Input names that plausibly feed an email message.
_EMAIL_FIELDS = {
    "email", "e-mail", "mail", "to", "from", "cc", "bcc", "recipient", "sender",
    "replyto", "reply_to", "reply-to", "subject", "contact", "notify",
}

_MAIL_INJECT = CvssMetrics(integrity=Impact.LOW, confidentiality=Impact.LOW)

_REMEDIATION = (
    "Reject or strip CR/LF from any value placed into an email header. Prefer a mail "
    "library that separates headers from caller-supplied data (parameterised "
    "recipients/subject) rather than string-concatenating user input into the message."
)


class MailHeaderInjectionCheck(ActiveCheck):
    check_id = "mail-header-injection"
    name = "Mail header (SMTP) injection"
    cwe = "CWE-93"
    owasp = "A03:2021 Injection"
    severity = Severity.MEDIUM
    cvss = _MAIL_INJECT

    def applies_to(self, inp: InjectableInput) -> bool:
        if inp.location not in {InputLocation.QUERY, InputLocation.BODY}:
            return False
        return inp.name.lower() in _EMAIL_FIELDS

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        hit = await self._reflects_crlf(inp, prober)
        if hit is None:
            return []
        # Verify with a second, independent token.
        confirm = await self._reflects_crlf(inp, prober)
        if confirm is None:
            return []
        payload, tx = confirm
        return [
            finding_for_input(
                self,
                inp,
                title="Potential mail header injection — CRLF survives in an email field",
                confidence=0.55,
                evidence={
                    "payload": payload,
                    "note": "The email-shaped field reflected a CRLF-plus-header payload "
                    "with the newline intact and unencoded, so it does not sanitise CRLF. "
                    "Confirm the field is used in an email header (out-of-band, over SMTP).",
                    "verification": "Inject a Bcc: pointing at a mailbox you control and "
                    "confirm the message arrives there.",
                },
                remediation=_REMEDIATION,
                transaction=tx,
                verified=False,  # a *potential*: the SMTP side is unobservable here
            )
        ]

    async def _reflects_crlf(self, inp, prober):  # type: ignore[no-untyped-def]
        token = "dastm" + uuid.uuid4().hex[:8]
        base = inp.example_value or "user@example.com"
        # A real CRLF followed by an injected header carrying the token.
        payload = f"{base}\r\nBcc: {token}@dast.invalid"
        r = await prober.send(mutate(inp, payload, marker=token))
        if not r.ok or r.transaction is None:
            return None
        body = r.transaction.text
        # Proof: the newline AND the injected header token both survived verbatim.
        if f"\r\nBcc: {token}" in body or f"\nBcc: {token}" in body:
            return payload, r.transaction
        return None
