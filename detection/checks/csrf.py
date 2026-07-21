"""Passive check: forms that change state without an anti-CSRF token (CWE-352).

Conservative by design. We only look at POST forms (state-changing) and flag those
that carry no recognizable anti-CSRF token field. The "has a token" test uses broad
name matching so a form using *any* token-ish hidden field is NOT flagged — that
keeps false positives down at the cost of missing header/SameSite-only defenses,
which are invisible to a passive HTML read (noted in the evidence).
"""

from __future__ import annotations

import re

from scanner.transport import HttpTransaction

from ..engine import Finding, Severity
from .base import PassiveCheck

_FORM = re.compile(r"<form\b.*?</form>", re.IGNORECASE | re.DOTALL)
_METHOD_POST = re.compile(r"""\bmethod\s*=\s*['"]?post""", re.IGNORECASE)
_INPUT_NAME = re.compile(r"""<input\b[^>]*\bname\s*=\s*['"]?([^'"\s>]+)""", re.IGNORECASE)
# Broad: any hidden field whose name hints at a CSRF/one-time token counts as defended.
_TOKEN_HINT = re.compile(
    r"csrf|xsrf|token|nonce|authenticity|verification|__requestverification|_token|antiforgery",
    re.IGNORECASE,
)


class CsrfCheck(PassiveCheck):
    check_id = "missing-csrf-token"
    name = "Form without anti-CSRF token"
    cwe = "CWE-352"
    owasp = "A01:2021 Broken Access Control"
    severity = Severity.LOW

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        if "html" not in tx.response_headers.get("content-type", "html").lower():
            return []
        unprotected = 0
        for form in _FORM.findall(tx.text):
            if not _METHOD_POST.search(form):
                continue
            names = _INPUT_NAME.findall(form)
            if not any(_TOKEN_HINT.search(n) for n in names):
                unprotected += 1
        if unprotected == 0:
            return []
        return [
            Finding(
                check_id=self.check_id,
                title="Form submits state-changing request without an anti-CSRF token",
                severity=Severity.LOW,
                confidence=0.5,
                cwe=self.cwe,
                target_url=tx.url,
                location="body",
                method=tx.method,
                owasp=self.owasp,
                evidence={
                    "post_forms_without_token": unprotected,
                    "note": (
                        "Passive read: a token delivered via header/JS or a SameSite "
                        "cookie defense would not be visible here. Confirm manually."
                    ),
                },
                remediation=(
                    "Protect state-changing requests with a per-session, per-request "
                    "anti-CSRF token validated server-side, and/or set SameSite=Lax|Strict "
                    "on session cookies."
                ),
            )
        ]
