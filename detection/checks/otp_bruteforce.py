"""Site check: brute-forceable OTP / 2FA verification (CWE-307). DESTRUCTIVE.

A one-time-code / 2FA step is only as strong as its rate limiting: a 6-digit code has
a million possibilities, so without lockout it is brute-forceable in minutes — which is
a de-facto MFA bypass. This finds a verification form carrying an OTP-style field,
submits a bounded burst of wrong codes, and reports when none are throttled.

DESTRUCTIVE (it makes repeated auth attempts, which can lock a real account), so it
runs only when a scan opts into destructive checks. It only ever submits *wrong* codes
and caps attempts. This covers the automatable slice of MFA testing; a bypass that
skips the second factor entirely still needs a manual tester who knows the flow.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from scanner.http_engine.otp import OTP_TOKEN, words
from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import CONDITIONAL_TAKEOVER
from ..engine import Finding, Severity
from ._login_probe import body_phrase_emerged, is_refusal_response
from .base import SiteCheck

#: Names of a field a person types a one-time code into. Deliberately not bare
#: "token": that matched ``csrf_token``, the hidden anti-forgery field in nearly every
#: login form, and the check then reported a High "brute-forceable OTP" after posting
#: ten wrong "codes" into the CSRF token. Nor bare "pin", which is in "shipping".
#: Nor "otp" or "mfa" inside a word ("footprint", "hotpink"): those match as whole tokens
#: only, after camelCase is split (scanner/http_engine/otp.py).
_OTP_FIELD = re.compile(
    OTP_TOKEN + r"|one[_\s-]?time|auth(?:entication)?[_\s-]?code|verif(?:y|ication)[_\s-]?code"
    r"|security[_\s-]?code|^code$|(?:^|[_\s-])pin(?:$|[_\s-])|^token$"
    r"|(?:otp|mfa|2fa|totp)[_\s-]?token",
    re.IGNORECASE,
)
#: Fields that carry a code but are not one a person enters: anti-forgery tokens,
#: OAuth state, nonces, CAPTCHA responses.
_NOT_OTP_FIELD = re.compile(
    r"csrf|xsrf|authenticity|requestverification|nonce|^_token$|^state$|captcha",
    re.IGNORECASE,
)
#: Input types a person cannot type a code into.
_NOT_TYPED = frozenset({"hidden", "submit", "button", "checkbox", "radio", "file", "image",
                        "reset", "email"})
_OTP_PATH = re.compile(
    r"otp|2fa|mfa|verify|verification|totp|challenge|authenticate", re.IGNORECASE)
_THROTTLE = re.compile(
    r"too many|rate.?limit|locked|try again later|slow down|temporarily blocked|"
    r"exceeded|captcha", re.IGNORECASE)
_MAX_PAGES = 8
_BURST = 10


class OtpBruteForceCheck(SiteCheck):
    check_id = "otp-no-rate-limit"
    name = "Brute-forceable OTP / 2FA (no rate limiting)"
    cwe = "CWE-307"
    owasp = "A07:2021 Identification and Authentication Failures"
    severity = Severity.HIGH
    cvss = CONDITIONAL_TAKEOVER
    observes_throttling = True  # its finding is that a burst of codes drew no throttle

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        seen: set[str] = set()
        candidates = [u for u in [base_url, *endpoints] if _OTP_PATH.search(u)] or [base_url]
        for url in candidates[:_MAX_PAGES]:
            endpoint = canonical_endpoint(url)
            if endpoint in seen:
                continue
            seen.add(endpoint)
            finding = await self._probe(url, prober)
            if finding is not None:
                return [finding]  # one confirmed brute-forceable OTP is enough
        return []

    async def _probe(self, url: str, prober: Prober) -> Finding | None:
        res = await prober.send(ProbeRequest("GET", url))
        if not res.ok or res.transaction is None or not res.transaction.text:
            return None
        form = self._find_otp_form(url, res.transaction.text)
        if form is None:
            return None
        action, method, field, others = form
        throttled = False
        sent = 0
        baseline: HttpTransaction | None = None
        for i in range(_BURST):
            data = {**others, field: f"{100000 + i}"}  # always-wrong 6-digit codes
            r = await prober.send(ProbeRequest(method, action, data=data))
            if not r.ok or r.transaction is None:
                continue
            tx = r.transaction
            # A real refusal (status/header) stops the burst from any point. A throttle
            # *word* counts only once it emerged after the first response: an OTP page
            # can carry "captcha" or "too many" in its own markup from the start, and
            # reading that as a limiter would hide a form that in fact never throttles.
            if is_refusal_response(tx) or (
                baseline is not None and body_phrase_emerged(_THROTTLE, tx, baseline)
            ):
                throttled = True
                break
            if baseline is None:
                baseline = tx
            sent += 1
        if throttled or sent < _BURST:
            return None
        return Finding(
            check_id=self.check_id,
            title="OTP / 2FA verification is not rate-limited (brute-forceable)",
            severity=Severity.HIGH,
            confidence=0.7,
            cwe=self.cwe,
            cvss=CONDITIONAL_TAKEOVER,
            target_url=action,
            location="form",
            method=method,
            owasp=self.owasp,
            evidence={
                "otp_field": field,
                "wrong_attempts": sent,
                "note": f"{sent} consecutive wrong OTP submissions were accepted with no "
                "lockout, throttling, or CAPTCHA — a 6-digit code is brute-forceable, "
                "which defeats the second factor.",
                "verification": f"Absence of a control after {sent} attempts is inferred; "
                "confirm with the operator that no lockout/back-off threshold sits "
                "above that burst.",
            },
            remediation=(
                "Rate-limit and lock OTP verification (e.g. 5 attempts then lockout/step-up), "
                "expire codes quickly, invalidate on success, and add exponential backoff / "
                "CAPTCHA. Never allow unlimited code attempts."
            ),
            verified=False,
        )

    @staticmethod
    def _find_otp_form(page_url: str, html: str):  # type: ignore[no-untyped-def]
        """Return (action_url, method, otp_field_name, other_fields) or None."""
        soup = BeautifulSoup(html, "html.parser")
        for form in soup.find_all("form"):
            fields: dict[str, str] = {}
            otp_field = None
            for el in form.find_all(["input", "select", "textarea"]):
                name = el.get("name")
                if not name:
                    continue
                fields[name] = el.get("value") or ""
                if otp_field is None and _is_otp_input(el, name):
                    otp_field = name
            if otp_field is None:
                continue
            action = urljoin(page_url, form.get("action") or page_url)
            method = (form.get("method") or "POST").upper()
            others = {k: v for k, v in fields.items() if k != otp_field}
            return action, method, otp_field, others
        return None


def _is_otp_input(el, name: str) -> bool:  # type: ignore[no-untyped-def]
    """A field a person types a one-time code into."""
    if (el.get("autocomplete") or "").strip().lower() == "one-time-code":
        return True  # the browser's own standard marker for exactly this field
    if el.name == "input" and (el.get("type") or "text").strip().lower() in _NOT_TYPED:
        return False
    if _NOT_OTP_FIELD.search(name):
        return False
    return bool(_OTP_FIELD.search(words(name)))
