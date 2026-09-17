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

from scanner.inputs import canonical_endpoint
from scanner.transport import Prober, ProbeRequest

from ..cvss import AUTH_BYPASS
from ..engine import Finding, Severity
from .base import SiteCheck

_OTP_FIELD = re.compile(r"otp|2fa|mfa|totp|one[_-]?time|auth(?:entication)?code|^code$|pin|token",
                        re.IGNORECASE)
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
    cvss = AUTH_BYPASS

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
        for i in range(_BURST):
            data = {**others, field: f"{100000 + i}"}  # always-wrong 6-digit codes
            r = await prober.send(ProbeRequest(method, action, data=data))
            if not r.ok or r.transaction is None:
                continue
            sent += 1
            tx = r.transaction
            if tx.status_code == 429 or _THROTTLE.search(tx.text or ""):
                throttled = True
                break
        if throttled or sent < _BURST:
            return None
        return Finding(
            check_id=self.check_id,
            title="OTP / 2FA verification is not rate-limited (brute-forceable)",
            severity=Severity.HIGH,
            confidence=0.7,
            cwe=self.cwe,
            cvss=AUTH_BYPASS,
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
                if _OTP_FIELD.search(name):
                    otp_field = name
            if otp_field is None:
                continue
            action = urljoin(page_url, form.get("action") or page_url)
            method = (form.get("method") or "POST").upper()
            others = {k: v for k, v in fields.items() if k != otp_field}
            return action, method, otp_field, others
        return None
