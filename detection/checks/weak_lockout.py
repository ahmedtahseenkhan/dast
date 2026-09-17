"""Site check: missing account-lockout / anti-automation on login (CWE-307).

DESTRUCTIVE — it sends a burst of failed logins, which on an app that *does* lock
accounts would lock the probed account. It is therefore OFF by default and runs only
under an explicit destructive opt-in (audit-logged).

Logic: fire a small burst of wrong-password attempts for one candidate account. If
the application ever responds with a lockout / rate-limit signal (HTTP 429, a
Retry-After header, or a "too many attempts / locked" message), the control is
present → no finding. If every attempt returns the same ordinary failed-login
response with no throttling, brute-forcing is unimpeded → finding.

To avoid false positives we require the attempts to be *consistently* ordinary
failures; if responses vary we cannot conclude the control is missing and stay
silent.
"""

from __future__ import annotations

import re

from scanner.transport import HttpTransaction, Prober

from ..cvss import CREDENTIAL_ATTACK_ENABLER
from ..engine import Finding, RiskClass, Severity
from ._login_probe import LoginForm, find_login_form, submit
from .base import SiteCheck

_CANDIDATE_USER = "admin"
_ATTEMPTS = 6  # enough to trip a typical 3–5 attempt threshold
_WRONG_PASSWORDS = tuple(f"dast-wrong-{i}-9d1f" for i in range(_ATTEMPTS))

_LOCKOUT_SIGNS = re.compile(
    r"too many|locked|rate.?limit|throttl|try again (later|in)|temporarily (blocked|disabled)"
    r"|exceeded|slow down|captcha",
    re.IGNORECASE,
)

_REMEDIATION = (
    "Enforce progressive delays, account lockout, or CAPTCHA after a small number of "
    "failed logins, and rate-limit authentication per account and per source IP. "
    "Pair with monitoring/alerting on credential-stuffing patterns."
)


class WeakLockoutCheck(SiteCheck):
    check_id = "weak-lockout"
    name = "No account lockout / anti-automation on login"
    cwe = "CWE-307"
    owasp = "A07:2021 Identification and Authentication Failures"
    severity = Severity.MEDIUM
    cvss = CREDENTIAL_ATTACK_ENABLER
    risk_class = RiskClass.DESTRUCTIVE  # bursts failed logins → opt-in only

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        form = await find_login_form(base_url, endpoints, prober)
        if form is None:
            return []
        responses: list[HttpTransaction] = []
        for password in _WRONG_PASSWORDS:
            tx = await submit(form, _CANDIDATE_USER, password, prober)
            if tx is None:
                return []  # transport trouble — inconclusive
            if self._is_lockout(tx):
                return []  # a lockout/throttle kicked in → control present
            responses.append(tx)

        if not self._all_similar(responses):
            return []  # noisy responses — cannot conclude the control is missing
        return [self._finding(form, len(responses))]

    def _is_lockout(self, tx: HttpTransaction) -> bool:
        if tx.status_code == 429 or "retry-after" in tx.response_headers:
            return True
        return bool(_LOCKOUT_SIGNS.search(tx.text or ""))

    @staticmethod
    def _all_similar(responses: list[HttpTransaction]) -> bool:
        """Every attempt returned essentially the same failed-login response — the
        signature of an endpoint that never throttles."""
        shapes = {
            (tx.status_code, re.sub(r"\s+", " ", (tx.text or "")).strip().lower())
            for tx in responses
        }
        return len(shapes) == 1

    def _finding(self, form: LoginForm, attempts: int) -> Finding:
        return Finding(
            check_id=self.check_id,
            title="No account lockout or rate limiting on login",
            severity=self.severity,
            confidence=0.75,
            cwe=self.cwe,
            target_url=form.action,
            param=form.password_field,
            location="body",
            method=form.method,
            owasp=self.owasp,
            evidence={
                "login_form": form.action,
                "failed_attempts_sent": attempts,
                "lockout_observed": False,
                "detail": (
                    f"{attempts} consecutive failed logins for {_CANDIDATE_USER!r} drew the "
                    "same response with no lockout, throttling, or CAPTCHA — brute-force "
                    "and credential-stuffing are unimpeded."
                ),
                "verification": f"No lockout within {attempts} attempts is inferred to "
                "mean none exists; confirm the policy threshold with the operator or "
                "a longer (destructive) burst.",
            },
            remediation=_REMEDIATION,
            verified=False,
        )
