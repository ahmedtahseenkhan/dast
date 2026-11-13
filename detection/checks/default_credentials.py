"""Site check: default / weak credentials on a login form (CWE-1392).

DESTRUCTIVE — it actually attempts to log in, so it is OFF by default and only runs
when a scan explicitly opts into destructive checks (audit-logged). A successful
default-credential login is one of the highest-impact findings a scanner can make
(direct account/admin takeover), which is exactly why it must be deliberate.

Low false-positive success detection. We first submit a random wrong credential to
learn the *failed-login* shape, then try each default pair and treat it as a success
only when the response clearly leaves the login form behind in a way the failed
attempt did not:

  * the failed attempt still shows a password field but the default pair's response
    does not (we're past the login form), or
  * (when the app doesn't re-render the form on failure) the default pair redirects
    or the body gains a logged-in marker the failed baseline lacked.

We stop at the first working pair — no hammering.
"""

from __future__ import annotations

import re

from scanner.transport import HttpTransaction, Prober

from ..cvss import AUTH_BYPASS
from ..engine import Finding, RiskClass, Severity
from ._login_probe import (
    LoginForm,
    find_login_form,
    is_lockout_or_throttle,
    is_refusal_response,
    response_shows_login_form,
    submit,
)
from .base import SiteCheck

# A deliberately-absent account, to characterise the "login failed" response.
_FAIL_USER = "dast_nouser_7c1e9a"
_FAIL_PASS = "dast-wrong-Pw-7c1e9a"

# Common vendor/tutorial defaults. Kept focused — a hit is severe, a miss is cheap.
_DEFAULT_PAIRS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "admin123"),
    ("admin", "123456"),
    ("admin", "changeme"),
    ("administrator", "administrator"),
    ("administrator", "password"),
    ("root", "root"),
    ("root", "toor"),
    ("test", "test"),
    ("user", "user"),
    ("guest", "guest"),
)

_LOGGED_IN_MARKER = re.compile(r"log\s?out|sign\s?out|dashboard|welcome|my account", re.IGNORECASE)
_REDIRECT = {301, 302, 303, 307, 308}

_REMEDIATION = (
    "Remove or force a reset of default/seeded accounts before exposure. Require "
    "strong, unique passwords, and rate-limit and monitor authentication."
)


class DefaultCredentialsCheck(SiteCheck):
    check_id = "default-credentials"
    name = "Default or weak credentials accepted"
    cwe = "CWE-1392"
    owasp = "A07:2021 Identification and Authentication Failures"
    severity = Severity.CRITICAL
    cvss = AUTH_BYPASS
    risk_class = RiskClass.DESTRUCTIVE  # attempts real logins → opt-in only
    observes_throttling = True  # a throttle means stop sending logins, not resend one

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        form = await find_login_form(base_url, endpoints, prober)
        if form is None:
            return []
        baseline = await submit(form, _FAIL_USER, _FAIL_PASS, prober)
        # Reject the baseline only on a real refusal (a 429/WAF). A throttle *phrase*
        # inlined in the login page's own markup is not a refusal — rejecting on it
        # would make the whole check stand down against a page that merely mentions
        # "try again later", and never test for default credentials at all.
        if baseline is None or is_refusal_response(baseline):
            return []  # can't establish a clean "failed login" baseline
        for username, password in _DEFAULT_PAIRS:
            tx = await submit(form, username, password, prober)
            if is_lockout_or_throttle(tx, baseline):
                # The target is now locking or throttling us. Stop: more attempts risk
                # locking the account, and this response is not a login signal.
                break
            if self._looks_logged_in(tx, baseline):
                return [self._finding(form, username, password, baseline, tx)]
        return []

    def _looks_logged_in(
        self, tx: HttpTransaction | None, baseline: HttpTransaction
    ) -> bool:
        if tx is None or is_lockout_or_throttle(tx, baseline) or response_shows_login_form(tx):
            return False  # still being shown the login form → not authenticated
        # Strongest signal: the failed attempt re-showed the form, this one didn't.
        if response_shows_login_form(baseline):
            return True
        # The app didn't re-render the form on failure either — require a positive
        # logged-in signal that the failed baseline did not also produce.
        if tx.status_code in _REDIRECT and baseline.status_code not in _REDIRECT:
            return True
        return bool(_LOGGED_IN_MARKER.search(tx.text or "")) and not _LOGGED_IN_MARKER.search(
            baseline.text or ""
        )

    def _finding(
        self, form: LoginForm, username: str, password: str,
        baseline: HttpTransaction, tx: HttpTransaction,
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title="Default or weak credentials accepted",
            severity=self.severity,
            confidence=0.8,
            cwe=self.cwe,
            target_url=form.action,
            param=form.username_field,
            location="body",
            method=form.method,
            owasp=self.owasp,
            evidence={
                "login_form": form.action,
                "username": username,
                "password": password,
                "logged_in_status": tx.status_code,
                "failed_login_status": baseline.status_code,
                "detail": (
                    f"Logging in with the default pair {username!r}/{password!r} produced a "
                    "response consistent with an authenticated session, unlike a "
                    "deliberately-wrong credential."
                ),
            },
            remediation=_REMEDIATION,
            verified=True,
        )
