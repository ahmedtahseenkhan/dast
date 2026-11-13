"""Site check: username enumeration via observable login-response discrepancy.

Many login (and password-reset) endpoints respond differently for a *known* vs an
*unknown* username — "incorrect password" vs "no such user" — letting an attacker
harvest valid accounts before brute-forcing them. (CWE-204.)

Low false-positive by construction — a three-way differential:

  1. Two attempts with **distinct random non-existent** usernames establish a
     baseline. If those two responses differ from each other, the endpoint is noisy
     (its output varies by input for reasons unrelated to account existence), so we
     **bail** rather than risk a false positive.
  2. Only when the baseline is stable do we compare a **candidate common** username
     (admin, administrator, …). If any candidate's response diverges from the stable
     baseline, the app is disclosing that the account exists → finding.

All attempts use a deliberately wrong password, so we never actually authenticate
and never trip anything a normal failed login wouldn't. Attempts are capped to keep
well clear of lockout thresholds. Runs once per host.
"""

from __future__ import annotations

import re

from scanner.transport import HttpTransaction, Prober

from ..cvss import INFO_DISCLOSURE
from ..engine import Finding, Severity
from ._login_probe import LoginForm, find_login_form, is_lockout_or_throttle, submit
from .base import SiteCheck

#: Sentinel returned by an observation when the target locked/throttled/blocked us.
_THROTTLED: tuple[int, str] = (-1, "__throttled__")

_WRONG_PASSWORD = "dast-wrong-Pw-90d1f7c2"  # never a real password
_BASELINE_USERS = ("dast_nouser_a1b2c3d4", "dast_nouser_e5f6a7b8")  # definitely absent
_CANDIDATE_USERS = ("admin", "administrator", "test", "root", "user")

_REMEDIATION = (
    "Return an identical response (status, body, and timing) for failed logins "
    "whether or not the account exists — e.g. a single generic 'invalid username or "
    "password' message. Apply the same rule to password-reset and registration "
    "flows, which leak the same information."
)


class UserEnumerationCheck(SiteCheck):
    check_id = "user-enumeration"
    name = "Username enumeration (observable login discrepancy)"
    cwe = "CWE-204"
    owasp = "A07:2021 Identification and Authentication Failures"
    severity = Severity.MEDIUM
    cvss = INFO_DISCLOSURE
    observes_throttling = True  # a throttle means stop sending logins, not resend one
    # Sends failed-login attempts — intrusive, but bounded and non-destructive.

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        form = await find_login_form(base_url, endpoints, prober)
        if form is None:
            return []
        return await self._probe_enumeration(form, prober)

    async def _attempt(
        self, form: LoginForm, username: str, prober: Prober
    ) -> HttpTransaction | None:
        return await submit(form, username, _WRONG_PASSWORD, prober)

    @staticmethod
    def _normalize(tx: HttpTransaction | None, username: str) -> tuple[int, str] | None:
        if tx is None:
            return None
        body = tx.text or ""
        # Strip our own submitted username so its reflection can't fake a difference.
        # Whole-word only: a bare ``replace`` would corrupt substrings (removing
        # "user" would turn "username" into "name" and cause a false positive).
        body = re.sub(rf"\b{re.escape(username)}\b", "", body)
        body = re.sub(r"\s+", " ", body).strip().lower()
        return (tx.status_code, body)

    async def _probe_enumeration(self, form: LoginForm, prober: Prober) -> list[Finding]:
        # The first real response is the throttle baseline: a throttle *phrase* already
        # in it is the login page's furniture, not a limiter, and must not read as
        # "throttled" (which would abort before a real enumeration could be seen).
        first: list[HttpTransaction] = []

        async def observe(username: str) -> tuple[int, str] | None:
            tx = await self._attempt(form, username, prober)
            if tx is not None and not first:
                first.append(tx)
            if is_lockout_or_throttle(tx, first[0] if first else None):
                # A lockout/throttle/block answers everyone the same way and says
                # nothing about which accounts exist. Signal "stop" with a sentinel.
                return _THROTTLED
            return self._normalize(tx, username)

        base_a = await observe(_BASELINE_USERS[0])
        base_b = await observe(_BASELINE_USERS[1])
        if base_a is _THROTTLED or base_b is _THROTTLED:
            return []
        if base_a is None or base_b is None or base_a != base_b:
            # No usable transactions, or the endpoint is noisy → don't risk a FP.
            return []
        baseline = base_a
        for candidate in _CANDIDATE_USERS:
            observed = await observe(candidate)
            if observed is _THROTTLED:
                # The target started pushing back mid-series; a later candidate's
                # different response would be the throttle, not account existence.
                break
            if observed is not None and observed != baseline:
                return [self._finding(form, candidate, baseline, observed)]
        return []

    def _finding(
        self, form: LoginForm, username: str, baseline: tuple[int, str], observed: tuple[int, str]
    ) -> Finding:
        how = (
            f"HTTP {observed[0]} vs {baseline[0]}"
            if observed[0] != baseline[0]
            else "response body differs"
        )
        return Finding(
            check_id=self.check_id,
            title="Username enumeration via login response",
            severity=self.severity,
            confidence=0.85,
            cwe=self.cwe,
            target_url=form.action,
            param=form.username_field,
            location="body",
            method=form.method,
            owasp=self.owasp,
            evidence={
                "login_form": form.action,
                "username_field": form.username_field,
                "existing_username_probed": username,
                "discrepancy": how,
                "detail": (
                    "The login endpoint responds differently for an existing account "
                    f"({username!r}) than for non-existent accounts, with a wrong "
                    "password in every case — so account validity is observable."
                ),
            },
            remediation=_REMEDIATION,
            verified=True,
        )
