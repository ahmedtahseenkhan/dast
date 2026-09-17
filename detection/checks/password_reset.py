"""Site check: password-reset (forgot-password) abuse — CWE-640 / WSTG-ATHN-06.

DESTRUCTIVE — it submits real "forgot my password" requests. On a live target that
can dispatch a reset email to a real user (including the poisoned-link variant), so
it runs only under an explicit destructive opt-in.

The check first discovers a forgot-password form (an email field, *no* password
field, an action that mentions reset/forgot/recover), then runs up to three
independent, independently-reported sub-tests. Each carries its own false-positive
control and is emitted as a separate :class:`Finding` (distinct ``check_id`` suffix
plus a ``subtype`` in the evidence):

  1. **enumeration** — does the reset flow reveal which accounts exist? Reuses the
     three-way differential discipline of the login user-enumeration check: two
     random-nonexistent emails set a baseline, and we only flag when that baseline is
     stable *and* a common account (``admin@<host>``) diverges from it.
  2. **host-header** — does the app build the reset link from the request Host? We
     resubmit with ``Host``/``X-Forwarded-Host`` set to an attacker marker. Confirming
     a poisoned *link* needs the out-of-band email, so we only report — at low
     confidence, as a *potential* — when the request is accepted AND the attacker host
     is reflected back in the body. No reflection → no finding (avoid the FP).
  3. **rate-limit** — is the reset endpoint brute-forceable / spammable? We fire a
     small burst for one email and flag only when nothing throttles (no 429, no
     Retry-After, no lockout message) and the responses stay uniform.

All traffic goes through the scope-guarded :class:`Prober`; the check holds no engine
and no cookie jar. Non-existent probes use unique throwaway (uuid) addresses.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import AUTH_BYPASS, CREDENTIAL_ATTACK_ENABLER, INFO_DISCLOSURE
from ..engine import Finding, RiskClass, Severity
from .base import SiteCheck

_PASSWORD_FIELD = re.compile(r"""<input[^>]*type=['"]?password""", re.IGNORECASE)
_EMAIL_HINT = re.compile(r"e-?mail|user|login|account|ident", re.IGNORECASE)
_RESET_ACTION_HINT = re.compile(r"reset|forgot|recover|password|passwd", re.IGNORECASE)
_TEXTUAL_INPUT = {"text", "email", ""}

#: Common forgot-password locations, tried off the origin in addition to the root.
_RESET_PATHS = (
    "/forgot",
    "/forgot-password",
    "/password/reset",
    "/reset-password",
    "/account/recover",
)
_MAX_PAGES_SCANNED = 12

_ATTACKER_HOST = "evil-dast.invalid"
_RATE_LIMIT_BURST = 6
_THROTTLE_HEADERS = ("retry-after", "x-ratelimit-remaining", "ratelimit-remaining")
_LOCKOUT_SIGNS = re.compile(
    r"too many|locked|rate.?limit|throttl|try again (later|in)|slow down"
    r"|temporarily (blocked|disabled)|exceeded|captcha",
    re.IGNORECASE,
)

_REMEDIATION_ENUM = (
    "Return an identical, generic response for every password-reset request whether "
    "or not the account exists (status, body, and timing) — e.g. 'If an account "
    "exists for that address, a reset link has been sent.' Apply the same rule to "
    "login and registration so account validity is never observable."
)
_REMEDIATION_HOST = (
    "Never construct the reset link (or any absolute URL) from the request Host / "
    "X-Forwarded-Host header. Build it from a server-side configured canonical "
    "hostname, and validate the Host header against an allow-list, rejecting anything "
    "else with 400/421."
)
_REMEDIATION_RATE = (
    "Rate-limit password-reset requests per account and per source IP, add CAPTCHA or "
    "progressive delays after a few attempts, and return 429 with Retry-After when "
    "exceeded — otherwise the endpoint can be used to spam users and to brute-force "
    "reset tokens."
)


@dataclass(frozen=True)
class ResetForm:
    """A discovered forgot-password form, resolved against its page."""

    action: str
    method: str
    email_field: str
    defaults: dict[str, str] = field(default_factory=dict)

    def build_probe(self, email: str, headers: dict[str, str] | None = None) -> ProbeRequest:
        data = {**self.defaults, self.email_field: email}
        method = self.method if self.method in {"POST", "PUT"} else "POST"
        return ProbeRequest(method, self.action, data=data, headers=headers or {})


def _pick_email_field(form) -> str | None:  # type: ignore[no-untyped-def]
    """Pick the address field of a reset form: a type=email input first, else a
    textual input whose name looks like an identity/email field."""
    candidates = [
        el
        for el in form.find_all("input")
        if el.get("name") and (el.get("type") or "text").lower() in _TEXTUAL_INPUT
    ]
    if not candidates:
        return None
    for el in candidates:  # a real email input is the strongest signal
        if (el.get("type") or "").lower() == "email":
            return el.get("name")
    for el in candidates:
        if _EMAIL_HINT.search(el.get("name")):
            return el.get("name")
    return None


def parse_reset_form(page_url: str, html: str) -> ResetForm | None:
    """First form on the page that looks like a forgot-password form: has an email
    field, has NO password field, and whose action mentions reset/forgot/recover."""
    soup = BeautifulSoup(html or "", "html.parser")
    for form in soup.find_all("form"):
        if form.find("input", attrs={"type": "password"}) is not None:
            continue  # a password field means this is a login/change form, not reset
        email_field = _pick_email_field(form)
        if email_field is None:
            continue
        action = urljoin(page_url, form.get("action") or page_url)
        # The action (or the page it lives on) must look reset-related to avoid
        # mistaking a newsletter/contact email box for a reset form.
        if not (_RESET_ACTION_HINT.search(action) or _RESET_ACTION_HINT.search(page_url)):
            continue
        defaults: dict[str, str] = {}
        for el in form.find_all(["input", "select", "textarea"]):
            name = el.get("name")
            if not name:
                continue
            kind = (el.get("type") or "").lower()
            if kind in {"checkbox", "radio"} and not el.has_attr("checked"):
                continue
            defaults[name] = el.get("value") or ""
        method = (form.get("method") or "post").upper()
        return ResetForm(action, method, email_field, defaults)
    return None


async def find_reset_form(
    base_url: str, endpoints: list[str], prober: Prober
) -> ResetForm | None:
    """GET the root, the common reset paths, and the discovered endpoints (bounded),
    returning the first forgot-password form found."""
    candidates = [base_url, *(urljoin(base_url, p) for p in _RESET_PATHS), *endpoints]
    seen: list[str] = []
    for url in candidates:
        canon = canonical_endpoint(url)
        if canon in seen:
            continue
        seen.append(canon)
        if len(seen) > _MAX_PAGES_SCANNED:
            break
        result = await prober.send(ProbeRequest("GET", url))
        if not result.ok or result.transaction is None:
            continue
        form = parse_reset_form(url, result.transaction.text)
        if form is not None:
            return form
    return None


def _throwaway_email() -> str:
    return f"dast-nouser-{uuid.uuid4().hex}@example.invalid"


class PasswordResetAbuseCheck(SiteCheck):
    check_id = "password-reset-abuse"
    name = "Password-reset (forgot-password) flow abuse"
    cwe = "CWE-640"
    owasp = "A07:2021 Identification and Authentication Failures"
    severity = Severity.MEDIUM
    cvss = CREDENTIAL_ATTACK_ENABLER  # class-level default; per-finding cvss below
    risk_class = RiskClass.DESTRUCTIVE  # sends real reset requests → opt-in only

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        form = await find_reset_form(base_url, endpoints, prober)
        if form is None:
            return []
        host = urlsplit(base_url).hostname or "example.com"
        findings: list[Finding] = []
        findings += await self._test_enumeration(form, host, prober)
        findings += await self._test_host_header(form, prober)
        findings += await self._test_rate_limit(form, prober)
        return findings

    # ---------------------------------------------------------------- sub-test 1
    @staticmethod
    def _normalize(tx: HttpTransaction | None, email: str) -> tuple[int, str] | None:
        if tx is None:
            return None
        body = tx.text or ""
        # Strip our own submitted address so its reflection can't fake a difference.
        body = re.sub(re.escape(email), "", body, flags=re.IGNORECASE)
        body = re.sub(r"\s+", " ", body).strip().lower()
        return (tx.status_code, body)

    async def _observe(
        self, form: ResetForm, email: str, prober: Prober
    ) -> tuple[int, str] | None:
        res = await prober.send(form.build_probe(email))
        return self._normalize(res.transaction if res.ok else None, email)

    async def _test_enumeration(
        self, form: ResetForm, host: str, prober: Prober
    ) -> list[Finding]:
        """Three-way differential: two random-nonexistent addresses set a baseline; a
        common account is only flagged if that baseline is stable and it diverges."""
        base_a = await self._observe(form, _throwaway_email(), prober)
        base_b = await self._observe(form, _throwaway_email(), prober)
        if base_a is None or base_b is None or base_a != base_b:
            return []  # no usable transactions, or a noisy endpoint → don't risk an FP
        baseline = base_a
        candidate = f"admin@{host}"
        observed = await self._observe(form, candidate, prober)
        if observed is None or observed == baseline:
            return []
        how = (
            f"HTTP {observed[0]} vs {baseline[0]}"
            if observed[0] != baseline[0]
            else "response body differs"
        )
        return [
            Finding(
                check_id="password-reset-enumeration",
                title="Account enumeration via password-reset response",
                severity=Severity.MEDIUM,
                confidence=0.8,
                cwe=self.cwe,
                cvss=INFO_DISCLOSURE,
                target_url=form.action,
                param=form.email_field,
                location="body",
                method=form.method,
                owasp=self.owasp,
                evidence={
                    "subtype": "enumeration",
                    "reset_form": form.action,
                    "email_field": form.email_field,
                    "existing_email_probed": candidate,
                    "discrepancy": how,
                    "detail": (
                        "The password-reset flow responds differently for a common "
                        f"account ({candidate!r}) than for random non-existent "
                        "addresses, so account validity is observable through it."
                    ),
                },
                remediation=_REMEDIATION_ENUM,
                verified=True,
            )
        ]

    # ---------------------------------------------------------------- sub-test 2
    async def _test_host_header(self, form: ResetForm, prober: Prober) -> list[Finding]:
        """Submit the reset with a forged Host/X-Forwarded-Host. Report ONLY as a
        potential — low confidence — when the request is accepted AND the attacker
        host is reflected in the body; a poisoned *link* can only be confirmed via
        the out-of-band reset email."""
        email = _throwaway_email()
        res = await prober.send(
            form.build_probe(
                email,
                headers={"Host": _ATTACKER_HOST, "X-Forwarded-Host": _ATTACKER_HOST},
            )
        )
        if not res.ok or res.transaction is None:
            return []
        tx = res.transaction
        accepted = tx.status_code < 400  # 2xx / 3xx — not rejected
        reflected = _ATTACKER_HOST in (tx.text or "")
        if not (accepted and reflected):
            return []  # no reflection → cannot substantiate → stay silent
        return [
            Finding(
                check_id="password-reset-host-header",
                title="Potential password-reset link poisoning via Host header",
                severity=Severity.MEDIUM,
                confidence=0.4,
                cwe=self.cwe,
                cvss=AUTH_BYPASS,
                target_url=form.action,
                param="Host",
                location="header",
                method=form.method,
                owasp=self.owasp,
                evidence={
                    "subtype": "host-header",
                    "reset_form": form.action,
                    "attacker_host": _ATTACKER_HOST,
                    "request_accepted": accepted,
                    "attacker_host_reflected": reflected,
                    "status_code": tx.status_code,
                    "detail": (
                        "The reset request was accepted with a forged Host/"
                        f"X-Forwarded-Host of {_ATTACKER_HOST!r}, which was reflected "
                        "in the response. If the reset email's link is built from the "
                        "Host header, the token would be sent to the attacker's host."
                    ),
                    "confirmation": (
                        "Full confirmation requires inspecting the reset email "
                        "(delivered out-of-band over SMTP) to verify the link points "
                        "at the attacker host — reported here as a potential only."
                    ),
                    "verification": "Trigger a reset for a mailbox you control with the "
                    "forged Host and confirm the emailed link carries the attacker host.",
                },
                remediation=_REMEDIATION_HOST,
                verified=False,
            )
        ]

    # ---------------------------------------------------------------- sub-test 3
    async def _test_rate_limit(self, form: ResetForm, prober: Prober) -> list[Finding]:
        """Fire a small burst for one address. Flag only when nothing throttles and
        every response is essentially identical."""
        email = _throwaway_email()
        responses: list[HttpTransaction] = []
        for _ in range(_RATE_LIMIT_BURST):
            res = await prober.send(form.build_probe(email))
            if not res.ok or res.transaction is None:
                return []  # transport trouble → inconclusive
            tx = res.transaction
            if self._is_throttled(tx):
                return []  # a 429 / Retry-After / lockout kicked in → control present
            responses.append(tx)
        if not self._all_similar(responses):
            return []  # responses vary → cannot conclude the control is missing
        return [
            Finding(
                check_id="password-reset-rate-limit",
                title="No rate limiting on password-reset requests",
                severity=Severity.MEDIUM,
                confidence=0.6,
                cwe=self.cwe,
                cvss=CREDENTIAL_ATTACK_ENABLER,
                target_url=form.action,
                param=form.email_field,
                location="body",
                method=form.method,
                owasp=self.owasp,
                evidence={
                    "subtype": "rate-limit",
                    "reset_form": form.action,
                    "requests_sent": len(responses),
                    "throttled": False,
                    "detail": (
                        f"{len(responses)} rapid reset requests for one address all "
                        "returned the same response with no 429, Retry-After, or "
                        "lockout — the endpoint can be used to spam users and to "
                        "brute-force reset tokens unimpeded."
                    ),
                    "verification": f"No throttle within {len(responses)} requests is "
                    "inferred to mean none exists; confirm the limit with the operator "
                    "or a longer burst.",
                },
                remediation=_REMEDIATION_RATE,
                verified=False,
            )
        ]

    @staticmethod
    def _is_throttled(tx: HttpTransaction) -> bool:
        if tx.status_code == 429 or any(h in tx.response_headers for h in _THROTTLE_HEADERS):
            return True
        return bool(_LOCKOUT_SIGNS.search(tx.text or ""))

    @staticmethod
    def _all_similar(responses: list[HttpTransaction]) -> bool:
        shapes = {
            (tx.status_code, re.sub(r"\s+", " ", (tx.text or "")).strip().lower())
            for tx in responses
        }
        return len(shapes) == 1
