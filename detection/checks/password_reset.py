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
import statistics
import uuid
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import CREDENTIAL_ATTACK_ENABLER, INFO_DISCLOSURE, RESET_LINK_POISONING
from ..engine import Finding, RiskClass, Severity
from ._login_probe import response_shape
from ._timing import interleaved, separated
from .base import SiteCheck
from .jwt_flaws import _decode_json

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
_REMEDIATION_TOKEN = (
    "Generate reset tokens from a cryptographically-secure RNG with at least 128 bits "
    "of entropy (a long, random, non-sequential value), give them a short expiry "
    "(minutes, not days) and single-use semantics, and never expose the token in the "
    "HTTP response — deliver it only via the out-of-band email."
)

#: Timing enumeration: samples per address and the clean-separation margin required
#: before we call a timing difference real. Conservative on purpose — timing is noisy,
#: and a false 'accounts are enumerable' on a customer's own app is worse than a miss.
_TIMING_SAMPLES = 4
_TIMING_MIN_DELTA_MS = 120.0

#: Reset-token extraction from a reflected reset link, and the entropy floor below
#: which a token is too short/predictable to resist guessing.
_RESET_TOKEN_RE = re.compile(
    r"(?:token|reset_token|reset-token|code|key|t)=([A-Za-z0-9._~+/\-]{4,})"
    r"|/reset(?:-password)?/([A-Za-z0-9._~+/\-]{6,})"
    r"|/(?:password/reset|recover)/([A-Za-z0-9._~+/\-]{6,})",
    re.IGNORECASE,
)
_MIN_TOKEN_LEN = 16
_TOKEN_SAMPLES = 4
#: A reset token taken from a URL path: one segment, and random-looking — a digit in
#: it, or long. Route words (/reset/confirm, /reset/password) are not tokens.
_PATH_TOKEN = re.compile(r"(?=[^/]*\d)[A-Za-z0-9._~+\-]{6,}|[A-Za-z0-9._~+\-]{16,}")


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


def _jwt_missing_exp(token: str) -> bool:
    """True when ``token`` is a JWT (three segments, a JSON header carrying ``alg``
    and JSON claims) that has no ``exp`` claim — i.e. a reset link that never expires."""
    parts = token.split(".")
    if len(parts) != 3:
        return False
    header = _decode_json(parts[0])
    claims = _decode_json(parts[1])
    if not isinstance(header, dict) or "alg" not in header or not isinstance(claims, dict):
        return False
    return "exp" not in claims


class PasswordResetAbuseCheck(SiteCheck):
    check_id = "password-reset-abuse"
    name = "Password-reset (forgot-password) flow abuse"
    cwe = "CWE-640"
    also_emits = (
        "password-reset-enumeration",
        "password-reset-host-header",
        "password-reset-rate-limit",
        "password-reset-timing",
        "password-reset-token-quality",
    )
    owasp = "A07:2021 Identification and Authentication Failures"
    severity = Severity.MEDIUM
    cvss = CREDENTIAL_ATTACK_ENABLER  # class-level default; per-finding cvss below
    risk_class = RiskClass.DESTRUCTIVE  # sends real reset requests → opt-in only
    observes_throttling = True  # its rate-limit finding is that a burst drew no 429

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        form = await find_reset_form(base_url, endpoints, prober)
        if form is None:
            return []
        host = urlsplit(base_url).hostname or "example.com"
        findings: list[Finding] = []
        findings += await self._test_enumeration(form, host, prober)
        findings += await self._test_timing(form, host, prober)
        findings += await self._test_host_header(form, prober)
        findings += await self._test_rate_limit(form, prober)
        findings += await self._test_token_quality(form, prober)
        return findings

    # ---------------------------------------------------------------- sub-test 1
    @staticmethod
    def _normalize(tx: HttpTransaction | None, email: str) -> tuple[int, str] | None:
        # Strip our own submitted address so its reflection can't fake a difference,
        # and mask the form's fresh anti-CSRF token (see response_shape).
        return response_shape(tx, strip=email)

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
                cvss=RESET_LINK_POISONING,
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

    # ---------------------------------------------------------------- sub-test 4
    async def _test_timing(
        self, form: ResetForm, host: str, prober: Prober
    ) -> list[Finding]:
        """User enumeration by response *timing*: an existing account often triggers
        extra work (send an email, hash a token) that a non-existent one skips. Flag
        only on a clean, non-overlapping separation across several samples — timing is
        noisy and a false positive here is worse than a miss.

        The two addresses are sampled in alternating, order-swapped pairs and the gap
        must show inside every pair (``_timing``): sampled one group after the other,
        latency that rose during the run separated them by order alone."""
        samples = await interleaved(
            lambda: self._sample_time(form, f"admin@{host}", prober),
            lambda: self._sample_time(form, None, prober), _TIMING_SAMPLES)
        if samples is None:
            return []
        existing, nonexistent = samples
        if not separated(existing, nonexistent, _TIMING_MIN_DELTA_MS):
            return []
        ex_med = statistics.median(existing)
        ne_med = statistics.median(nonexistent)
        delta = abs(ex_med - ne_med)
        existing_is_slower = ex_med >= ne_med
        return [
            Finding(
                check_id="password-reset-timing",
                title="Account enumeration via password-reset response timing",
                severity=Severity.MEDIUM,
                confidence=0.7,
                cwe=self.cwe,
                cvss=INFO_DISCLOSURE,
                target_url=form.action,
                param=form.email_field,
                location="timing",
                method=form.method,
                owasp=self.owasp,
                evidence={
                    "subtype": "timing",
                    "reset_form": form.action,
                    "existing_email_probed": f"admin@{host}",
                    "existing_median_ms": round(ex_med, 1),
                    "nonexistent_median_ms": round(ne_med, 1),
                    "delta_ms": round(delta, 1),
                    "samples_per_address": _TIMING_SAMPLES,
                    "sampling": "alternating pairs, order swapped each pair",
                    "detail": (
                        "The reset flow takes measurably "
                        f"{'longer' if existing_is_slower else 'less time'} for a common "
                        f"account (admin@{host}) than for random non-existent addresses "
                        f"(median gap {round(delta, 1)} ms, non-overlapping and in the "
                        f"same direction in each of {_TIMING_SAMPLES} alternating pairs), "
                        "so account validity appears to leak through the response time "
                        "even when the body is identical."
                    ),
                    "verification": "Re-measure with more samples from a clean network "
                    "position to rule out jitter, then confirm the gap tracks account "
                    "existence.",
                },
                remediation=_REMEDIATION_ENUM,
                # Inferred from timing: no single response shows it (Finding's rule).
                verified=False,
            )
        ]

    async def _sample_time(
        self, form: ResetForm, email: str | None, prober: Prober
    ) -> float | None:
        """One elapsed-time sample for ``email``, or a fresh throwaway address when it
        is None. None if the request could not be sent."""
        res = await prober.send(form.build_probe(email or _throwaway_email()))
        if not res.ok or res.transaction is None:
            return None
        return res.transaction.elapsed_ms

    # ---------------------------------------------------------------- sub-test 5
    async def _test_token_quality(self, form: ResetForm, prober: Prober) -> list[Finding]:
        """When the reset flow *reflects* the reset token in its response (some apps
        do, and every one that does is a finding waiting to happen), collect several
        and judge their quality: reused/sequential tokens are proven predictable,
        while short/low-entropy or never-expiring tokens are reported inferentially."""
        tokens: list[str] = []
        proof_tx: HttpTransaction | None = None
        for _ in range(_TOKEN_SAMPLES):
            res = await prober.send(form.build_probe(_throwaway_email()))
            if not res.ok or res.transaction is None:
                break
            found = self._extract_tokens(res.transaction, form.action)
            if found:
                tokens.extend(found)
                proof_tx = res.transaction
        if not tokens:
            return []
        verdict = self._judge_tokens(tokens)
        if verdict is None:
            return []
        issue, verified, detail = verdict
        severity = Severity.HIGH if verified else Severity.MEDIUM
        return [
            Finding(
                check_id="password-reset-token-quality",
                title="Weak or exposed password-reset token",
                severity=severity,
                confidence=0.8 if verified else 0.5,
                cwe=self.cwe,
                cvss=CREDENTIAL_ATTACK_ENABLER,
                target_url=form.action,
                param=form.email_field,
                location="body",
                method=form.method,
                owasp=self.owasp,
                evidence={
                    "subtype": "token-quality",
                    "issue": issue,
                    "reset_form": form.action,
                    "tokens_observed": len(tokens),
                    "sample_token_length": min(len(t) for t in tokens),
                    "detail": detail,
                    "note": (
                        "The reset token was exposed in the HTTP response body — it "
                        "should only travel out-of-band in the email."
                    ),
                    **(
                        {}
                        if verified
                        else {
                            "verification": "Collect more tokens out-of-band and confirm "
                            "the predictability/expiry before treating as exploitable."
                        }
                    ),
                },
                remediation=_REMEDIATION_TOKEN,
                transaction=proof_tx if verified else None,
                verified=verified,
            )
        ]

    @staticmethod
    def _extract_tokens(tx: HttpTransaction, form_action: str = "") -> list[str]:
        """Reset tokens the response shows. A candidate that is part of the form's own
        address is not a token: a reset form posting to ``/reset/password`` re-renders
        with that action, the ``/reset/…`` pattern read "password" as the token, and
        the same "token" on every response was reported as a reused one — a verified
        High on a page that shows no token at all (benchmark, 2026-11-28)."""
        haystack = (tx.text or "") + " " + " ".join(
            v for k, v in tx.response_headers.items() if k.lower() == "location"
        )
        own = urlsplit(form_action).path if form_action else ""
        out: list[str] = []
        for match in _RESET_TOKEN_RE.finditer(haystack):
            query_value, *path_values = match.groups()
            if query_value:
                token = query_value  # named outright: token=…, code=…
            else:
                # From a path (/reset/<x>): only a value shaped like a token, not a
                # route word — "confirm" in /reset/confirm?token=… is the route.
                token = next((g for g in path_values if g), "")
                if not _PATH_TOKEN.fullmatch(token):
                    continue
            if token and not (own and token in own):
                out.append(token)
        return out

    @staticmethod
    def _judge_tokens(tokens: list[str]) -> tuple[str, bool, str] | None:
        """The strongest weakness the collected tokens exhibit, or None if they look
        strong. ``(issue, verified, detail)`` — verified only when *proven* (a reused
        or sequential token), inferential for entropy/expiry judgements."""
        unique = list(dict.fromkeys(tokens))
        if len(unique) < len(tokens):  # the same token issued for independent requests
            return (
                "static",
                True,
                "The same reset token was issued for independent requests, so tokens "
                "are static/reused rather than unique — any leaked token stays valid.",
            )
        if len(tokens) >= 2 and all(t.isdigit() for t in tokens):
            nums = sorted(int(t) for t in tokens)
            if all(0 < b - a <= 1000 for a, b in zip(nums, nums[1:], strict=False)):
                return (
                    "sequential",
                    True,
                    "Reset tokens are numeric and increase in small, predictable steps, "
                    "so valid tokens for other users can simply be guessed.",
                )
        if any(_jwt_missing_exp(t) for t in tokens):
            return (
                "no-expiry",
                False,
                "The reset token is a JWT with no exp claim, so the reset link never "
                "expires and a single leaked link stays usable indefinitely.",
            )
        shortest = min(len(t) for t in tokens)
        charset = len(set("".join(tokens)))
        if shortest < _MIN_TOKEN_LEN or charset <= 16:
            return (
                "low-entropy",
                False,
                f"The reset token is short/low-entropy (min length {shortest}, "
                f"{charset} distinct characters observed), so it is feasible to "
                "brute-force within a short-lived window.",
            )
        return None

    @staticmethod
    def _is_throttled(tx: HttpTransaction) -> bool:
        if tx.status_code == 429 or any(h in tx.response_headers for h in _THROTTLE_HEADERS):
            return True
        return bool(_LOCKOUT_SIGNS.search(tx.text or ""))

    @staticmethod
    def _all_similar(responses: list[HttpTransaction]) -> bool:
        shapes = {response_shape(tx) for tx in responses}
        return len(shapes) == 1
