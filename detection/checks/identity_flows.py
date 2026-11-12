"""Site checks for weak identity flows — registration and password policy.

Two DESTRUCTIVE site checks that probe a host's *self-service registration* flow:

  * :class:`RegistrationWeaknessCheck` (CWE-521/CWE-620) — proves that the sign-up
    form accepts an obviously weak password, i.e. there is no meaningful password
    policy at the point where accounts are created.
  * :class:`PasswordPolicyCheck` (CWE-521) — walks a ladder of progressively weaker
    passwords and reports the *weakest* one that was accepted, quantifying how weak
    the policy really is.

Both are DESTRUCTIVE: proving the point means actually creating an account (with a
throwaway, uniquely-tagged username/email so we never collide with a real user).
They are therefore OFF unless a scan explicitly opts into destructive checks.

Success detection is deliberately conservative — a false "weak password policy" on a
customer's own app is worse than a miss. A submission counts as *accepted* only when
the application answers with a positive signal the sign-up page did not already
carry (a "welcome / verify your email / account created" marker), or redirects away
from the form and not to an error, AND shows no validation or password-strength error.
Any re-render of the form, any error text, any 4xx/5xx, the host's catch-all page, or
an answer from a rate limiter, CDN or WAF is a rejection and never flagged. "The form
is gone" is not success: an SPA shell, a CAPTCHA step or a JSON envelope has no
password field either.

Everything goes through the scope-guarded :class:`Prober`; this module contains no
HTTP code and imports no engine, so the intelligence layer stays network-free.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

from bs4 import BeautifulSoup

from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import CREDENTIAL_ATTACK_ENABLER
from ..engine import Finding, RiskClass, Severity
from ..responder import catch_all_page, is_application, same_page
from ._login_probe import _PASSWORD_FIELD
from .base import SiteCheck

# Common self-service registration paths, tried before falling back to the crawl.
_COMMON_REGISTRATION_PATHS = (
    "/register",
    "/signup",
    "/sign-up",
    "/users/new",
    "/account/create",
)
_MAX_PAGES_SCANNED = 8

_EMAIL_HINT = re.compile(r"e-?mail", re.IGNORECASE)
_USERNAME_HINT = re.compile(r"user|login|name|account|ident", re.IGNORECASE)
_TEXTUAL_INPUT = {"text", "email", "", "tel"}
_REGISTRATION_PATH = re.compile(
    r"regist|sign[-_]?up|users?/new|account/(?:create|new|register)", re.IGNORECASE
)

_REDIRECT = {301, 302, 303, 307, 308}
#: A redirect target that is a rejection, whatever path it names.
_REDIRECT_ERROR = re.compile(r"error|fail|invalid|weak|denied|reject|captcha", re.IGNORECASE)

# A clear "you're registered now" signal.
_SUCCESS_MARKER = re.compile(
    r"welcome\b|verify your (?:email|account)|account (?:created|registered)"
    r"|registration (?:complete|successful|received)|thanks? for (?:signing up|registering)"
    r"|check your (?:email|inbox)|confirmation (?:email|link)|please confirm",
    re.IGNORECASE,
)
# A password-strength / policy rejection — presence means the weak password was NOT
# accepted, so we must stay silent.
_WEAK_PASSWORD_ERROR = re.compile(
    r"password.{0,60}?(?:too (?:weak|short|common|simple)|strength|must (?:be|contain|include)"
    r"|at least \d|not (?:strong|secure|allowed)|insecure|common)"
    r"|(?:weak|insecure|common|short) password|choose a stronger|stronger password",
    re.IGNORECASE,
)
# Any other rejection/validation signal — conservative: if we see it, we do not flag.
_GENERIC_ERROR = re.compile(
    r"\berror\b|invalid|is required|already (?:taken|registered|exists|in use)"
    r"|try again|not (?:valid|allowed|permitted)|failed",
    re.IGNORECASE,
)

# Ladder of increasingly weak passwords for the policy check: strongest first so the
# last one still accepted is, by construction, the weakest accepted.
_PASSWORD_LADDER = ("Password1!", "password", "123456")
# The single weak password used by the registration-weakness check.
_WEAK_PASSWORD = "password123"


@dataclass(frozen=True)
class RegistrationForm:
    """A discovered self-service registration form, resolved against its page."""

    action: str
    method: str
    password_field: str
    username_field: str | None = None
    email_field: str | None = None
    confirm_password_field: str | None = None
    defaults: dict[str, str] = field(default_factory=dict)
    #: Where the form was found, and that page's text: a success marker the page
    #: always carried ("Welcome to Acme") says nothing about the submission.
    page_url: str = field(default="", compare=False)
    page_text: str = field(default="", repr=False, compare=False)

    def build_probe(self, username: str, email: str, password: str) -> ProbeRequest:
        data = dict(self.defaults)
        if self.username_field:
            data[self.username_field] = username
        if self.email_field:
            data[self.email_field] = email
        data[self.password_field] = password
        if self.confirm_password_field:
            data[self.confirm_password_field] = password
        method = self.method if self.method in {"POST", "PUT"} else "POST"
        return ProbeRequest(method, self.action, data=data)


def _throwaway_identity() -> tuple[str, str]:
    """A unique, obviously-synthetic username/email so attempts never collide and are
    easy to spot (and clean up) in the target's user table."""
    tag = uuid4().hex[:8]
    return f"dastreg{tag}", f"dastreg{tag}@dast.invalid"


def _pick_identity_fields(
    form, password_names: set[str]  # type: ignore[no-untyped-def]
) -> tuple[str | None, str | None]:
    """Return ``(email_field, username_field)`` from a form, skipping password fields."""
    email_field: str | None = None
    username_field: str | None = None
    for el in form.find_all("input"):
        name = el.get("name")
        if not name or name in password_names:
            continue
        kind = (el.get("type") or "text").lower()
        if kind not in _TEXTUAL_INPUT:
            continue
        if kind == "email" or _EMAIL_HINT.search(name):
            email_field = email_field or name
            continue
        if _USERNAME_HINT.search(name):
            username_field = username_field or name
    return email_field, username_field


def parse_registration_form(
    page_url: str, html: str, *, strict: bool
) -> RegistrationForm | None:
    """Return the first plausible registration form on the page, or None.

    A registration form needs a password field and at least one identity field
    (email or username). When ``strict`` (the page's URL does not itself look like a
    registration page) we additionally require **two** password fields — a
    password + confirm-password pair — which strongly distinguishes a sign-up form
    from a login form and keeps us from mistaking one for the other.
    """
    soup = BeautifulSoup(html or "", "html.parser")
    for form in soup.find_all("form"):
        pw_fields = [
            el for el in form.find_all("input", attrs={"type": "password"}) if el.get("name")
        ]
        if not pw_fields:
            continue
        password_field = pw_fields[0].get("name")
        confirm_field = pw_fields[1].get("name") if len(pw_fields) > 1 else None
        two_passwords = confirm_field is not None
        email_field, username_field = _pick_identity_fields(
            form, {el.get("name") for el in pw_fields}
        )
        if email_field is None and username_field is None:
            continue
        if strict and not two_passwords:
            continue  # login-shaped; don't guess it's a registration form
        defaults: dict[str, str] = {}
        for el in form.find_all(["input", "select", "textarea"]):
            name = el.get("name")
            if not name:
                continue
            kind = (el.get("type") or "").lower()
            if kind in {"checkbox", "radio"} and not el.has_attr("checked"):
                continue
            if kind == "password":
                continue  # we fill these ourselves
            defaults[name] = el.get("value") or ""
        action = urljoin(page_url, form.get("action") or page_url)
        method = (form.get("method") or "post").upper()
        return RegistrationForm(
            action=action,
            method=method,
            password_field=password_field,
            username_field=username_field,
            email_field=email_field,
            confirm_password_field=confirm_field,
            defaults=defaults,
        )
    return None


def _registration_candidate_urls(base_url: str, endpoints: list[str]) -> list[str]:
    """Well-known registration paths first (highest signal), then root, then crawl."""
    urls = [urljoin(base_url, path) for path in _COMMON_REGISTRATION_PATHS]
    urls.append(base_url)
    urls.extend(endpoints)
    return urls


async def _find_registration_form(
    base_url: str, endpoints: list[str], prober: Prober
) -> RegistrationForm | None:
    """GET a bounded set of pages and return the first registration form found.

    Shared by both checks so discovery logic lives in exactly one place.
    """
    seen: list[str] = []
    for url in _registration_candidate_urls(base_url, endpoints):
        canon = canonical_endpoint(url)
        if canon in seen:
            continue
        seen.append(canon)
        if len(seen) > _MAX_PAGES_SCANNED:
            break
        result = await prober.send(ProbeRequest("GET", url))
        if not result.ok or result.transaction is None:
            continue
        strict = _REGISTRATION_PATH.search(url) is None
        form = parse_registration_form(url, result.transaction.text, strict=strict)
        if form is not None:
            return replace(form, page_url=url, page_text=result.transaction.text or "")
    return None


async def _submit_registration(
    form: RegistrationForm, password: str, prober: Prober
) -> tuple[HttpTransaction | None, str, str]:
    """Submit the form once with a fresh throwaway identity and the given password.

    Returns the transaction plus the username/email used (for the evidence trail)."""
    username, email = _throwaway_identity()
    result = await prober.send(form.build_probe(username, email, password))
    return (result.transaction if result.ok else None), username, email


def _path(url: str) -> str:
    return (urlsplit(url).path or "/").rstrip("/") or "/"


def _redirect_leaves_form(tx: HttpTransaction, form: RegistrationForm) -> bool:
    """A redirect counts as "registered" only when it goes somewhere other than the
    form, and not to an error: ``/register?error=weak`` is the form saying no."""
    location = next((v for k, v in tx.response_headers.items() if k.lower() == "location"),
                    "")
    if not location:
        return False
    target = urljoin(form.action, location)
    if _REDIRECT_ERROR.search(target):
        return False
    back_to_form = {_path(form.action)} | ({_path(form.page_url)} if form.page_url else set())
    return _path(target) not in back_to_form


def _new_success_marker(body: str, page_text: str) -> bool:
    """A success phrase in the response that the sign-up page did not already show."""
    before = {m.group(0).lower() for m in _SUCCESS_MARKER.finditer(page_text or "")}
    return any(m.group(0).lower() not in before for m in _SUCCESS_MARKER.finditer(body))


def _looks_registered(
    tx: HttpTransaction | None,
    form: RegistrationForm,
    catch_all: HttpTransaction | None = None,
) -> bool:
    """Conservative "the account was created" judgement.

    True only when the application itself answered, shows no validation or
    password-strength error, and either redirected away from the form (not to an
    error) or shows a success phrase the sign-up page did not already carry. A
    re-rendered form, error text, a 4xx/5xx, the host's catch-all page (``catch_all``)
    or a rate limiter's/CDN's/WAF's page is a rejection → False.
    """
    if tx is None or not is_application(tx):
        return False
    body = tx.text or ""
    if _PASSWORD_FIELD.search(body):
        return False  # the form was re-shown → the submission was rejected
    if tx.status_code >= 400:
        return False
    if _WEAK_PASSWORD_ERROR.search(body) or _GENERIC_ERROR.search(body):
        return False
    if tx.status_code in _REDIRECT:
        return _redirect_leaves_form(tx, form)
    if catch_all is not None and same_page(tx, catch_all):
        return False  # the page this host gives every path
    return _new_success_marker(body, form.page_text)


_REG_REMEDIATION = (
    "Enforce a password policy at registration: a minimum length (>= 12 recommended), "
    "and reject known-breached and trivially weak passwords (a blocklist / zxcvbn-style "
    "strength estimator). Verify ownership of the email/account and rate-limit sign-ups. "
    "Return a clear strength error and re-render the form on rejection."
)


class RegistrationWeaknessCheck(SiteCheck):
    check_id = "registration-weaknesses"
    name = "Weak password accepted at registration"
    cwe = "CWE-521"
    owasp = "A07:2021 Identification and Authentication Failures"
    severity = Severity.MEDIUM
    cvss = CREDENTIAL_ATTACK_ENABLER
    risk_class = RiskClass.DESTRUCTIVE  # creates an account → opt-in only

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        form = await _find_registration_form(base_url, endpoints, prober)
        if form is None:
            return []
        catch_all = await catch_all_page(form.action, prober)
        tx, username, email = await _submit_registration(form, _WEAK_PASSWORD, prober)
        if not _looks_registered(tx, form, catch_all):
            return []
        return [self._finding(form, username, email, tx)]

    def _finding(
        self, form: RegistrationForm, username: str, email: str, tx: HttpTransaction | None
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title="Registration accepts a weak password",
            severity=self.severity,
            confidence=0.6,
            cwe=self.cwe,
            target_url=form.action,
            param=form.password_field,
            location="body",
            method=form.method,
            owasp=self.owasp,
            evidence={
                "registration_form": form.action,
                "password_field": form.password_field,
                "weak_password_accepted": _WEAK_PASSWORD,
                "throwaway_username": username,
                "throwaway_email": email,
                "detail": (
                    f"Registering with the weak password {_WEAK_PASSWORD!r} produced a "
                    "response consistent with a successful sign-up (no strength error, "
                    "and a success message or a redirect away from the form) — so there "
                    "is no effective password policy at account creation."
                ),
                "note": (
                    "Heuristic (confidence 0.6): success is inferred from the response, "
                    "not confirmed by logging in. A throwaway account "
                    f"({username}/{email}) was likely created and may need cleanup."
                ),
                "verification": f"Log in as {username} with the weak password and "
                "confirm the account exists and authenticates.",
            },
            remediation=_REG_REMEDIATION,
            verified=False,
            transaction=tx,
            cvss=self.cvss,
        )


class PasswordPolicyCheck(SiteCheck):
    check_id = "weak-password-policy"
    name = "Weak password policy at registration"
    cwe = "CWE-521"
    owasp = "A07:2021 Identification and Authentication Failures"
    severity = Severity.MEDIUM
    cvss = CREDENTIAL_ATTACK_ENABLER
    risk_class = RiskClass.DESTRUCTIVE  # creates accounts → opt-in only

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        form = await _find_registration_form(base_url, endpoints, prober)
        if form is None:
            return []
        catch_all = await catch_all_page(form.action, prober)
        weakest: str | None = None
        accepted: list[str] = []
        proof_tx: HttpTransaction | None = None
        proof_id: tuple[str, str] | None = None
        # Strongest → weakest: the last one accepted is the weakest accepted.
        for password in _PASSWORD_LADDER:
            tx, username, email = await _submit_registration(form, password, prober)
            if _looks_registered(tx, form, catch_all):
                weakest = password
                accepted.append(password)
                proof_tx = tx
                proof_id = (username, email)
        if weakest is None or proof_id is None:
            return []
        return [self._finding(form, weakest, accepted, proof_id, proof_tx)]

    def _finding(
        self,
        form: RegistrationForm,
        weakest: str,
        accepted: list[str],
        identity: tuple[str, str],
        tx: HttpTransaction | None,
    ) -> Finding:
        username, email = identity
        return Finding(
            check_id=self.check_id,
            title="Registration enforces a weak (or no) password policy",
            severity=self.severity,
            confidence=0.6,
            cwe=self.cwe,
            target_url=form.action,
            param=form.password_field,
            location="body",
            method=form.method,
            owasp=self.owasp,
            evidence={
                "registration_form": form.action,
                "password_field": form.password_field,
                "weakest_password_accepted": weakest,
                "all_accepted": accepted,
                "throwaway_username": username,
                "throwaway_email": email,
                "detail": (
                    "The registration flow accepted the weak password "
                    f"{weakest!r} — the weakest of the tested ladder "
                    f"{list(_PASSWORD_LADDER)!r} that was not rejected. Accepting "
                    f"{'123456' if weakest == '123456' else weakest!r} means the policy "
                    "offers essentially no protection against credential-stuffing or "
                    "guessing."
                ),
                "note": (
                    "Heuristic (confidence 0.6): acceptance is inferred from the "
                    "response, not confirmed by logging in. Throwaway accounts were "
                    f"likely created (last: {username}/{email}) and may need cleanup."
                ),
                "verification": f"Log in as {username} with {weakest!r} and confirm "
                "the account exists and authenticates.",
            },
            remediation=_REG_REMEDIATION,
            verified=False,
            transaction=tx,
            cvss=self.cvss,
        )
