"""Shared login-form harness for the auth-testing checks.

Several checks (user enumeration, default credentials, weak lockout) need the same
primitives: find a login form on the host, submit credentials through the
scope-guarded prober, and judge from a response whether we're still looking at a
login form. This module centralises those so each check carries only its own logic.

It stays a thin layer over the :class:`Prober` — no engine or cookie-jar access — so
the intelligence layer remains network-free and remotable. Judging "did we log in?"
is deliberately conservative: absence of a password field is a *necessary* signal,
and callers combine it with a failed-login baseline to avoid false positives.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..responder import is_refusal, throttle_phrases

_PASSWORD_FIELD = re.compile(r"""<input[^>]*type=['"]?password""", re.IGNORECASE)
_USERNAME_HINT = re.compile(r"user|email|login|name|account|ident", re.IGNORECASE)
_TEXTUAL_INPUT = {"text", "email", "", "tel"}
_MAX_PAGES_SCANNED = 8

_LOCKOUT_PHRASES = re.compile(
    r"too many (?:attempts|requests)|account (?:is )?locked|try again (?:later|in)|"
    r"temporarily (?:locked|blocked|unavailable)|rate limit|has been locked|"
    r"locked out|please wait|access denied",
    re.IGNORECASE,
)


#: A per-response value: an anti-CSRF token, a nonce, a request id. Long runs only, so
#: a short counter ("3 attempts remaining" → "2") still makes two responses differ.
_VOLATILE = re.compile(r"[A-Za-z0-9_\-+/=]{16,}")


def response_shape(
    tx: HttpTransaction | None, *, strip: str = "", whole_word: bool = False
) -> tuple[int, str] | None:
    """A response reduced to what two answers to the same question share: its status
    and its body, lower-cased, whitespace collapsed, ``strip`` (our own submitted
    value) removed, and per-response values masked.

    The masking is what lets an auth check compare two responses at all. A framework
    login or reset form re-renders with a fresh anti-CSRF token every time (Laravel's
    ``_token``, Django's ``csrfmiddlewaretoken``, Rails' ``authenticity_token``), so
    raw bodies always differ: user enumeration read the two unknown-user baselines as
    "noisy" and gave up, on exactly the apps that do CSRF properly (benchmark case
    ``user-enum-distinct-messages``, 2026-11-28)."""
    if tx is None:
        return None
    body = tx.text or ""
    if strip:
        pattern = rf"\b{re.escape(strip)}\b" if whole_word else re.escape(strip)
        body = re.sub(pattern, "", body, flags=re.IGNORECASE)
    body = re.sub(r"\s+", " ", body).strip().lower()
    return tx.status_code, _VOLATILE.sub("<v>", body)


def is_refusal_response(tx: HttpTransaction | None) -> bool:
    """True when the target refused the attempt by *status, header or intermediary*: a
    423/429/503, a ``Retry-After``, a bot challenge, a WAF block, or a 403 whose body
    says the account is locked. These are never a login page's ordinary furniture, so
    they count on their own — from the very first response of a burst.
    """
    if tx is None:
        return False
    # The shared classifier decides throttles (423/429/503, Retry-After, throttle
    # phrases on a refusal status), bot challenges and WAF blocks for every check alike.
    if is_refusal(tx):
        return True
    # Login-specific extra: a 403 whose body says the account is denied/locked. A bare
    # 403 is also an ordinary "wrong credentials" answer on some apps, so the status
    # alone is not enough.
    return tx.status_code == 403 and bool(_LOCKOUT_PHRASES.search(tx.text or ""))


def _matched_phrases(pattern: re.Pattern[str], text: str | None) -> set[str]:
    """The distinct surface phrases ``pattern`` matches in ``text``, normalized.
    ``group(0)`` so a pattern with inner capture groups still yields the whole match."""
    return {re.sub(r"\s+", " ", m.group(0).strip().lower())
            for m in pattern.finditer(text or "")}


def throttle_text_emerged(
    tx: HttpTransaction | None, baseline: HttpTransaction | None
) -> bool:
    """A throttle/lockout *phrase* in ``tx``'s body (on any status) that ``baseline``
    did not already carry.

    A login form often re-renders with 200 and "too many attempts" when a limiter
    trips — a real signal to stop. But a normal login page can also inline "try again
    later" or "rate limit" in its own markup or bundled strings: present from the first
    response, that is furniture, not a reaction to the burst, and reading it as a
    lockout makes the burst checks stand down and miss a genuinely missing control.
    So a phrase counts only when it is *new* relative to the first response — compared
    as a set of surface phrases, since the page's own phrase and a freshly emerged one
    can both match the same coarse pattern. With no baseline it counts on any status.
    """
    if tx is None:
        return False
    now = throttle_phrases(tx.text)
    if not now:
        return False
    return baseline is None or bool(now - throttle_phrases(baseline.text))


def body_phrase_emerged(
    pattern: re.Pattern[str], tx: HttpTransaction | None, baseline: HttpTransaction | None
) -> bool:
    """A phrase ``pattern`` matches in ``tx``'s body that the ``baseline`` did not
    already carry — a sign that appeared after the first response rather than page
    furniture present from the start. Compared as a set of surface phrases, so a page's
    own "attempts remaining" does not mask a "locked" that only shows up mid-burst. For
    a check that carries its own lockout-sign regex (weak lockout, OTP)."""
    if tx is None:
        return False
    now = _matched_phrases(pattern, tx.text)
    if not now:
        return False
    return baseline is None or bool(now - _matched_phrases(pattern, baseline.text))


def is_lockout_or_throttle(
    tx: HttpTransaction | None, baseline: HttpTransaction | None = None
) -> bool:
    """True when ``tx`` is the target refusing the attempt rather than answering it.

    The login-burst checks (default credentials, user enumeration, weak lockout, OTP)
    must stop as soon as this is true: continuing sends more failed logins against a
    target that is already pushing back — the account may be locking — and a refusal
    page must never be read as a login signal, a "no lockout" result, or an
    enumeration difference.

    ``baseline`` is the first response of the burst. Given it, a throttle/lockout
    *phrase* counts only when it emerged after the baseline, so a phrase inlined in the
    login page's own markup is not misread as a lockout. Without it the phrase counts
    on any status (the legacy, baseline-free reading).
    """
    return is_refusal_response(tx) or throttle_text_emerged(tx, baseline)


@dataclass(frozen=True)
class LoginForm:
    action: str
    method: str
    username_field: str
    password_field: str
    defaults: dict[str, str] = field(default_factory=dict)

    def build_probe(self, username: str, password: str) -> ProbeRequest:
        data = {
            **self.defaults,
            self.username_field: username,
            self.password_field: password,
        }
        method = self.method if self.method in {"POST", "PUT"} else "POST"
        return ProbeRequest(method, self.action, data=data)


def response_shows_login_form(tx: HttpTransaction | None) -> bool:
    """True if the response still contains a password field — i.e. we are (still)
    being shown a login form, which for a submitted login means it failed."""
    if tx is None:
        return False
    return _PASSWORD_FIELD.search(tx.text or "") is not None


def parse_login_form(page_url: str, html: str) -> LoginForm | None:
    """Return the first form on the page that has a password field and a plausible
    username field, resolved against ``page_url``. None if there is no login form."""
    soup = BeautifulSoup(html or "", "html.parser")
    for form in soup.find_all("form"):
        pw = form.find("input", attrs={"type": "password"})
        if pw is None or not pw.get("name"):
            continue
        username_field = _pick_username_field(form, pw.get("name"))
        if username_field is None:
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
        action = urljoin(page_url, form.get("action") or page_url)
        method = (form.get("method") or "post").upper()
        return LoginForm(action, method, username_field, pw.get("name"), defaults)
    return None


def _pick_username_field(form, password_field: str) -> str | None:  # type: ignore[no-untyped-def]
    candidates = [
        el for el in form.find_all("input")
        if el.get("name") and el.get("name") != password_field
        and (el.get("type") or "text").lower() in _TEXTUAL_INPUT
    ]
    if not candidates:
        return None
    for el in candidates:  # prefer an identity-looking field name
        if _USERNAME_HINT.search(el.get("name")):
            return el.get("name")
    return candidates[0].get("name")


async def find_login_form(
    base_url: str, endpoints: list[str], prober: Prober
) -> LoginForm | None:
    """GET a bounded set of the host's pages (root first) and return the first login
    form found. Bounded to keep discovery cheap on large sites."""
    seen: list[str] = []
    for url in [base_url, *endpoints]:
        canon = canonical_endpoint(url)
        if canon in seen:
            continue
        seen.append(canon)
        if len(seen) > _MAX_PAGES_SCANNED:
            break
        result = await prober.send(ProbeRequest("GET", url))
        if not result.ok or result.transaction is None:
            continue
        form = parse_login_form(url, result.transaction.text)
        if form is not None:
            return form
    return None


async def submit(
    form: LoginForm, username: str, password: str, prober: Prober
) -> HttpTransaction | None:
    result = await prober.send(form.build_probe(username, password))
    return result.transaction if result.ok else None
