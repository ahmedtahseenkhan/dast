"""Log in through a real browser, or reuse a session a person logged into.

Many modern login pages are not forms the HTTP engine can post. A React / Vue /
Angular page draws its inputs with JavaScript (often with no ``name`` attribute and a
``<label>`` that is not linked to its input), sends JSON from a click handler, and
keeps the session where only a browser looks: an HttpOnly cookie plus a "signed in"
marker in ``localStorage``. The form authenticator cannot see that form, and a
bearer token handed to the crawl does not help an app that never reads one. The app
shows its own login screen, the crawl finds no links, and an "authenticated" scan
covers one page.

So the scanner does what a person does. It opens the login page in Chromium, fills
the fields it finds, presses the button, and keeps everything the app stored:
cookies (HttpOnly included), ``localStorage`` and ``sessionStorage``, the page the
login landed on, and the auth-relevant headers the app then sends to its own API.
That bundle is a :class:`BrowserSession`. The browser crawl starts from it, the HTTP
engine gets its cookies and headers, and a lost session is restored by logging in
again the same way.

When no script can log in (a one-time code, SSO, a CAPTCHA), a person logs in once
in a real window (:func:`record_session`, ``dast-scan record-session``) and the saved
session is loaded instead (:func:`session_from_text`).

Scope holds throughout: every request the login page makes, redirect hops included,
passes the same gate as the crawl's (scanner.crawler.guarded_browser), and anything
else is refused. A login that ends outside scope is a failed login.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from scanner.http_engine.engine import jar_domain
from scanner.scope import ScopeManager
from scanner.scope.blocked import (
    BlockedRequest,
    explain_login_failure,
    fixable_by_adding_origin,
    how_to_allow,
    looks_like_app_api,
    origin_of,
)

from . import library_cdns
from .dynamic import _settle as settle_page
from .guarded_browser import GuardedBrowser, Refusal, browser_may_fetch

#: Request headers worth replaying from the app's own API calls: the credential
#: itself, and the anti-CSRF / "this is our own XHR" markers a cookie-authenticated
#: API demands before it accepts a write.
_REPLAY_HEADER = re.compile(
    r"^(authorization|x-requested-with)$|csrf|xsrf|token|session|auth|api-?key", re.I
)
_NEVER_REPLAY = {"cookie", "cookie2", "set-cookie", "host", "proxy-authorization"}

#: The largest saved session accepted. A real one is a few KB; a big app's
#: localStorage can reach a few hundred.
MAX_SESSION_BYTES = 2_000_000

#: How long one login may take, end to end.
_LOGIN_TIMEOUT_MS = 30_000

#: What can break a login when blocked. Fonts, images and styles cannot.
_LOGIN_RESOURCES = frozenset({"xhr", "fetch", "document", "script"})
_MAX_BLOCKED = 200

_MFA_DETAIL = (
    "the app asked for a one-time code after the password (MFA). A script cannot "
    "complete that: log in yourself and give the scanner that browser session, or "
    "use a test account without MFA"
)

# Finds the login fields on whatever the page rendered and tags them with
# data-novascan, so Playwright can fill them through real input events (a React
# input ignores a value set behind its back). Matching is by what a person reads: the
# label (linked or merely next to the input), placeholder, aria-label, then name/id.
_TAG_FIELDS_JS = r"""
(args) => {
  const extras = args.extras || [];
  const shown = (el) => {
    if (!el || el.disabled) return false;
    if (el.tagName === 'INPUT' && (el.type || '').toLowerCase() === 'hidden') return false;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    const s = getComputedStyle(el);
    return s.visibility !== 'hidden' && s.display !== 'none';
  };
  const text = (n) => ((n && n.textContent) || '').replace(/\s+/g, ' ').trim();
  const describe = (el) => {
    const parts = [];
    if (el.id) {
      const l = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
      if (l) parts.push(text(l));
    }
    const wrap = el.closest('label');
    if (wrap) parts.push(text(wrap));
    const by = el.getAttribute('aria-labelledby');
    if (by) for (const id of by.split(/\s+/)) parts.push(text(document.getElementById(id)));
    for (const a of ['aria-label', 'placeholder', 'name', 'id', 'title', 'autocomplete']) {
      const v = el.getAttribute(a);
      if (v) parts.push(v);
    }
    // <label>Organization</label><input> with nothing linking the two.
    const prev = el.previousElementSibling;
    if (prev && !/^(INPUT|SELECT|TEXTAREA|BUTTON)$/.test(prev.tagName)) {
      parts.push(text(prev).slice(0, 80));
    }
    if (!wrap && el.parentElement) {
      const l = el.parentElement.querySelector('label');
      if (l) parts.push(text(l));
    }
    return parts.join(' | ').toLowerCase();
  };
  const kind = (el) => el.tagName === 'INPUT'
    ? (el.type || 'text').toLowerCase() : el.tagName.toLowerCase();
  const TEXTISH = new Set(['text', 'email', 'tel', 'search', 'url', 'textarea']);
  document.querySelectorAll('[data-novascan]').forEach((el) => el.removeAttribute('data-novascan'));
  const fields = Array.from(document.querySelectorAll('input, select, textarea')).filter(shown);
  const claimed = new Set();
  const tag = (el, v) => { el.setAttribute('data-novascan', v); claimed.add(el); };
  const out = { pass: false, user: false, extras: [], submit: false, fields: fields.length };

  // 1. The fields the operator named ("Organization=acme"): name/id, then by label.
  extras.forEach((key, i) => {
    const k = String(key).toLowerCase();
    const el = fields.find((f) => !claimed.has(f) && (f.name === key || f.id === key))
      || fields.find((f) => !claimed.has(f) && kind(f) !== 'password' && describe(f).includes(k));
    if (el) { tag(el, 'extra-' + i); out.extras.push(i); }
  });

  // 2. The password.
  const passHint = args.passHint;
  const pass = (passHint && fields.find((f) => !claimed.has(f) && kind(f) === 'password'
      && (f.name === passHint || f.id === passHint)))
    || fields.find((f) => !claimed.has(f) && kind(f) === 'password');
  if (pass) { tag(pass, 'pass'); out.pass = true; }

  // 3. The username or e-mail: the text field the page itself marks as one, else the
  //    last text field before the password.
  if (!args.skipUser) {
    const all = fields.filter((f) => !claimed.has(f) && TEXTISH.has(kind(f)));
    const before = pass
      ? all.filter((f) => f.compareDocumentPosition(pass) & Node.DOCUMENT_POSITION_FOLLOWING)
      : all;
    const pool = before.length ? before : all;
    const userHint = args.userHint;
    const user = (userHint && pool.find((f) => f.name === userHint || f.id === userHint))
      || pool.find((f) => /^(username|email)$/.test(
        (f.getAttribute('autocomplete') || '').toLowerCase()))
      || pool.find((f) => kind(f) === 'email')
      || pool.find((f) => /e-?mail|user|login|account/.test(describe(f)))
      || (pass ? pool[pool.length - 1] : (pool.length === 1 ? pool[0] : null));
    if (user) { tag(user, 'user'); out.user = true; }
  }

  // 4. The button that sends it: the form's own submit button with a sign-in label
  //    first, so "Sign in with SSO" (a type=button beside it) is never pressed.
  const anchor = pass || document.querySelector('[data-novascan="user"]');
  const root = (anchor && anchor.form) || document;
  const buttons = Array.from(root.querySelectorAll(
    'button, input[type=submit], input[type=image], [role=button]')).filter(shown);
  const said = (b) => (text(b) || b.value || b.getAttribute('aria-label') || '').toLowerCase();
  const isSubmit = (b) => (b.type || '').toLowerCase() === 'submit';
  const SSO = /sso|single sign|google|microsoft|github|apple|saml|okta/;
  const own = buttons.filter((b) => !SSO.test(said(b)));
  const SIGN = /log|sign|continue|next|submit|enter|go/;
  const submit = own.find((b) => isSubmit(b) && SIGN.test(said(b)))
    || own.find((b) => /log\s*in|sign\s*in|continue|next|submit/.test(said(b)))
    || own.find(isSubmit);
  if (submit) { submit.setAttribute('data-novascan', 'submit'); out.submit = true; }
  return out;
}
"""

# After pressing the button: still on a login page, asked for a second factor, or in?
_OUTCOME_JS = r"""
() => {
  const shown = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    const s = getComputedStyle(el);
    return s.visibility !== 'hidden' && s.display !== 'none';
  };
  const text = (n) => ((n && n.textContent) || '').replace(/\s+/g, ' ').trim();
  const fields = Array.from(document.querySelectorAll('input')).filter(shown);
  const password = fields.some((f) => (f.type || '').toLowerCase() === 'password');
  // Whether a field says it takes a one-time code (scanner/http_engine/otp.py has the
  // same rule). Short words match as whole tokens after camelCase is split, so "otpCode"
  // does and "INSTAGRAMFACEBOOK" (a dropdown's options run together) does not; and a
  // neighbouring form control is not a label.
  const words = (v) => v.replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2');
  const OTP = new RegExp('(?<![a-z])(?:otp|mfa|2fa|totp)(?![a-z])|one.?time|verification.?code'
    + '|authentication.?code|security.?code|passcode|authenticator|two.?factor|\\bcode\\b', 'i');
  const asksForCode = (f) => {
    const prev = f.previousElementSibling;
    const control = prev && prev.matches('input, select, textarea, button, option');
    const label = prev && !control ? text(prev) : '';
    const wrap = f.closest('label');
    const said = [f.name, f.id, f.placeholder, f.getAttribute('aria-label'), label,
                  wrap && !wrap.querySelector('select') ? text(wrap) : ''].join(' ');
    return OTP.test(words(said));
  };
  const otp = !password && fields.some((f) =>
    (f.getAttribute('autocomplete') || '').toLowerCase() === 'one-time-code' || asksForCode(f));
  const alert = Array.from(document.querySelectorAll(
    '[role=alert], [aria-live=assertive], .error, .alert, .alert-danger, .invalid-feedback, ' +
    '.error-message, .text-danger, .text-destructive, [data-error]'))
    .filter(shown).map(text).find((t) => t && t.length <= 200);
  return { password, otp, alert: alert || null };
}
"""

# Tags the one-time-code field the page asks for after the password, and the button
# that sends it. ``hint`` is the operator's field name; otherwise the same wording the
# outcome check reads (and autocomplete="one-time-code").
_TAG_OTP_JS = r"""
(hint) => {
  const shown = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    const s = getComputedStyle(el);
    return s.visibility !== 'hidden' && s.display !== 'none';
  };
  const text = (n) => ((n && n.textContent) || '').replace(/\s+/g, ' ').trim();
  // Whether a field says it takes a one-time code (scanner/http_engine/otp.py has the
  // same rule). Short words match as whole tokens after camelCase is split, so "otpCode"
  // does and "INSTAGRAMFACEBOOK" (a dropdown's options run together) does not; and a
  // neighbouring form control is not a label.
  const words = (v) => v.replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2');
  const OTP = new RegExp('(?<![a-z])(?:otp|mfa|2fa|totp)(?![a-z])|one.?time|verification.?code'
    + '|authentication.?code|security.?code|passcode|authenticator|two.?factor|\\bcode\\b', 'i');
  const asksForCode = (f) => {
    const prev = f.previousElementSibling;
    const control = prev && prev.matches('input, select, textarea, button, option');
    const label = prev && !control ? text(prev) : '';
    const wrap = f.closest('label');
    const said = [f.name, f.id, f.placeholder, f.getAttribute('aria-label'), label,
                  wrap && !wrap.querySelector('select') ? text(wrap) : ''].join(' ');
    return OTP.test(words(said));
  };
  const fields = Array.from(document.querySelectorAll('input')).filter(shown)
    .filter((f) => !['hidden', 'submit', 'button', 'checkbox', 'radio', 'password']
      .includes((f.type || '').toLowerCase()));
  const field = fields.find((f) => hint && (f.name === hint || f.id === hint))
    || fields.find((f) => (f.getAttribute('autocomplete') || '').toLowerCase() === 'one-time-code')
    || fields.find(asksForCode);
  if (!field) return { field: false, submit: false };
  field.setAttribute('data-novascan', 'otp');
  const scope = field.form || document;
  const buttons = Array.from(scope.querySelectorAll(
    'button, input[type=submit], [role=button]')).filter(shown);
  const said = (b) => (b.value || text(b) || b.getAttribute('aria-label') || '').toLowerCase();
  const submit = buttons.find((b) => (b.type || '').toLowerCase() === 'submit')
    || buttons.find((b) => /verify|continue|submit|confirm|sign|log|next/.test(said(b)));
  if (submit) submit.setAttribute('data-novascan', 'otp-submit');
  return { field: true, submit: Boolean(submit) };
}
"""

_PASSWORD_GONE_JS = r"""
() => !Array.from(document.querySelectorAll('input[type=password]')).some((el) => {
  const r = el.getBoundingClientRect();
  return r.width > 0 && r.height > 0;
})
"""

_SESSION_STORAGE_JS = r"""
() => { const o = {}; for (let i = 0; i < sessionStorage.length; i++) {
  const k = sessionStorage.key(i); o[k] = sessionStorage.getItem(k); } return o; }
"""


@dataclass
class BrowserSession:
    """Everything a logged-in browser holds for one site, in a form both the browser
    crawl and the HTTP engine can take."""

    #: Playwright cookie dicts, exactly as the browser stored them (HttpOnly, Secure,
    #: SameSite and ``__Host-`` names intact: a lossy copy can be refused by Chromium).
    cookies: list[dict[str, Any]] = field(default_factory=list)
    #: origin → key → value.
    local_storage: dict[str, dict[str, str]] = field(default_factory=dict)
    session_storage: dict[str, dict[str, str]] = field(default_factory=dict)
    #: Auth-relevant request headers the app sent to its own API once logged in.
    headers: dict[str, str] = field(default_factory=dict)
    #: The page the login landed on. Many apps keep the login page at ``/`` and do
    #: not redirect a signed-in visitor away from it, so a crawl that starts there
    #: sees the login form again; starting here reaches the app.
    landing_url: str | None = None

    def storage_state(self) -> dict[str, Any]:
        """Playwright's ``storage_state`` shape, for ``browser.new_context``."""
        return {
            "cookies": list(self.cookies),
            "origins": [
                {"origin": origin, "localStorage": [{"name": k, "value": v} for k, v in kv.items()]}
                for origin, kv in self.local_storage.items()
            ],
        }

    def to_json(self) -> str:
        """The saved-session file: Playwright's format, plus sessionStorage and the
        landing page, which Playwright's own format leaves out."""
        data: dict[str, Any] = self.storage_state()
        if self.session_storage:
            data["sessionStorage"] = self.session_storage
        if self.landing_url:
            data["landingUrl"] = self.landing_url
        return json.dumps(data, indent=2)

    def install(self, engine, *, replace_headers: bool = True) -> None:  # type: ignore[no-untyped-def]
        """Give the HTTP engine this session: its cookies and replayable headers.

        A fresh login's headers replace older ones (a re-minted token must win);
        headers merely observed during a crawl only fill gaps.
        """
        for c in self.cookies:
            name = c.get("name")
            if not name:
                continue
            engine.cookies.set(
                name, c.get("value") or "",
                domain=jar_domain(c.get("domain") or ""), path=c.get("path") or "/",
            )
        for name, value in self.headers.items():
            if replace_headers or engine.default_header(name) is None:
                engine.set_default_header(name, value)


def replayable_headers(headers: dict[str, str]) -> dict[str, str]:
    """The subset of an app request's headers that carry its session."""
    return {
        k: v for k, v in headers.items()
        if v and k.lower() not in _NEVER_REPLAY and not k.startswith((":", "sec-"))
        and _REPLAY_HEADER.search(k)
    }


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def _strmap(value: Any, what: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be a JSON object of name → value")
    return {str(k): v if isinstance(v, str) else json.dumps(v) for k, v in value.items()}


def session_from_text(raw: str, url: str | None) -> BrowserSession:
    """A saved browser session, from any of the three things people can produce:

    * a session file — ``dast-scan record-session`` or ``npx playwright codegen
      --save-storage=session.json``: ``{"cookies": [...], "origins": [...]}``;
    * the console one-liner ``copy(JSON.stringify({localStorage: {...localStorage},
      sessionStorage: {...sessionStorage}}))``;
    * a bare ``copy(JSON.stringify(localStorage))``.

    The last two carry no origin, so ``url`` (the site they came from) places them.
    Raises ``ValueError`` with a message fit to show the operator.
    """
    if len(raw.encode()) > MAX_SESSION_BYTES:
        raise ValueError("the saved session is larger than 2 MB")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"the saved session is not valid JSON ({exc.args[0]})") from None
    if not isinstance(data, dict):
        raise ValueError("the saved session must be a JSON object")

    session = BrowserSession()
    if "cookies" in data or "origins" in data:
        cookies = data.get("cookies") or []
        if not isinstance(cookies, list):
            raise ValueError("'cookies' in the session file must be a list")
        session.cookies = [
            c for c in cookies
            if isinstance(c, dict) and c.get("name") and (c.get("domain") or c.get("url"))
        ]
        for entry in data.get("origins") or []:
            if isinstance(entry, dict) and entry.get("origin"):
                session.local_storage[str(entry["origin"])] = {
                    str(i.get("name")): str(i.get("value", ""))
                    for i in entry.get("localStorage") or [] if isinstance(i, dict)
                }
        for origin, kv in (data.get("sessionStorage") or {}).items():
            session.session_storage[str(origin)] = _strmap(kv, "sessionStorage")
        landing = data.get("landingUrl")
        session.landing_url = landing if isinstance(landing, str) and landing else None
        return session

    origin = _origin(url or "")
    if not origin:
        raise ValueError(
            "browser storage without cookies needs the site's address — add a "
            "verify URL (a page that needs login) so the scanner knows where it belongs"
        )
    if "localStorage" in data or "sessionStorage" in data:
        session.local_storage[origin] = _strmap(data.get("localStorage"), "localStorage")
        session.session_storage[origin] = _strmap(data.get("sessionStorage"), "sessionStorage")
    else:
        session.local_storage[origin] = _strmap(data, "localStorage")
    return session


async def browser_login(
    scope: ScopeManager,
    *,
    login_url: str,
    username: str,
    password: str,
    extra_fields: dict[str, str] | None = None,
    username_field: str | None = None,
    password_field: str | None = None,
    cookies: dict[str, str] | None = None,
    success_contains: str | None = None,
    failure_contains: str | None = None,
    otp_code: Callable[[], str] | None = None,
    otp_field: str | None = None,
) -> tuple[bool, str, BrowserSession | None]:
    """Log in by driving the login page in headless Chromium.

    Returns ``(success, detail, session)``; ``detail`` says what happened in words an
    operator can act on, and ``session`` is set only on success. With ``otp_code``,
    a page that asks for a one-time code after the password gets the current one.
    """
    try:
        from playwright.async_api import TimeoutError as PlaywrightTimeout
        from playwright.async_api import async_playwright
    except ImportError:  # pragma: no cover - depends on the optional install
        return False, (
            "logging in with a browser needs Playwright: pip install '.[browser]' "
            "&& playwright install chromium"
        ), None

    extras = list((extra_fields or {}).items())
    blocked: dict[BlockedRequest, None] = {}  # in the order they happened
    app_requests: list[Any] = []
    submitted = [False]

    loaded = [False]

    def on_refused(refusal: Refusal) -> None:
        if (
            len(blocked) >= _MAX_BLOCKED
            or refusal.resource not in _LOGIN_RESOURCES
            or not fixable_by_adding_origin(scope, refusal.url)
        ):
            return
        document = refusal.resource == "document"
        blocked[BlockedRequest(
            origin=origin_of(refusal.url),
            method=refusal.method,
            resource=refusal.resource,
            # Where the login page or the sign-in itself redirects is part of the
            # login, whatever its domain; a frame's redirect in between is not.
            app_api=(document and (submitted[0] or not loaded[0]))
            or looks_like_app_api(refusal.url, login_url, refusal.headers),
            after_submit=submitted[0],
        )] = None

    async with async_playwright() as pw:
        guarded = await GuardedBrowser(scope, on_refused).start(pw)
        browser = guarded.browser
        try:
            context = await browser.new_context(ignore_https_errors=True)
            context.set_default_timeout(_LOGIN_TIMEOUT_MS)
            host = urlsplit(login_url).hostname or ""
            if cookies and host:
                await context.add_cookies([
                    {"name": k, "value": v, "domain": host, "path": "/"}
                    for k, v in cookies.items()
                ])

            async def guard(route) -> None:  # type: ignore[no-untyped-def]
                url = route.request.url
                if browser_may_fetch(scope, url):
                    if submitted[0] and route.request.resource_type in {"xhr", "fetch"}:
                        app_requests.append(route.request)
                    await route.continue_()
                elif library_cdns.library_request(
                        url, route.request.method, route.request.resource_type):
                    # The login page's own libraries; GET only, no credentials.
                    await route.continue_(
                        headers=library_cdns.library_headers(route.request.headers))
                else:
                    req = route.request
                    if (
                        len(blocked) < _MAX_BLOCKED
                        and req.resource_type in _LOGIN_RESOURCES
                        and fixable_by_adding_origin(scope, url)
                    ):
                        blocked[BlockedRequest(
                            origin=origin_of(url),
                            method=req.method.upper(),
                            resource=req.resource_type,
                            app_api=looks_like_app_api(url, login_url, req.headers or {}),
                            after_submit=submitted[0],
                        )] = None
                    await route.abort()

            await context.route("**/*", guard)
            page = await context.new_page()
            try:
                await page.goto(login_url, wait_until="domcontentloaded")
                loaded[0] = True
            except Exception as exc:  # noqa: BLE001
                return False, explain_login_failure(
                    f"could not open the login page {login_url}: {exc}", blocked, login_url,
                ), None
            await _settle(page)

            args = {
                "extras": [k for k, _ in extras],
                "userHint": username_field or None,
                "passHint": password_field or None,
            }
            found = await page.evaluate(_TAG_FIELDS_JS, args)
            if not found["pass"] and found["user"]:
                # Two-step login: the address on one screen, the password on the next.
                await page.locator('[data-novascan="user"]').first.fill(username)
                submitted[0] = True
                await _press_submit(page, found)
                try:
                    await page.wait_for_selector(
                        "input[type=password]", state="visible", timeout=10_000
                    )
                except PlaywrightTimeout:
                    return False, explain_login_failure(
                        "entered the username and pressed the button, but no password "
                        "field appeared", blocked, login_url,
                    ), None
                await _settle(page, quick=True)
                found = await page.evaluate(_TAG_FIELDS_JS, {**args, "skipUser": True})
            elif not found["pass"]:
                return False, _no_form_detail(page.url, found["fields"], blocked), None

            missing = [k for i, (k, _) in enumerate(extras) if i not in found["extras"]]
            if missing:
                return False, (
                    "the login page has no field matching "
                    + ", ".join(f"'{k}'" for k in missing)
                    + " — use the field's label as it reads on the page, or its name"
                ), None
            fills = [(page.locator(f'[data-novascan="extra-{i}"]').first, value)
                     for i, (_, value) in enumerate(extras)]
            if found["user"]:
                fills.append((page.locator('[data-novascan="user"]').first, username))
            fills.append((page.locator('[data-novascan="pass"]').first, password))
            for locator, value in fills:
                await _fill(locator, value)
            await _confirm_filled(page, fills)

            submitted[0] = True
            await _press_submit(page, found)
            try:
                await page.wait_for_function(_PASSWORD_GONE_JS, timeout=15_000)
            except PlaywrightTimeout:
                pass  # judged below: still on the login page
            await _settle(page)
            if otp_code is not None and (await page.evaluate(_OUTCOME_JS))["otp"]:
                tagged = await page.evaluate(_TAG_OTP_JS, otp_field or None)
                if tagged["field"]:
                    code = page.locator('[data-novascan="otp"]').first
                    await _fill(code, otp_code())
                    if tagged["submit"]:
                        await page.locator('[data-novascan="otp-submit"]').first.click()
                    else:
                        await code.press("Enter")
                    await _settle(page)

            if browser_may_fetch(scope, page.url):
                ok, detail = await _judge(page, success_contains, failure_contains)
            else:
                # An error page has no password field either: it used to pass as a
                # login ("landed on chrome-error://chromewebdata/").
                ok, detail = False, "signing in did not land on a page in the scan's scope"
            if not ok:
                if detail != _MFA_DETAIL:  # asked for a code: the password was accepted
                    detail = explain_login_failure(detail, blocked, login_url)
                return False, detail, None
            session = await _capture(context, page, scope, app_requests)
            return True, detail, session
        finally:
            await guarded.close()


async def record_session(url: str) -> BrowserSession:
    """Open a visible browser at ``url``, let a person log in by hand, and capture the
    session when they press Enter in the terminal. Runs on the operator's own
    machine, so one-time codes, SSO and CAPTCHAs all work."""
    import asyncio

    from playwright.async_api import async_playwright

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=False)
        try:
            context = await browser.new_context()
            page = await context.new_page()
            await page.goto(url)
            await asyncio.get_running_loop().run_in_executor(
                None, input,
                "\nLog in in the browser window. When you can see the app, come back here "
                "and press Enter… ",
            )
            page = context.pages[-1] if context.pages else page
            session = await _capture(context, page, None, [])
            return session
        finally:
            await browser.close()


async def _fill(locator, value: str) -> None:  # type: ignore[no-untyped-def]
    """Fill a text field, or pick a dropdown option by its value or its label."""
    tag = await locator.evaluate("el => el.tagName")
    if tag == "SELECT":
        try:
            await locator.select_option(value=value)
        except Exception:  # noqa: BLE001 — the visible label, then
            await locator.select_option(label=value)
    else:
        await locator.fill(value)


async def _press_submit(page, found: dict) -> None:  # type: ignore[no-untyped-def]
    if found.get("submit"):
        await page.locator('[data-novascan="submit"]').first.click()
    else:
        target = "pass" if found.get("pass") else "user"
        await page.locator(f'[data-novascan="{target}"]').first.press("Enter")


async def _settle(page, *, quick: bool = False) -> None:  # type: ignore[no-untyped-def]
    """Let the page finish what the last action started: a client-side route change,
    the XHRs it fires, the render after them. The crawl's wait (network idle, then
    content stable), with the login's own idle caps."""
    await settle_page(page, idle_ms=3_000 if quick else 8_000)


async def _confirm_filled(page, fills: list) -> None:  # type: ignore[no-untyped-def]
    """Fill again any text field the page emptied after it was filled.

    A React form that hydrates after the fill re-renders its controlled inputs with
    their initial state, and the login then fails as "Invalid credentials" between
    runs that succeed (scan-reproducibility V14). Each round waits a moment, reads
    every field back, and refills those that changed; three rounds at most."""
    for _ in range(3):
        await page.wait_for_timeout(250)
        reset = []
        for locator, value in fills:
            try:
                if await locator.evaluate("el => el.tagName", timeout=1_000) == "SELECT":
                    continue  # chosen by value or label; nothing a render resets
                if await locator.input_value(timeout=1_000) != value:
                    reset.append((locator, value))
            except Exception:  # noqa: BLE001 — replaced by a re-render: the judge decides
                continue
        if not reset:
            return
        for locator, value in reset:
            try:
                await _fill(locator, value)
            except Exception:  # noqa: BLE001 — gone for good; the judge will say so
                pass


async def _judge(  # type: ignore[no-untyped-def]
    page, success_contains: str | None, failure_contains: str | None
) -> tuple[bool, str]:
    html = await page.content()
    if success_contains is not None:
        if success_contains in html:
            return True, "logged in (success text found)"
        return False, f"the success text '{success_contains}' is not on the page after signing in"
    if failure_contains is not None and failure_contains in html:
        return False, f"the failure text '{failure_contains}' is on the page after signing in"
    outcome = await page.evaluate(_OUTCOME_JS)
    if outcome["otp"]:
        return False, _MFA_DETAIL
    if outcome["password"]:
        said = f": “{outcome['alert']}”" if outcome.get("alert") else ""
        return False, f"the login page is still showing after signing in{said}"
    return True, f"logged in through the browser (landed on {page.url})"


async def _capture(  # type: ignore[no-untyped-def]
    context, page, scope: ScopeManager | None, requests: list[Any]
) -> BrowserSession:
    state = await context.storage_state()
    session = BrowserSession(cookies=list(state.get("cookies") or []))
    for entry in state.get("origins") or []:
        session.local_storage[entry["origin"]] = {
            i["name"]: i["value"] for i in entry.get("localStorage") or []
        }
    try:
        stored = await page.evaluate(_SESSION_STORAGE_JS)
        if stored:
            session.session_storage[_origin(page.url)] = stored
    except Exception:  # noqa: BLE001 — sessionStorage is a refinement
        pass
    session.landing_url = page.url if page.url.startswith(("http://", "https://")) else None
    for req in requests:
        if scope is not None and not browser_may_fetch(scope, req.url):
            continue
        try:
            session.headers.update(replayable_headers(await req.all_headers()))
        except Exception:  # noqa: BLE001 — a request that went away mid-read
            continue
    return session


def _no_form_detail(url: str, field_count: int, blocked: dict[BlockedRequest, None]) -> str:
    detail = f"no password field on the login page ({url}, {field_count} visible field(s))"
    origins = list(dict.fromkeys(b.origin for b in blocked))[:5]
    if origins:
        detail += (
            f"; the page's requests to {', '.join(origins)} were blocked by scope and "
            f"may be what draws the form: {how_to_allow(origins, url)}"
        )
    return detail
