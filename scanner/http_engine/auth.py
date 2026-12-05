"""Authenticated scanning via a configurable form-login sequence.

Flow: (optionally) GET the login page to pick up initial cookies / a CSRF token,
then POST credentials. On success the session cookie lands in the engine's cookie
jar and is automatically reused by every subsequent request the crawler makes.

The login URL is subject to the same scope + authorization gate as everything else
(the POST goes through ``GuardedHttpEngine``), so you cannot "log in" to a host you
are not authorized to touch.

Success detection is explicit and pluggable to avoid false "logged in" states:
  * ``success_contains`` — text that must appear in the post-login response, or
  * ``failure_contains`` — text that must NOT appear, or
  * default — a 2xx/3xx response that set at least one new cookie.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlencode, urljoin, urlsplit

from bs4 import BeautifulSoup

from scanner.scope import OutOfScopeError, ScopeError
from scanner.scope.blocked import fixable_by_adding_origin, how_to_allow, origin_of

from .engine import GuardedHttpEngine, jar_domain


def basic_auth_header(username: str, password: str) -> str:
    """Build an HTTP Basic ``Authorization`` header value."""
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return f"Basic {token}"


def bearer_auth_header(token: str) -> str:
    """Build a bearer ``Authorization`` header value (strips a leading 'Bearer ')."""
    token = token.strip()
    if token[:7].lower() == "bearer ":
        token = token[7:].strip()
    return f"Bearer {token}"


# ---------------------------------------------------------------- HTTP Digest
#
# HTTP Digest (RFC 2617 / RFC 7616) is challenge-response: the server answers an
# unauthenticated request with ``401 WWW-Authenticate: Digest realm=…, nonce=…`` and
# the client hashes its credentials together with that nonce, the method and the URI.
# Unlike Basic/bearer there is no static header — the response is bound to the nonce
# and the request line — so it is computed per request from the live challenge.

_DIGEST_HASHERS = {
    "MD5": hashlib.md5,
    "MD5-SESS": hashlib.md5,
    "SHA-256": hashlib.sha256,
    "SHA-256-SESS": hashlib.sha256,
}
# key=value pairs in a WWW-Authenticate: value is a quoted string or a bare token.
_CHALLENGE_PAIR = re.compile(r'(\w[\w-]*)\s*=\s*(?:"([^"]*)"|([^\s,]+))')


def parse_digest_challenge(header_value: str) -> dict[str, str] | None:
    """Parse a ``WWW-Authenticate: Digest …`` header into its parameters, or None if
    the header is absent or is not a Digest challenge."""
    if not header_value:
        return None
    stripped = header_value.strip()
    if stripped[:7].lower() != "digest ":
        return None
    params: dict[str, str] = {}
    for match in _CHALLENGE_PAIR.finditer(stripped[7:]):
        key = match.group(1).lower()
        params[key] = match.group(2) if match.group(2) is not None else (match.group(3) or "")
    return params or None


def digest_authorization(
    username: str,
    password: str,
    method: str,
    uri: str,
    challenge: dict[str, str],
    *,
    cnonce: str | None = None,
    nc: str = "00000001",
) -> str:
    """Compute a Digest ``Authorization`` header value for one request.

    ``uri`` is the request path (with query), ``challenge`` the parsed server
    challenge. Supports MD5/MD5-sess/SHA-256(-sess) and ``qop=auth`` (the common
    cases); ``auth-int`` is not attempted (it needs the request body) and falls back
    to the un-qop'd form, which servers offering only auth-int would reject — reported
    rather than silently wrong.
    """
    algorithm = (challenge.get("algorithm") or "MD5").strip()
    hasher = _DIGEST_HASHERS.get(algorithm.upper(), hashlib.md5)

    def _h(data: str) -> str:
        return hasher(data.encode()).hexdigest()

    realm = challenge.get("realm", "")
    nonce = challenge.get("nonce", "")
    opaque = challenge.get("opaque")
    qop_offered = {q.strip() for q in (challenge.get("qop") or "").split(",") if q.strip()}
    use_qop = "auth" in qop_offered
    cnonce = cnonce or secrets.token_hex(8)

    ha1 = _h(f"{username}:{realm}:{password}")
    if algorithm.upper().endswith("-SESS"):
        ha1 = _h(f"{ha1}:{nonce}:{cnonce}")
    ha2 = _h(f"{method.upper()}:{uri}")
    if use_qop:
        response = _h(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")
    else:
        response = _h(f"{ha1}:{nonce}:{ha2}")

    parts = [
        f'username="{username}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{uri}"',
        f'response="{response}"',
    ]
    if challenge.get("algorithm"):
        parts.append(f"algorithm={algorithm}")
    if use_qop:
        parts += ["qop=auth", f"nc={nc}", f'cnonce="{cnonce}"']
    if opaque is not None:
        parts.append(f'opaque="{opaque}"')
    return "Digest " + ", ".join(parts)

# A password field means we're (still) looking at a login form — i.e. NOT logged in.
_LOGIN_FORM = re.compile(r"""<input[^>]*type=['"]?password""", re.IGNORECASE)
_FORM_BLOCK = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_ACTION_ATTR = re.compile(r"""\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)


def _paths(*urls: str) -> frozenset[str]:
    return frozenset((urlsplit(u).path or "/") for u in urls if u)


def _shows_login_form(body: str, page_url: str, login_paths: frozenset[str]) -> bool:
    """Whether a page is the login form: a password field in a form that submits to
    the login (its page, or where the sign-in was posted).

    A signed-in page may carry a password form of its own — WordPress's profile page
    ("New password"), a change-password screen — and read as the login page, a
    successful sign-in was reported failed: "the login page came back again" on a stock
    WordPress whose verify page was /wp-admin/profile.php (precision suite, 2026-11-22).
    Without a login path to compare with, any password field still counts."""
    if _LOGIN_FORM.search(body or "") is None:
        return False
    if not login_paths or not page_url:
        return True
    # Landed back on the login page itself: that is the login form, wherever its form
    # posts (a sign-in to an API origin the scope blocked came back here).
    if (urlsplit(page_url).path or "/") in login_paths:
        return True
    for attrs, inner in _FORM_BLOCK.findall(body):
        if _LOGIN_FORM.search(inner) is None:
            continue
        m = _ACTION_ATTR.search(attrs)
        action = next((g for g in m.groups() if g is not None), "") if m else ""
        target = urljoin(page_url, action) if action else page_url
        if (urlsplit(target).path or "/") in login_paths:
            return True
    # A password field outside any form (a script-rendered login) is still a login.
    return not _FORM_BLOCK.search(body)


@dataclass(frozen=True)
class FormLoginConfig:
    login_url: str
    username_field: str
    password_field: str
    username: str
    password: str
    extra_fields: dict[str, str] = field(default_factory=dict)
    prefetch: bool = True  # GET the login page first (initial cookies / CSRF)
    # Name of a hidden CSRF field on the login page (e.g. DVWA's "user_token").
    # When set, its current value is scraped from the prefetch and sent with login.
    csrf_field: str | None = None
    # Cookies to set on the session before logging in, e.g. {"security": "low"}.
    cookies: dict[str, str] = field(default_factory=dict)
    # A protected page to fetch after login to judge success (many logins 302 to an
    # empty body, so the login response itself isn't checkable).
    verify_url: str | None = None
    success_contains: str | None = None
    failure_contains: str | None = None
    # Raw Cookie header captured from an already-authenticated browser session
    # ("name=value; name2=value2"). When set, the scanner *reuses that session*
    # instead of submitting the login form — the way to scan OTP / 2FA / SSO sites
    # that can't be logged into programmatically. Domain is taken from verify_url
    # (preferred) or login_url.
    session_cookie: str | None = None
    # Log in by driving the login page in a real browser instead of posting a form:
    # for pages drawn by JavaScript, multi-step logins, and apps that keep their
    # session where only a browser looks. See ``scanner.crawler.browser_login``.
    browser: bool = False
    # A whole browser session a person logged into (a session file, or localStorage
    # copied from the console), reused like ``session_cookie`` but carrying the
    # browser storage an app may check before it believes it is signed in.
    browser_state: str | None = None
    # A login that asks for a one-time code after the password: the test account's
    # authenticator secret (scanner.http_engine.otp). Each sign-in, re-logins
    # included, submits the code current at that moment. ``totp_field`` names the
    # code field when the page's own wording does not make it clear.
    totp_secret: str | None = None
    totp_field: str | None = None
    totp_digits: int = 6
    totp_period: int = 30
    totp_algorithm: str = "SHA1"
    # How this app says a session ended, when the scanner cannot tell on its own (it
    # answers 200 with a "please sign in" page, or redirects somewhere not named
    # login). Text only a signed-out page shows (a /regex/ between slashes), and a
    # path or URL a signed-out request is redirected to. The session keeper reads
    # them besides its own signals (scanner.http_engine.session).
    signed_out_contains: str | None = None
    signed_out_redirect: str | None = None

    def current_code(self) -> str:
        from .otp import totp

        return totp(self.totp_secret or "", digits=self.totp_digits,
                    period=self.totp_period, algorithm=self.totp_algorithm)


def _same_host(a: str, b: str) -> bool:
    return urlsplit(a).hostname == urlsplit(b).hostname


def _parse_cookie_header(raw: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for part in raw.split(";"):
        part = part.strip()
        if "=" in part:
            name, value = part.split("=", 1)
            if name.strip():
                pairs.append((name.strip(), value.strip()))
    return pairs


def _extract_hidden(html: str, field_name: str) -> str | None:
    el = BeautifulSoup(html, "html.parser").find("input", attrs={"name": field_name})
    value = el.get("value") if el else None
    return value if isinstance(value, str) else None


# Input types that can hold a username. A bare <input> with no type= is a text box.
_TEXTY_INPUTS = {"", "text", "email", "tel", "search", "url"}


@dataclass(frozen=True)
class LoginForm:
    """The login page as a browser sees it: what the form submits, and where to."""

    fields: dict[str, str] = field(default_factory=dict)
    username_field: str | None = None
    password_field: str | None = None
    action: str | None = None  # absolute URL the form posts to

    @property
    def found(self) -> bool:
        return self.password_field is not None


def parse_login_form(html: str, base_url: str) -> LoginForm:
    """Snapshot the login form: every named field with its default value, the names of
    the username/password inputs, and the URL the form actually posts to.

    Resubmitting the form's own fields is what makes login work without the user
    hand-listing CSRF tokens or submit buttons (e.g. DVWA's user_token + Login button).
    Reading the *names* off the page is what makes it work without the user opening
    view-source: the visible labels are routinely not the field names, and the page you
    log in at is routinely not the URL the form posts to. AltoroMutual labels its boxes
    "Username:"/"Password:" but names them ``uid``/``passw``, and /login.jsp posts to
    /doLogin — submit the labels to the page and the app just re-renders the form,
    which is indistinguishable from a wrong password.
    """
    soup = BeautifulSoup(html, "html.parser")
    forms = soup.find_all("form")
    form = next((f for f in forms if f.find("input", attrs={"type": "password"})), None)
    form = form or (forms[0] if forms else None)
    if form is None:
        return LoginForm()

    fields: dict[str, str] = {}
    username_field: str | None = None
    password_field: str | None = None
    for el in form.find_all(["input", "select", "textarea"]):
        name = el.get("name")
        if not name:
            continue
        is_input = el.name == "input"
        kind = (el.get("type") or "").lower() if is_input else el.name
        if kind in {"checkbox", "radio"} and not el.has_attr("checked"):
            continue
        fields[name] = el.get("value") or ""
        if not is_input:
            continue
        if kind == "password":
            if password_field is None:
                password_field = name
        elif kind in _TEXTY_INPUTS:
            # The username box is the text input nearest above the password box; if the
            # form puts it after (rare), the first one after will do.
            if password_field is None or username_field is None:
                username_field = name

    action = form.get("action")
    action_url = (
        urljoin(base_url, action) if isinstance(action, str) and action.strip() else base_url
    )
    return LoginForm(
        fields=fields,
        username_field=username_field,
        password_field=password_field,
        action=action_url,
    )


@dataclass(frozen=True)
class AuthResult:
    success: bool
    status_code: int | None
    cookies_captured: list[str]
    detail: str = ""


class FormLoginAuthenticator:
    def __init__(self, config: FormLoginConfig) -> None:
        self._config = config

    async def authenticate(self, engine: GuardedHttpEngine) -> AuthResult:
        cfg = self._config

        # Session-cookie mode: reuse an already-authenticated browser session instead
        # of submitting the login form (for OTP / 2FA / SSO logins).
        if cfg.session_cookie or cfg.browser_state:
            return await self._authenticate_with_cookie(engine)
        if cfg.browser:
            return await self._authenticate_with_browser(engine)

        # Seed any pre-login cookies (e.g. DVWA's security level) on the login host.
        if cfg.cookies:
            host = urlsplit(cfg.login_url).hostname or ""
            for name, value in cfg.cookies.items():
                engine.cookies.set(name, value, domain=jar_domain(host), path="/")

        detected = LoginForm()
        post_url = cfg.login_url
        cross_host_action = ""
        page_html = ""
        if cfg.prefetch:
            # Best-effort: seed cookies and read the login form — its own fields
            # (hidden CSRF token, submit button, …) so we resubmit it complete, plus
            # the real field names and the URL it posts to.
            try:
                page = await engine.get(cfg.login_url)
                page_html = page.text
                detected = parse_login_form(page_html, cfg.login_url)
                action = detected.action if detected.found else None
                if action and (
                    _same_host(action, cfg.login_url)
                    or (
                        engine.scope.evaluate(action).allowed
                        and engine.scope.is_authorized(urlsplit(action).hostname or "")
                    )
                ):
                    # Post where the form posts. Another host only once the operator
                    # put it in scope (app. + api.); SSO hosts are otherwise left alone.
                    post_url = action
                elif action:
                    cross_host_action = action
            except Exception:  # noqa: BLE001 — prefetch is optional
                pass

        username_field, password_field, notes = self._resolve_fields(detected)
        if not username_field or not password_field:
            return self._record(
                engine,
                False,
                None,
                "could not find a login form at the login URL, and no username/password "
                "field names were given — point the login URL at the page holding the "
                "form, or name the fields explicitly",
            )

        form_defaults = dict(detected.fields)
        if cfg.csrf_field:
            # An explicit CSRF field overrides the scrape: it is read from the whole
            # page, so it also works when the token lives outside the <form>.
            token = _extract_hidden(page_html, cfg.csrf_field)
            if token is not None:
                form_defaults[cfg.csrf_field] = token

        before = {c.name for c in engine.cookies.jar}
        # Submit the form as the browser would: its own fields, then our overrides.
        form = {
            **form_defaults,
            username_field: cfg.username,
            password_field: cfg.password,
            **cfg.extra_fields,
        }
        try:
            resp = await engine.post(post_url, data=form)
        except OutOfScopeError:
            # Only the form's own action on another origin becomes a failed login with
            # advice. An unauthorized host, or a login URL that is itself out of scope,
            # stays a hard stop.
            origin = origin_of(post_url)
            if origin == origin_of(cfg.login_url) or not fixable_by_adding_origin(
                engine.scope, post_url
            ):
                raise
            return self._record(
                engine, False, None,
                f"the login request to {origin} was blocked by scope, so the password "
                f"was not sent: {how_to_allow([origin], cfg.login_url)}",
            )
        if cfg.totp_secret:
            # The password was the first step; the code page comes next.
            otp_resp, otp_problem = await self._submit_code(engine, resp)
            if otp_resp is None:
                return self._record(engine, False, None, otp_problem or "")
            resp = otp_resp

        after = [c.name for c in engine.cookies.jar]
        new_cookies = [c for c in after if c not in before]

        # A JSON API answers a login with a token in the body and sets no cookie.
        # This authenticator was cookie-first: it judged that 200 "logged in", let the
        # token fall on the floor, and crawled the app as a stranger while the scan
        # reported itself authenticated. Carry the token the way the app's own client
        # does. Re-login goes through here too, so an expired token is re-minted.
        bearer = None if new_cookies else _bearer_from_login_response(resp)
        if bearer:
            engine.set_default_header("Authorization", bearer)

        # Judge against a protected page if given (login often 302s to an empty body).
        judged = resp
        if cfg.verify_url:
            try:
                judged = await engine.get(cfg.verify_url)
            except Exception:  # noqa: BLE001 — fall back to the login response
                pass
        # Follow one redirect so we judge the real landing page, not an empty 302 —
        # a failed login usually 302s back to the login form.
        judged, refused = await self._land(engine, judged, cfg.verify_url or post_url)
        success, detail = self._judge(judged.status_code, judged.text, new_cookies,
                                      page_url=str(judged.url),
                                      login_paths=_paths(cfg.login_url, post_url))
        if refused is not None:
            # Judged on the bare redirect, an empty 302 read as "logged in" and the
            # scan ran signed out while reporting itself authenticated. The page the
            # login led to was never seen, so nothing says it worked.
            origin = origin_of(refused) or "another address"
            success = False
            if fixable_by_adding_origin(engine.scope, refused):
                detail = (
                    f"signing in went on to {origin}, which was blocked by scope: "
                    f"{how_to_allow([origin], cfg.login_url)}"
                )
            else:
                detail = (
                    f"signing in went on to {origin}, which this scan may not reach, so "
                    "the page the login led to was never seen"
                )
        if success and bearer:
            detail += "; token from the login response is sent as Authorization"
        elif (
            success
            and cfg.success_contains is None
            and cfg.failure_contains is None
            and not new_cookies
            and not before
            and _json_body(resp) is not None
        ):
            # No cookie before or after, no token we recognise, and a JSON reply:
            # there is no credential at all to carry, so this is not a login.
            success = False
            detail = (
                "the login response was JSON with no session cookie and no token field "
                "the scanner recognises — if the app returns a bearer token, use "
                "'API token → Dynamic' and name the token's JSON path"
            )
        if not success:
            if cross_host_action and fixable_by_adding_origin(engine.scope, cross_host_action):
                origin = origin_of(cross_host_action)
                notes.append(
                    f"the form posts to {origin}, which is blocked by scope: "
                    f"{how_to_allow([origin], cfg.login_url)}"
                )
            # Say what we actually submitted and where. "Login failed" with no idea
            # which fields went over the wire is the single hardest thing to debug.
            detail = "; ".join(
                [detail, f"submitted {username_field}/{password_field} to {post_url}", *notes]
            )
        engine.scope.audit.record(
            "session.authenticated",
            target=None,
            login_url=cfg.login_url,
            submitted_to=post_url,
            success=success,
            status_code=resp.status_code,
            detail=detail,
        )
        return AuthResult(
            success=success,
            status_code=resp.status_code,
            cookies_captured=new_cookies,
            detail=detail,
        )

    def _resolve_fields(self, detected: LoginForm) -> tuple[str, str, list[str]]:
        """The field names to submit under: what the caller asked for when the form
        really has such a field, otherwise what the form actually uses. Users type the
        visible labels ("Username") far more often than the field names ("uid"), and a
        name that is not on the form can only ever produce a failed login."""
        cfg = self._config
        notes: list[str] = []

        def pick(configured: str, found: str | None, what: str) -> str:
            name = (configured or "").strip()
            if name and name in detected.fields:
                return name
            # Only a form with a password box is a login form. Without one we may be
            # looking at a search box or a JS-rendered page — trust the caller instead.
            if detected.found and found and found != name:
                if name and detected.found:
                    notes.append(
                        f"the login form has no {what} field named '{name}' — "
                        f"used its own '{found}'"
                    )
                return found
            return name

        return (
            pick(cfg.username_field, detected.username_field, "username"),
            pick(cfg.password_field, detected.password_field, "password"),
            notes,
        )

    def _record(
        self, engine: GuardedHttpEngine, success: bool, status: int | None, detail: str
    ) -> AuthResult:
        engine.scope.audit.record(
            "session.authenticated", target=None, login_url=self._config.login_url,
            success=success, status_code=status, detail=detail,
        )
        return AuthResult(
            success=success, status_code=status, cookies_captured=[], detail=detail
        )

    async def _submit_code(self, engine: GuardedHttpEngine, resp):  # type: ignore[no-untyped-def]
        """After the password: find the form that asks for the one-time code on the
        page the login led to, and send it with the current code. Returns the response
        and None, or None and why not (stated for the operator)."""
        from .otp import names_otp_field

        cfg = self._config
        page = resp
        for _ in range(3):  # the code page is usually one redirect away
            location = (page.headers.get("location")
                        if page.status_code in {301, 302, 303, 307, 308} else None)
            if not location:
                break
            page = await engine.get(urljoin(str(page.url), location))
        soup = BeautifulSoup(page.text or "", "html.parser")
        skip = {"submit", "button", "image", "checkbox", "radio", "password", "hidden"}
        for form in soup.find_all("form"):
            inputs = [i for i in form.find_all("input") if i.get("name")]
            code_field = None
            for inp in inputs:
                kind = str(inp.get("type") or "text").lower()
                if kind in skip:
                    continue
                said = " ".join(str(inp.get(a) or "") for a in
                                ("name", "id", "placeholder", "aria-label", "autocomplete"))
                if (cfg.totp_field and inp.get("name") == cfg.totp_field) or (
                        not cfg.totp_field and (str(inp.get("autocomplete") or "").lower()
                                                == "one-time-code" or names_otp_field(said))):
                    code_field = str(inp["name"])
                    break
            if code_field is None:
                continue
            data = {str(i["name"]): str(i.get("value") or "") for i in inputs
                    if str(i.get("type") or "text").lower() not in
                    {"submit", "button", "image", "checkbox", "radio"}}
            try:
                data[code_field] = cfg.current_code()
            except ValueError as exc:
                return None, str(exc)
            action = urljoin(str(page.url), str(form.get("action") or "") or str(page.url))
            if str(form.get("method") or "post").lower() == "get":
                return await engine.get(f"{action}?{urlencode(data)}"), None
            return await engine.post(action, data=data), None
        return None, (
            "a one-time-code secret was given, but the page after the password has no "
            "form asking for a code"
            + (f" with a field named '{cfg.totp_field}'" if cfg.totp_field else "")
            + " — name the code field, or use 'Log in with a real browser'"
        )

    async def _authenticate_with_browser(self, engine: GuardedHttpEngine) -> AuthResult:
        """Log in the way a person does, in Chromium, and keep everything it stored."""
        from scanner.crawler.browser_login import browser_login

        cfg = self._config
        ok, detail, session = await browser_login(
            engine.scope,
            login_url=cfg.login_url,
            username=cfg.username,
            password=cfg.password,
            extra_fields=cfg.extra_fields,
            # The dataclass defaults are generic names; only an operator's own choice
            # is a hint worth honouring over what the page shows.
            username_field=None if cfg.username_field == "username" else cfg.username_field,
            password_field=None if cfg.password_field == "password" else cfg.password_field,
            cookies=cfg.cookies,
            success_contains=cfg.success_contains,
            failure_contains=cfg.failure_contains,
            otp_code=cfg.current_code if cfg.totp_secret else None,
            otp_field=cfg.totp_field,
        )
        if session is not None:
            session.install(engine)
            engine.browser_session = session
        engine.scope.audit.record(
            "session.authenticated", target=None, login_url=cfg.login_url,
            method="browser", success=ok, detail=detail,
        )
        return AuthResult(
            success=ok, status_code=None,
            cookies_captured=[c.get("name", "") for c in (session.cookies if session else [])],
            detail=detail,
        )

    async def _authenticate_with_cookie(self, engine: GuardedHttpEngine) -> AuthResult:
        cfg = self._config
        host = urlsplit(cfg.verify_url or cfg.login_url or "").hostname or ""
        pairs = _parse_cookie_header(cfg.session_cookie or "")
        for name, value in [*pairs, *cfg.cookies.items()]:
            engine.cookies.set(name, value, domain=jar_domain(host), path="/")
        if cfg.browser_state:
            from scanner.crawler.browser_login import session_from_text

            try:
                session = session_from_text(cfg.browser_state, cfg.verify_url or cfg.login_url)
            except ValueError as exc:
                return self._record(engine, False, None, f"saved browser session: {exc}")
            session.install(engine)
            engine.browser_session = session

        status: int | None = None
        ok = True
        detail = f"reused session ({len(pairs)} cookie(s))"
        if cfg.browser_state:
            kept = len(engine.browser_session.cookies)
            detail = f"reused a saved browser session ({kept} cookie(s))"
        if cfg.verify_url:
            try:
                r, refused = await self._land(
                    engine, await engine.get(cfg.verify_url), cfg.verify_url
                )
                status = r.status_code
                if refused is not None:
                    # The protected page sent us off to an address the scan may not
                    # reach (usually the sign-in page of an expired session).
                    ok, detail = False, (
                        f"the verify page redirected to {origin_of(refused) or 'elsewhere'}"
                        ", which this scan may not reach — the session may have expired"
                    )
                elif cfg.success_contains is not None:
                    ok = cfg.success_contains in r.text
                    detail = (
                        "logged in" if ok else "success text NOT found — cookie may be expired"
                    )
                elif cfg.failure_contains is not None:
                    ok = cfg.failure_contains not in r.text
                else:
                    ok, detail = status < 400, f"verify page returned {status}"
            except Exception as exc:  # noqa: BLE001
                ok, detail = False, f"could not verify session: {exc}"
        engine.scope.audit.record(
            "session.authenticated", target=None,
            login_url=cfg.verify_url or "session-cookie",
            success=ok, status_code=status, detail=detail,
        )
        return AuthResult(
            success=ok, status_code=status, cookies_captured=[n for n, _ in pairs], detail=detail
        )

    @staticmethod
    async def _land(engine: GuardedHttpEngine, resp, base_url: str):  # type: ignore[no-untyped-def]
        """``(response, refused)``: the page one redirect leads to, or the redirect
        itself with the URL scope refused to follow (``refused``), else None."""
        if resp.status_code in {301, 302, 303, 307, 308}:
            location = resp.headers.get("location")
            if location:
                target = urljoin(base_url, location)
                try:
                    return await engine.get(target), None
                except ScopeError:
                    return resp, target
                except Exception:  # noqa: BLE001 — keep the redirect response
                    pass
        return resp, None

    def _judge(self, status: int, body: str, new_cookies: list[str], *,
               page_url: str = "", login_paths: frozenset[str] = frozenset()
               ) -> tuple[bool, str]:
        cfg = self._config
        if cfg.success_contains is not None:
            ok = cfg.success_contains in body
            return ok, "success_contains matched" if ok else "success_contains not found"
        if cfg.failure_contains is not None:
            ok = cfg.failure_contains not in body
            return ok, "failure_contains absent" if ok else "failure_contains present"
        # Default: we're authenticated iff we're no longer looking at a login form.
        # A "new cookie" alone is unreliable — many apps (e.g. DVWA) set the session
        # cookie on the pre-login GET, so a successful login issues no *new* cookie.
        # For precision, set success_contains/verify_url on the login config.
        on_login_page = _shows_login_form(body, page_url, login_paths)
        if status < 400 and not on_login_page:
            return True, f"logged in (status {status})"
        if on_login_page:
            return False, (
                f"the login page came back again (status {status}) — the credentials "
                "were rejected, or the form needs a field that was not sent"
            )
        return False, f"the login request returned {status}"


#: Where a JSON login puts its token, in the order APIs most often use. ``token_type``
#: beside it (OAuth-style) names the scheme; otherwise it is a bearer token.
_TOKEN_KEYS = ("access_token", "accessToken", "token", "jwt", "id_token", "idToken")


def _json_body(resp) -> dict | None:  # type: ignore[no-untyped-def]
    """The response body as a JSON object, or None when it is not one."""
    text = resp.text or ""
    ctype = resp.headers.get("content-type", "").lower()
    if "json" not in ctype and not text.lstrip().startswith("{"):
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _bearer_from_login_response(resp) -> str | None:  # type: ignore[no-untyped-def]
    """An ``Authorization`` value for the token a JSON login handed back, or None.

    Looks at the top level and one envelope down (``data`` / ``result``), which is
    where FastAPI, Express, Django REST and Laravel logins put it.
    """
    data = _json_body(resp)
    if data is None:
        return None
    for obj in (data, data.get("data"), data.get("result")):
        if not isinstance(obj, dict):
            continue
        for key in _TOKEN_KEYS:
            token = obj.get(key)
            if isinstance(token, str) and token.strip():
                scheme = obj.get("token_type")
                scheme = scheme.strip() if isinstance(scheme, str) and scheme.strip() else "Bearer"
                if scheme.lower() == "bearer":
                    scheme = "Bearer"
                return f"{scheme} {token.strip()}"
    return None


def _request_uri(url: str) -> str:
    """The request-URI (path + query) a Digest response is computed over."""
    parts = urlsplit(url)
    uri = parts.path or "/"
    return f"{uri}?{parts.query}" if parts.query else uri


@dataclass(frozen=True)
class DigestLoginConfig:
    """Credentials for an HTTP Digest-protected app.

    ``login_url`` is a protected URL that returns a ``401`` Digest challenge when hit
    unauthenticated (the app root usually works). ``success_contains`` /
    ``failure_contains`` refine the success judgement beyond the status code.
    """

    login_url: str
    username: str
    password: str
    success_contains: str | None = None
    failure_contains: str | None = None


class DigestAuthenticator:
    """Authenticate to an HTTP Digest-protected app through the scope-guarded engine.

    :meth:`authenticate` performs the challenge-response handshake — fetch the
    challenge, compute the credentialed ``Authorization`` header, re-request — and
    reports whether the credentials were accepted, mirroring
    :class:`FormLoginAuthenticator`'s ``authenticate`` contract. Because Digest is
    per-request (the response is bound to the nonce, method and URI), the parsed
    challenge is retained and :meth:`authorization_for` recomputes a header for any
    later request line, so the caller can re-apply Digest across the scan.
    """

    def __init__(self, config: DigestLoginConfig) -> None:
        self._config = config
        self._challenge: dict[str, str] | None = None

    @property
    def challenge(self) -> dict[str, str] | None:
        return self._challenge

    def authorization_for(self, method: str, url: str) -> str | None:
        """A Digest ``Authorization`` header for ``method``/``url`` using the challenge
        captured at login, or None if no challenge has been seen yet."""
        if self._challenge is None:
            return None
        return digest_authorization(
            self._config.username,
            self._config.password,
            method,
            _request_uri(url),
            self._challenge,
        )

    async def authenticate(self, engine: GuardedHttpEngine) -> AuthResult:
        cfg = self._config
        # 1. Unauthenticated request → expect a 401 carrying the Digest challenge.
        try:
            initial = await engine.get(cfg.login_url)
        except Exception as exc:  # noqa: BLE001 — surface a clear failure, don't crash
            return self._record(engine, False, None, f"could not reach login URL: {exc}")
        challenge = parse_digest_challenge(initial.headers.get("www-authenticate", ""))
        if challenge is None:
            # No challenge. Either the URL is not Digest-protected or it is already
            # open; a 2xx means we can read it but there was nothing to authenticate.
            detail = "no Digest challenge on the login URL (WWW-Authenticate absent)"
            return self._record(engine, initial.status_code < 400, initial.status_code, detail)
        self._challenge = challenge

        # 2. Re-request with the computed credentialed Authorization header.
        header = digest_authorization(
            cfg.username, cfg.password, "GET", _request_uri(cfg.login_url), challenge
        )
        try:
            judged = await engine.get(cfg.login_url, headers={"Authorization": header})
        except Exception as exc:  # noqa: BLE001
            return self._record(engine, False, None, f"digest re-request failed: {exc}")

        success, detail = self._judge(judged.status_code, judged.text)
        return self._record(engine, success, judged.status_code, detail)

    def _judge(self, status: int, body: str) -> tuple[bool, str]:
        cfg = self._config
        if cfg.success_contains is not None:
            ok = cfg.success_contains in body
            return ok, "success_contains matched" if ok else "success_contains not found"
        if cfg.failure_contains is not None:
            ok = cfg.failure_contains not in body
            return ok, "failure_contains absent" if ok else "failure_contains present"
        # Default: a non-401/403, non-error status means the credentials were accepted.
        ok = status not in {401, 403} and status < 400
        return ok, f"status={status}"

    def _record(
        self, engine: GuardedHttpEngine, success: bool, status: int | None, detail: str
    ) -> AuthResult:
        engine.scope.audit.record(
            "session.authenticated",
            target=None,
            login_url=self._config.login_url,
            success=success,
            status_code=status,
            detail=f"digest: {detail}",
        )
        return AuthResult(
            success=success, status_code=status, cookies_captured=[], detail=detail
        )
