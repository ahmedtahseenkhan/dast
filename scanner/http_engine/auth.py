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
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from .engine import GuardedHttpEngine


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

# A password field means we're (still) looking at a login form — i.e. NOT logged in.
_LOGIN_FORM = re.compile(r"""<input[^>]*type=['"]?password""", re.IGNORECASE)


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


def _form_fields(html: str) -> dict[str, str]:
    """Every named field of the login form, with its default value — so we submit the
    form exactly as a browser would (hidden CSRF tokens, the submit button, etc.) and
    just override the username/password. This is what makes login work without the
    user hand-listing CSRF/extra fields (e.g. DVWA's user_token + Login button)."""
    soup = BeautifulSoup(html, "html.parser")
    forms = soup.find_all("form")
    form = next((f for f in forms if f.find("input", attrs={"type": "password"})), None)
    form = form or (forms[0] if forms else None)
    if form is None:
        return {}
    fields: dict[str, str] = {}
    for el in form.find_all(["input", "select", "textarea"]):
        name = el.get("name")
        if not name:
            continue
        kind = (el.get("type") or "").lower()
        if kind in {"checkbox", "radio"} and not el.has_attr("checked"):
            continue
        fields[name] = el.get("value") or ""
    return fields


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
        if cfg.session_cookie:
            return await self._authenticate_with_cookie(engine)

        # Seed any pre-login cookies (e.g. DVWA's security level) on the login host.
        if cfg.cookies:
            host = urlsplit(cfg.login_url).hostname or ""
            for name, value in cfg.cookies.items():
                engine.cookies.set(name, value, domain=host, path="/")

        form_defaults: dict[str, str] = {}
        if cfg.prefetch:
            # Best-effort: seed cookies and snapshot the login form's own fields
            # (hidden CSRF token, submit button, …) so we resubmit it complete.
            try:
                page = await engine.get(cfg.login_url)
                form_defaults = _form_fields(page.text)
            except Exception:  # noqa: BLE001 — prefetch is optional
                pass

        before = {c.name for c in engine.cookies.jar}
        # Submit the form as the browser would: its own fields, then our overrides.
        form = {
            **form_defaults,
            cfg.username_field: cfg.username,
            cfg.password_field: cfg.password,
            **cfg.extra_fields,
        }
        resp = await engine.post(cfg.login_url, data=form)

        after = [c.name for c in engine.cookies.jar]
        new_cookies = [c for c in after if c not in before]

        # Judge against a protected page if given (login often 302s to an empty body).
        judged = resp
        if cfg.verify_url:
            try:
                judged = await engine.get(cfg.verify_url)
            except Exception:  # noqa: BLE001 — fall back to the login response
                pass
        # Follow one redirect so we judge the real landing page, not an empty 302 —
        # a failed login usually 302s back to the login form.
        judged = await self._follow_once(engine, judged, cfg.verify_url or cfg.login_url)
        success, detail = self._judge(judged.status_code, judged.text, new_cookies)
        engine.scope.audit.record(
            "session.authenticated",
            target=None,
            login_url=cfg.login_url,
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

    async def _authenticate_with_cookie(self, engine: GuardedHttpEngine) -> AuthResult:
        cfg = self._config
        host = urlsplit(cfg.verify_url or cfg.login_url or "").hostname or ""
        pairs = _parse_cookie_header(cfg.session_cookie or "")
        for name, value in [*pairs, *cfg.cookies.items()]:
            engine.cookies.set(name, value, domain=host, path="/")

        status: int | None = None
        ok = True
        detail = f"reused session ({len(pairs)} cookie(s))"
        if cfg.verify_url:
            try:
                r = await self._follow_once(
                    engine, await engine.get(cfg.verify_url), cfg.verify_url
                )
                status = r.status_code
                if cfg.success_contains is not None:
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
    async def _follow_once(engine: GuardedHttpEngine, resp, base_url: str):  # type: ignore[no-untyped-def]
        if resp.status_code in {301, 302, 303, 307, 308}:
            location = resp.headers.get("location")
            if location:
                try:
                    return await engine.get(urljoin(base_url, location))
                except Exception:  # noqa: BLE001 — keep the redirect response
                    pass
        return resp

    def _judge(self, status: int, body: str, new_cookies: list[str]) -> tuple[bool, str]:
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
        on_login_page = _LOGIN_FORM.search(body) is not None
        ok = status < 400 and not on_login_page
        return ok, f"status={status}, still_on_login_page={on_login_page}"
