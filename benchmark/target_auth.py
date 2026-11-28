"""Benchmark endpoints for sign-in (username enumeration, lockout) and CORS.

The login forms behave like a modern framework's: every render carries a fresh
anti-CSRF token, the page may ship lockout wording in its own markup ("too many failed
attempts will lock your account"), and each account locks after five failures unless
the case is the one that forgets to. Those details are what separate a check that works
on a hand-written demo from one that works on Laravel, Django or Rails.

Each login keeps its failure counts in memory; the harness calls :func:`reset` before a
run so results do not depend on what an earlier run left behind.

INTENTIONALLY VULNERABLE. Bind to localhost only.
"""

from __future__ import annotations

import html
import secrets
from collections import defaultdict

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

router = APIRouter()


async def form_fields(request: Request) -> dict[str, str]:
    """The urlencoded form body. Parsed directly: Starlette's ``request.form()`` needs
    python-multipart, which the scanner does not depend on."""
    from urllib.parse import parse_qsl

    body = (await request.body()).decode("utf-8", "replace")
    return dict(parse_qsl(body, keep_blank_values=True))

_ACCOUNTS = {"admin": "Corr3ct-H0rse-Battery", "editor": "Staple-9-Gun-Ridge"}
_LOCK_AFTER = 5
_failures: dict[str, defaultdict[str, int]] = defaultdict(lambda: defaultdict(int))


def reset() -> None:
    _failures.clear()
    _reset_counts.clear()
    _reset_token_counter[0] = 100000


_FURNITURE = "<p class=hint>Too many failed attempts will lock your account.</p>"


def _login_page(action: str, message: str = "", status: int = 200) -> HTMLResponse:
    token = secrets.token_urlsafe(24)  # fresh on every render, as frameworks do
    note = f"<p class=error>{message}</p>" if message else ""
    return HTMLResponse(
        f"<html><body><h1>Sign in</h1>{_FURNITURE}{note}"
        f'<form method="post" action="{action}">'
        f'<input type="hidden" name="_token" value="{token}">'
        '<input type="text" name="username"><input type="password" name="password">'
        "<button>Sign in</button></form></body></html>",
        status_code=status,
    )


async def _attempt(request: Request, key: str, action: str, *, enumerates: bool,
                   locks: bool, lock_as_200: bool = False, echo_user: bool = False):  # type: ignore[no-untyped-def]
    form = await form_fields(request)
    user = str(form.get("username", ""))
    password = str(form.get("password", ""))
    counts = _failures[key]
    if locks and counts[user] >= _LOCK_AFTER:
        if lock_as_200:
            return _login_page(action, "Your account is locked. Try again in 15 minutes.")
        return HTMLResponse("<html><body><p>Too many requests.</p></body></html>",
                            status_code=429, headers={"Retry-After": "1"})
    if _ACCOUNTS.get(user) == password:
        return HTMLResponse("<html><body><h1>Dashboard</h1></body></html>")
    counts[user] += 1
    if enumerates:
        message = ("Incorrect password." if user in _ACCOUNTS
                   else "No account exists with that username.")
    elif echo_user:
        message = (f"We could not sign in {html.escape(user)}. "
                   "Check the username and password.")
    else:
        message = "Invalid username or password."
    return _login_page(action, message)


# ------------------------------------------------------- username enumeration
@router.get("/auth/enum/vuln/login", response_class=HTMLResponse)
def enum_vuln_page() -> HTMLResponse:
    return _login_page("/auth/enum/vuln/login")


@router.post("/auth/enum/vuln/login", response_class=HTMLResponse)
async def enum_vuln_post(request: Request) -> HTMLResponse:
    # Says whether the account exists. Locks after five failures, so it is not also
    # a missing-lockout case.
    return await _attempt(request, "enum-vuln", "/auth/enum/vuln/login",
                          enumerates=True, locks=True)


@router.get("/auth/enum/safe/login", response_class=HTMLResponse)
def enum_safe_page() -> HTMLResponse:
    return _login_page("/auth/enum/safe/login")


@router.post("/auth/enum/safe/login", response_class=HTMLResponse)
async def enum_safe_post(request: Request) -> HTMLResponse:
    return await _attempt(request, "enum-safe", "/auth/enum/safe/login",
                          enumerates=False, locks=True)


@router.get("/auth/enum/precision/echo/login", response_class=HTMLResponse)
def enum_echo_page() -> HTMLResponse:
    return _login_page("/auth/enum/precision/echo/login")


@router.post("/auth/enum/precision/echo/login", response_class=HTMLResponse)
async def enum_echo_post(request: Request) -> HTMLResponse:
    # One message for every account, but it names the username that was typed.
    return await _attempt(request, "enum-echo", "/auth/enum/precision/echo/login",
                          enumerates=False, locks=True, echo_user=True)


# ------------------------------------------------------------- lockout
@router.get("/auth/lockout/vuln/login", response_class=HTMLResponse)
def lockout_vuln_page() -> HTMLResponse:
    return _login_page("/auth/lockout/vuln/login")


@router.post("/auth/lockout/vuln/login", response_class=HTMLResponse)
async def lockout_vuln_post(request: Request) -> HTMLResponse:
    # Never locks, never slows down — despite the warning in its own markup.
    return await _attempt(request, "lockout-vuln", "/auth/lockout/vuln/login",
                          enumerates=False, locks=False)


@router.get("/auth/lockout/safe/login", response_class=HTMLResponse)
def lockout_safe_page() -> HTMLResponse:
    return _login_page("/auth/lockout/safe/login")


@router.post("/auth/lockout/safe/login", response_class=HTMLResponse)
async def lockout_safe_post(request: Request) -> HTMLResponse:
    return await _attempt(request, "lockout-safe", "/auth/lockout/safe/login",
                          enumerates=False, locks=True)


@router.get("/auth/lockout/precision/locked-200/login", response_class=HTMLResponse)
def lockout_200_page() -> HTMLResponse:
    return _login_page("/auth/lockout/precision/locked-200/login")


@router.post("/auth/lockout/precision/locked-200/login", response_class=HTMLResponse)
async def lockout_200_post(request: Request) -> HTMLResponse:
    # Locks, but says so on an ordinary 200 login page rather than with a 429.
    return await _attempt(request, "lockout-200", "/auth/lockout/precision/locked-200/login",
                          enumerates=False, locks=True, lock_as_200=True)


# ====================================================================== CORS
_PROFILE = {"user": "alice", "email": "alice@corp.test", "api_key_last4": "9f2c"}
_TRUSTED = {"https://app.corp.test"}


@router.get("/cors/vuln/api/me")
def cors_vuln(request: Request) -> JSONResponse:
    # Echoes any Origin and allows credentials: any site can read the user's profile.
    origin = request.headers.get("origin", "")
    headers = {"Access-Control-Allow-Credentials": "true", "Vary": "Origin"}
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
    return JSONResponse(_PROFILE, headers=headers)


@router.get("/cors/null/api/me")
def cors_null(request: Request) -> JSONResponse:
    # Trusts the 'null' origin (sandboxed iframes, file://) with credentials.
    headers = {"Vary": "Origin"}
    origin = request.headers.get("origin", "")
    if origin == "null" or origin in _TRUSTED:
        headers |= {"Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true"}
    return JSONResponse(_PROFILE, headers=headers)


@router.get("/cors/safe/api/me")
def cors_safe(request: Request) -> JSONResponse:
    # Exact allow-list; anything else gets no CORS headers at all.
    headers = {"Vary": "Origin"}
    origin = request.headers.get("origin", "")
    if origin in _TRUSTED:
        headers |= {"Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true"}
    return JSONResponse(_PROFILE, headers=headers)


# ============================================================ password reset
_GENERIC = "If an account exists for that address, we have sent a reset link."
_reset_counts: dict[str, int] = defaultdict(int)
_reset_token_counter = [100000]


def _reset_page(action: str, message: str = "", status: int = 200,
                headers: dict | None = None) -> HTMLResponse:
    token = secrets.token_urlsafe(24)
    note = f"<p class=notice>{message}</p>" if message else ""
    return HTMLResponse(
        f"<html><body><h1>Forgot your password?</h1>{note}"
        f'<form method="post" action="{action}">'
        f'<input type="hidden" name="_token" value="{token}">'
        '<input type="email" name="email"><button>Send reset link</button></form>'
        "</body></html>", status_code=status, headers=headers)


async def _reset(request: Request, kind: str) -> HTMLResponse:
    action = f"/reset/{kind}/forgot"
    email = (await form_fields(request)).get("email", "")
    throttles = kind in {"safe", "echo"}
    key = f"{kind}:{email.lower()}"
    _reset_counts[key] += 1
    if throttles and _reset_counts[key] > 3:
        return HTMLResponse("<html><body><p>Please wait before asking again.</p></body></html>",
                            status_code=429, headers={"Retry-After": "1"})
    if kind == "enum":
        exists = email.lower().startswith("admin@")
        return _reset_page(action, "We sent a reset link to your inbox." if exists
                           else "No account is registered with that email address.")
    if kind == "token":
        # The reset link — with a token that counts up — is shown on the page.
        _reset_token_counter[0] += 1
        return _reset_page(action, f'{_GENERIC} <a href="/reset/confirm?token='
                           f'{_reset_token_counter[0]}">Continue</a>')
    if kind == "host":
        # The emailed link is built from the request's Host, and the page repeats it.
        host = request.headers.get("x-forwarded-host") or request.headers.get("host", "")
        return _reset_page(action, f"{_GENERIC} The link points to https://"
                           f"{html.escape(host)}/reset/confirm.")
    if kind == "echo":
        return _reset_page(action, f"If an account exists for {html.escape(email)}, "
                           "we have sent a reset link.")
    return _reset_page(action, _GENERIC)


def _reset_routes(kind: str) -> None:
    path = f"/reset/{kind}/forgot"

    async def page() -> HTMLResponse:
        return _reset_page(path)

    async def post(request: Request) -> HTMLResponse:
        return await _reset(request, kind)

    router.add_api_route(path, page, methods=["GET"], response_class=HTMLResponse)
    router.add_api_route(path, post, methods=["POST"], response_class=HTMLResponse)


for _kind in ("enum", "token", "host", "safe", "echo"):
    _reset_routes(_kind)
