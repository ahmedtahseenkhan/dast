"""Benchmark endpoints for access control, sessions and tokens.

Two identities sign in with a bearer token: ``alice`` (an administrator, the scan's
primary identity) and ``bob`` (an ordinary member, the scan's second identity). The
vulnerable endpoints forget an authorization or a session binding; the safe twins
enforce it; the ``precision`` endpoints reproduce what produced false findings on
client scans — a page both identities are offered (Breeze's /dashboard), a 200 that
refuses in words, a public catalogue, a per-session CSRF token, a framework-defended
form (Next.js server actions).

INTENTIONALLY VULNERABLE. Bind to localhost only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import secrets

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

router = APIRouter()

_ROLES = {"alice": "admin", "bob": "member"}


def _user(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    name = auth.removeprefix("Bearer ").strip()
    return name if name in _ROLES else None


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(f"<html><head><title>{title}</title></head><body><h1>{title}</h1>"
                        f"{body}</body></html>", status_code=status)


# ================================================================ IDOR / BOLA
_ORDERS = {
    "1001": {"owner": "alice", "item": "Rack server R740", "total": "12,400.00 USD",
             "ship_to": "Alice Admin, 4 Harbour Rd"},
    "2002": {"owner": "bob", "item": "Desk lamp", "total": "39.00 USD",
             "ship_to": "Bob Builder, 9 Quarry Ln"},
}


def _order_page(order_id: str, order: dict) -> HTMLResponse:
    return _page(f"Order {order_id}",
                 f"<p>Item: {html.escape(order['item'])}</p><p>Total: {order['total']}</p>"
                 f"<p>Ship to: {html.escape(order['ship_to'])}</p>")


@router.get("/idor/vuln/order", response_class=HTMLResponse)
def idor_vuln(request: Request, order_id: str = "1001") -> HTMLResponse:
    if _user(request) is None:
        return _page("Sign in", "<p>Please sign in.</p>", 401)
    order = _ORDERS.get(order_id)
    if order is None:
        return _page("Not found", "<p>No such order.</p>", 404)
    return _order_page(order_id, order)  # any signed-in user may read any order


@router.get("/idor/safe/order", response_class=HTMLResponse)
def idor_safe(request: Request, order_id: str = "1001") -> HTMLResponse:
    user = _user(request)
    if user is None:
        return _page("Sign in", "<p>Please sign in.</p>", 401)
    order = _ORDERS.get(order_id)
    if order is None or order["owner"] != user:
        return _page("Not found", "<p>No such order.</p>", 404)  # no existence oracle
    return _order_page(order_id, order)


_PRODUCTS = {"1001": ("Rack server R740", "A 2U rack server with dual sockets and 24 bays.")}


@router.get("/idor/precision/product", response_class=HTMLResponse)
def idor_precision_public(request: Request, id: str = "1001") -> HTMLResponse:  # noqa: A002
    # A public catalogue: every visitor, signed in or not, sees the same product. Two
    # identities reading it alike is the design, not a broken authorization.
    product = _PRODUCTS.get(id)
    if product is None:
        return _page("Not found", "<p>No such product.</p>", 404)
    return _page(product[0], f"<p>{product[1]}</p><p>Price on request.</p>")


# ============================================== vertical privilege escalation
def _nav(user: str | None, admin_href: str | None, shared_href: str) -> str:
    links = [f'<a href="{shared_href}">Dashboard</a>', '<a href="/account">Account</a>']
    if admin_href and user and _ROLES[user] == "admin":
        links.append(f'<a href="{admin_href}">Admin console</a>')
    return "<nav>" + " | ".join(links) + "</nav>"


_ADMIN_BODY = ("<p>Admin console</p><table><tr><th>User</th><th>Role</th></tr>"
               "<tr><td>alice</td><td>admin</td></tr><tr><td>bob</td><td>member</td></tr>"
               "</table><form><button>Reset all passwords</button></form>")


def _home(request: Request, prefix: str, admin: bool) -> HTMLResponse:
    user = _user(request)
    if user is None:
        return _page("Sign in", "<p>Please sign in.</p>", 401)
    nav = _nav(user, f"{prefix}/admin" if admin else None, f"{prefix}/dashboard")
    return _page("Home", f"{nav}<p>Welcome back, {user}.</p>")


@router.get("/priv/vuln/home", response_class=HTMLResponse)
def priv_vuln_home(request: Request) -> HTMLResponse:
    return _home(request, "/priv/vuln", admin=True)


@router.get("/priv/vuln/admin", response_class=HTMLResponse)
def priv_vuln_admin(request: Request) -> HTMLResponse:
    # Linked only for admins, but the handler checks only that someone is signed in.
    if _user(request) is None:
        return _page("Sign in", "<p>Please sign in.</p>", 401)
    return _page("Admin", _ADMIN_BODY)


@router.get("/priv/safe/home", response_class=HTMLResponse)
def priv_safe_home(request: Request) -> HTMLResponse:
    return _home(request, "/priv/safe", admin=True)


@router.get("/priv/safe/admin", response_class=HTMLResponse)
def priv_safe_admin(request: Request) -> HTMLResponse:
    user = _user(request)
    if user is None:
        return _page("Sign in", "<p>Please sign in.</p>", 401)
    if _ROLES[user] != "admin":
        return _page("Forbidden", "<p>Forbidden.</p>", 403)
    return _page("Admin", _ADMIN_BODY)


@router.get("/priv/precision/peer/home", response_class=HTMLResponse)
def priv_peer_home(request: Request) -> HTMLResponse:
    # Both identities are offered the dashboard; reaching it is not an escalation
    # (Breeze /dashboard, precision suite 2026-11-22).
    return _home(request, "/priv/precision/peer", admin=False)


@router.get("/priv/precision/peer/dashboard", response_class=HTMLResponse)
def priv_peer_dashboard(request: Request) -> HTMLResponse:
    user = _user(request)
    if user is None:
        return _page("Sign in", "<p>Please sign in.</p>", 401)
    return _page("Dashboard", "<p>Your projects: Apollo, Gemini.</p><p>No alerts today.</p>"
                 "<p>Storage used: 2.1 GB of 10 GB.</p>")


@router.get("/priv/precision/refuse/home", response_class=HTMLResponse)
def priv_refuse_home(request: Request) -> HTMLResponse:
    return _home(request, "/priv/precision/refuse", admin=True)


@router.get("/priv/precision/refuse/admin", response_class=HTMLResponse)
def priv_refuse_admin(request: Request) -> HTMLResponse:
    # A Next.js-style app that refuses with a 200 page in words.
    user = _user(request)
    if user is None:
        return _page("Sign in", "<p>Please sign in.</p>", 401)
    if _ROLES[user] != "admin":
        return _page("Admin", "<p>Only workspace owners and admins can manage members.</p>"
                     "<p>Ask an administrator to change your role.</p>")
    return _page("Admin", _ADMIN_BODY)


# ===================================================== anti-CSRF token (passive)
_PROFILE_FIELDS = ('<input name="display_name" value="Alice">'
                   '<input name="email" value="alice@corp.test">')


@router.get("/csrf/vuln", response_class=HTMLResponse)
def csrf_vuln() -> HTMLResponse:
    return _page("Profile", f'<form method="post" action="/profile">{_PROFILE_FIELDS}'
                 "<button>Save</button></form>")


@router.get("/csrf/safe", response_class=HTMLResponse)
def csrf_safe() -> HTMLResponse:
    token = secrets.token_hex(16)
    return _page("Profile", f'<form method="post" action="/profile">'
                 f'<input type="hidden" name="csrf_token" value="{token}">{_PROFILE_FIELDS}'
                 "<button>Save</button></form>")


@router.get("/csrf/precision/next-action", response_class=HTMLResponse)
def csrf_precision_next_action() -> HTMLResponse:
    # A Next.js server action: the framework rejects a cross-origin submission by its
    # Origin header; there is no token field (19 false findings on one app's Sign-out).
    return _page("Home", '<form method="post" action="">'
                 '<input type="hidden" name="$ACTION_ID_7f3a9c2e41b0">'
                 "<button>Sign out</button></form>")


@router.get("/csrf/get-password", response_class=HTMLResponse)
def csrf_get_password() -> HTMLResponse:
    # The password change is a GET form with no token: a link or <img> on any site
    # changes it (DVWA's CSRF exercise).
    return _page("Change password", '<form method="get" action="/account/password">'
                 '<input type="password" name="password_new">'
                 '<input type="password" name="password_conf">'
                 "<button>Change</button></form>")


@router.get("/csrf/precision/get-search", response_class=HTMLResponse)
def csrf_precision_get_search() -> HTMLResponse:
    # A GET search form changes no state.
    return _page("Search", '<form method="get" action="/search"><input name="q">'
                 "<button>Search</button></form>")


# ======================================= anti-CSRF token bound to the session
_STATIC_TOKEN = "a91f3c0e77b2d4f6"
_SESSION_KEY = b"benchmark-session-key"


def _token_form(token: str) -> str:
    return (f'<form method="post" action="/settings">'
            f'<input type="hidden" name="csrf_token" value="{token}">'
            '<input name="timezone" value="UTC"><button>Save</button></form>')


@router.get("/csrf-token/vuln", response_class=HTMLResponse)
def csrf_token_vuln() -> HTMLResponse:
    # One token, hard-coded, for every visitor.
    return _page("Settings", _token_form(_STATIC_TOKEN))


@router.get("/csrf-token/safe", response_class=HTMLResponse)
def csrf_token_safe(request: Request) -> HTMLResponse:
    # Laravel/Django/Rails shape: one token per session, minted with the session.
    sid = request.cookies.get("bench_session") or secrets.token_hex(16)
    token = hmac.new(_SESSION_KEY, sid.encode(), hashlib.sha256).hexdigest()[:32]
    response = _page("Settings", _token_form(token))
    response.set_cookie("bench_session", sid, httponly=True, samesite="lax")
    return response


# ======================================================== JWT signature check
_JWT_SECRET = "kT9#vQ2$wX8!bench-signing-key-not-in-any-wordlist-6f1e0a"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue_token(sub: str) -> str:
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = _b64(json.dumps({"sub": sub, "role": _ROLES[sub]}, separators=(",", ":")).encode())
    signing_input = f"{header}.{claims}"
    sig = hmac.new(_JWT_SECRET.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64(sig)}"


def _claims(token: str, verify: bool) -> dict | None:
    try:
        header_b64, claims_b64, sig_b64 = token.split(".")
        header = json.loads(_unb64(header_b64))
        claims = json.loads(_unb64(claims_b64))
    except (ValueError, json.JSONDecodeError):
        return None
    if verify:
        if header.get("alg") != "HS256":
            return None
        expected = hmac.new(_JWT_SECRET.encode(), f"{header_b64}.{claims_b64}".encode(),
                            hashlib.sha256).digest()
        try:
            if not hmac.compare_digest(expected, _unb64(sig_b64)):
                return None
        except ValueError:
            return None
    return claims if isinstance(claims, dict) else None


def _me(token: str, verify: bool) -> HTMLResponse:
    claims = _claims(token, verify)
    sub = claims.get("sub") if claims else None
    if sub not in _ROLES:
        return _page("Unauthorized", "<p>Invalid or expired session.</p>", 401)
    return _page("Account", f"<p>Signed in as {sub} ({_ROLES[sub]}).</p>"
                 "<p>Plan: Business. Seats: 25.</p>")


@router.get("/jwt/vuln/me", response_class=HTMLResponse)
def jwt_vuln(token: str = "") -> HTMLResponse:
    # Decodes the claims and trusts them: jwt.decode(token, options={"verify_signature": False}).
    return _me(token, verify=False)


@router.get("/jwt/safe/me", response_class=HTMLResponse)
def jwt_safe(token: str = "") -> HTMLResponse:
    return _me(token, verify=True)
