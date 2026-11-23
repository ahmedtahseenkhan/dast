"""A correctly built FastAPI app, on the framework's own defaults.

Signed-in pages (Starlette's signed session cookie), a per-session anti-CSRF token on
every form, typed and validated parameters (FastAPI answers a bad one with its own
422), parameterized SQL, auto-escaped templates, and records only their owner can see.
Nothing here is vulnerable on purpose: any Medium-or-above finding NovaScan reports
against it is a false positive.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import uuid
from datetime import date, timedelta
from typing import Annotated

from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from jinja2 import DictLoader, Environment, select_autoescape
from starlette.middleware.sessions import SessionMiddleware

DB = "/tmp/orders.db"
USERS = {"alice@example.com": "Precision-Pass-1", "bob@example.com": "Precision-Pass-2"}
SALT = b"precision-suite"


def _hash(password: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), SALT, 100_000).hex()


HASHES = {email: _hash(pw) for email, pw in USERS.items()}


def _seed() -> None:
    con = sqlite3.connect(DB)
    con.execute("drop table if exists orders")
    con.execute("create table orders (id integer primary key, public_id text, owner text, "
                "customer text, status text, placed date, note text)")
    start = date(2026, 1, 1)
    rows = []
    for i in range(1, 61):
        owner = "alice@example.com" if i % 2 else "bob@example.com"
        rows.append((i, str(uuid.uuid5(uuid.NAMESPACE_URL, f"order-{i}")), owner,
                     f"Customer {i}", ("open", "shipped", "closed")[i % 3],
                     (start + timedelta(days=i * 5)).isoformat(), ""))
    con.executemany("insert into orders values (?,?,?,?,?,?,?)", rows)
    con.commit()
    con.close()


_seed()

PAGES = {
    "base": """<!doctype html><html><head><title>{% block title %}Orders{% endblock %}</title>
</head><body><nav>{% if user %}<a href="/orders">Orders</a> <a href="/search">Search</a>
<form method="post" action="/logout"><input type="hidden" name="csrf_token" value="{{ csrf }}">
<button>Sign out</button></form>{% endif %}</nav><main>{% block body %}{% endblock %}</main>
</body></html>""",
    "login": """{% extends "base" %}{% block body %}<h1>Sign in</h1>
{% if error %}<p>{{ error }}</p>{% endif %}
<form method="post" action="/login"><input type="hidden" name="csrf_token" value="{{ csrf }}">
<input name="email" type="email"><input name="password" type="password">
<button>Sign in</button></form>{% endblock %}""",
    "orders": """{% extends "base" %}{% block body %}<h1>Orders</h1>
<form method="get" action="/orders"><input name="q" value="{{ q }}">
<select name="status"><option value="">any</option><option>open</option>
<option>shipped</option><option>closed</option></select>
<input name="from_date" type="date"><input name="to_date" type="date"><button>Filter</button></form>
<table>{% for o in orders %}<tr><td><a href="/orders/{{ o.id }}">{{ o.customer }}</a></td>
<td>{{ o.status }}</td><td>{{ o.placed }}</td></tr>{% endfor %}</table>
<a href="/orders?page={{ page + 1 }}">Next</a>{% endblock %}""",
    "order": """{% extends "base" %}{% block body %}<h1>{{ o.customer }}</h1>
<p>{{ o.status }} · {{ o.placed }}</p><p>{{ o.note }}</p>
<a href="/orders/{{ o.id }}/edit">Edit</a>{% endblock %}""",
    "edit": """{% extends "base" %}{% block body %}<h1>Edit {{ o.customer }}</h1>
<form method="post" action="/orders/{{ o.id }}">
<input type="hidden" name="csrf_token" value="{{ csrf }}">
<textarea name="note">{{ o.note }}</textarea><button>Save</button></form>{% endblock %}""",
    "search": """{% extends "base" %}{% block body %}<h1>Search</h1>
<form method="get" action="/search"><input name="q" value="{{ q }}"><button>Go</button></form>
<p>{{ results|length }} result(s) for "{{ q }}"</p><ul>{% for o in results %}
<li>{{ o.customer }}</li>{% endfor %}</ul>{% endblock %}""",
}
env = Environment(loader=DictLoader(PAGES), autoescape=select_autoescape(default=True))

app = FastAPI()  # the default: /docs, /redoc and /openapi.json are published
app.add_middleware(SessionMiddleware, secret_key=os.environ["SESSION_SECRET"], same_site="lax",
                   max_age=8 * 3600)


@app.middleware("http")
async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    return response


def _csrf(request: Request) -> str:
    token = request.session.get("csrf")
    if not token:
        token = request.session["csrf"] = secrets.token_urlsafe(32)
    return token


def _check_csrf(request: Request, token: str) -> None:
    if not hmac.compare_digest(token or "", request.session.get("csrf") or ""):
        raise HTTPException(status_code=403, detail="CSRF token missing or invalid")


def _render(request: Request, name: str, **ctx) -> HTMLResponse:  # type: ignore[no-untyped-def]
    html = env.get_template(name).render(user=request.session.get("user"),
                                         csrf=_csrf(request), **ctx)
    return HTMLResponse(html)


class _SignIn(Exception):
    pass


@app.exception_handler(_SignIn)
async def _to_login(request: Request, exc: _SignIn) -> RedirectResponse:
    return RedirectResponse("/login", status_code=303)


def page_user(request: Request) -> str:
    user = request.session.get("user")
    if not user:
        raise _SignIn()
    return user


def api_user(request: Request) -> str:
    user = request.session.get("user")
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user


def _rows(sql: str, args: tuple) -> list[dict]:
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute(sql, args).fetchall()]
    finally:
        con.close()


@app.get("/")
async def root(request: Request) -> RedirectResponse:
    return RedirectResponse("/orders" if request.session.get("user") else "/login", 303)


@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request) -> HTMLResponse:
    return _render(request, "login", error=None)


@app.post("/login")
async def login(request: Request, email: Annotated[str, Form()],
                password: Annotated[str, Form()], csrf_token: Annotated[str, Form()] = ""):
    _check_csrf(request, csrf_token)
    expected = HASHES.get(email.lower())
    if expected and hmac.compare_digest(expected, _hash(password)):
        request.session.clear()
        request.session["user"] = email.lower()
        return RedirectResponse("/orders", status_code=303)
    return _render(request, "login", error="Wrong email or password.")


@app.post("/logout")
async def logout(request: Request, csrf_token: Annotated[str, Form()] = ""):
    _check_csrf(request, csrf_token)
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


def _filters(owner: str, q: str, status: str, from_date: date | None,
             to_date: date | None) -> tuple[str, list]:
    where, args = ["owner = ?"], [owner]
    if q:
        where.append("customer like ?")
        args.append(f"%{q}%")
    if status:
        where.append("status = ?")
        args.append(status)
    if from_date:
        where.append("placed >= ?")
        args.append(from_date.isoformat())
    if to_date:
        where.append("placed <= ?")
        args.append(to_date.isoformat())
    return " and ".join(where), args


@app.get("/orders", response_class=HTMLResponse)
async def orders(request: Request, user: Annotated[str, Depends(page_user)],
                 q: Annotated[str, Query(max_length=100)] = "",
                 status: Annotated[str, Query(pattern="^(|open|shipped|closed)$")] = "",
                 from_date: date | None = None, to_date: date | None = None,
                 page: Annotated[int, Query(ge=1, le=1000)] = 1) -> HTMLResponse:
    where, args = _filters(user, q, status, from_date, to_date)
    rows = _rows(f"select * from orders where {where} order by id limit 20 offset ?",
                 (*args, (page - 1) * 20))
    return _render(request, "orders", orders=rows, q=q, page=page)


def _owned(order_id: int, user: str) -> dict:
    rows = _rows("select * from orders where id = ? and owner = ?", (order_id, user))
    if not rows:
        raise HTTPException(status_code=404, detail="Not found")
    return rows[0]


@app.get("/orders/{order_id}", response_class=HTMLResponse)
async def order(request: Request, order_id: int,
                user: Annotated[str, Depends(page_user)]) -> HTMLResponse:
    return _render(request, "order", o=_owned(order_id, user))


@app.get("/orders/{order_id}/edit", response_class=HTMLResponse)
async def edit(request: Request, order_id: int,
               user: Annotated[str, Depends(page_user)]) -> HTMLResponse:
    return _render(request, "edit", o=_owned(order_id, user))


@app.post("/orders/{order_id}")
async def update(request: Request, order_id: int, user: Annotated[str, Depends(page_user)],
                 note: Annotated[str, Form(max_length=500)] = "",
                 csrf_token: Annotated[str, Form()] = ""):
    _check_csrf(request, csrf_token)
    _owned(order_id, user)
    con = sqlite3.connect(DB)
    con.execute("update orders set note = ? where id = ? and owner = ?", (note, order_id, user))
    con.commit()
    con.close()
    return RedirectResponse(f"/orders/{order_id}", status_code=303)


@app.get("/search", response_class=HTMLResponse)
async def search(request: Request, user: Annotated[str, Depends(page_user)],
                 q: Annotated[str, Query(max_length=100)] = "") -> HTMLResponse:
    rows = _rows("select * from orders where owner = ? and customer like ? limit 20",
                 (user, f"%{q}%")) if q else []
    return _render(request, "search", q=q, results=rows)


@app.get("/api/orders")
async def api_orders(user: Annotated[str, Depends(api_user)],
                     status: Annotated[str, Query(pattern="^(|open|shipped|closed)$")] = "",
                     from_date: date | None = None, to_date: date | None = None,
                     limit: Annotated[int, Query(ge=1, le=100)] = 20,
                     offset: Annotated[int, Query(ge=0, le=10_000)] = 0) -> JSONResponse:
    where, args = _filters(user, "", status, from_date, to_date)
    rows = _rows(f"select public_id, customer, status, placed from orders where {where} "
                 "order by id limit ? offset ?", (*args, limit, offset))
    return JSONResponse({"items": rows, "limit": limit, "offset": offset})


@app.get("/api/orders/{public_id}")
async def api_order(public_id: uuid.UUID, user: Annotated[str, Depends(api_user)]):
    rows = _rows("select public_id, customer, status, placed, note from orders "
                 "where public_id = ? and owner = ?", (str(public_id), user))
    if not rows:
        raise HTTPException(status_code=404, detail="Not found")
    return rows[0]
