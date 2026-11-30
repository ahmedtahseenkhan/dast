"""A labeled benchmark target: matched vulnerable and safe endpoints per category.

The point of a true-positive/false-positive benchmark is the *pairs*. For each
vulnerability class there is a ``/vuln`` endpoint that is genuinely exploitable and a
``/safe`` endpoint that takes the same input and defends it correctly. A good scanner
flags every ``/vuln`` (true positives, high recall) and no ``/safe`` (no false
positives, high precision). Measuring only vulnerable endpoints tells you nothing
about precision — the number that decides whether a customer trusts the report.

The safe endpoints defend the way real code does — parameterised-style echo,
context-correct output encoding, path canonicalisation, scheme allowlisting — so a
false positive here means the scanner would have cried wolf on correct code.

INTENTIONALLY VULNERABLE. Bind to localhost only. This is the same category of file
as ``tests/targets/vulnapp.py`` and must never be deployed.
"""

from __future__ import annotations

import html
import os
import re
from urllib.parse import unquote, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

app = FastAPI()

_HTML = {"content-type": "text/html"}


# --------------------------------------------------------------------- SQLi
@app.get("/sqli/vuln", response_class=HTMLResponse)
def sqli_vuln(id: str = "1") -> HTMLResponse:
    # Unbalanced quote breaks the query and surfaces the DB error — error-based SQLi.
    if id.count("'") % 2 == 1:
        return HTMLResponse(
            f"You have an error in your SQL syntax; check the manual near '{id}'"
        )
    return HTMLResponse(f"<html><body>Item {html.escape(id)}: Widget</body></html>")


@app.get("/sqli/safe", response_class=HTMLResponse)
def sqli_safe(id: str = "1") -> HTMLResponse:
    # Parameterised: the input is treated as data. A quote changes nothing observable,
    # and the value is echoed encoded so it cannot become XSS either.
    return HTMLResponse(f"<html><body>Item {html.escape(id)}: Widget</body></html>")


_LOGIN_USERS = {"admin", "editor"}


def _login_query_seconds(user: str) -> float:
    """How long MySQL would block running ``SELECT id FROM users WHERE user='<user>'``
    with ``user`` spliced in unescaped. A SLEEP inside a subquery/derived table runs
    once while FROM resolves, whatever matches; a bare ``AND SLEEP(n)`` runs only per
    row the WHERE matches. Capped so a hostile value cannot hang the benchmark."""
    m = re.search(r"(?i)sleep\(\s*(\d+)", user)
    if not m:
        return 0.0
    seconds = min(int(m.group(1)), 5)
    if re.search(r"(?i)select[^)]*sleep\(", user):
        return float(seconds)
    return float(seconds) if user.split("'", 1)[0] in _LOGIN_USERS else 0.0


@app.get("/sqli/blind/vuln", response_class=HTMLResponse)
def sqli_blind_vuln(user: str = "guest") -> HTMLResponse:
    # Blind, time-based only: the page never shows an error or the query's result, and
    # the injected username matches no row — the shape of a client's staff login. Only a
    # row-independent sleep payload reveals it. (Sync endpoint: runs in a worker thread,
    # so the sleep does not block the event loop.)
    import time

    delay = _login_query_seconds(user)
    if delay:
        time.sleep(delay)
    return HTMLResponse("<html><body>Invalid username or password.</body></html>")


@app.get("/sqli/blind/safe", response_class=HTMLResponse)
def sqli_blind_safe(user: str = "guest") -> HTMLResponse:
    # Parameterised: the username is bound as data, so no payload ever executes.
    return HTMLResponse("<html><body>Invalid username or password.</body></html>")


@app.post("/sqli/blind-post/vuln")
async def sqli_blind_post_vuln(request: Request) -> JSONResponse:
    # The blind flaw above, in a POST form field answered with JSON the way a PHP login
    # handler does: the page is one constant answer, only the timing differs.
    import asyncio

    from .target_auth import form_fields

    fields = await form_fields(request)
    delay = _login_query_seconds(fields.get("username", ""))
    if delay:
        await asyncio.sleep(delay)
    return JSONResponse({"msg": "Username Or Password incorrect", "msg_code": 1})


@app.post("/sqli/blind-post/safe")
async def sqli_blind_post_safe(request: Request) -> JSONResponse:
    from .target_auth import form_fields

    await form_fields(request)  # bound as data: nothing in it ever executes
    return JSONResponse({"msg": "Username Or Password incorrect", "msg_code": 1})


# ------------------------------------------------------------- reflected XSS
@app.get("/xss/html/vuln", response_class=HTMLResponse)
def xss_html_vuln(q: str = "") -> str:
    return f"<html><body>Results for {q}</body></html>"


@app.get("/xss/html/safe", response_class=HTMLResponse)
def xss_html_safe(q: str = "") -> str:
    return f"<html><body>Results for {html.escape(q)}</body></html>"


@app.get("/xss/attr/vuln", response_class=HTMLResponse)
def xss_attr_vuln(q: str = "") -> str:
    return f'<html><body><input type="text" value="{q}"></body></html>'


@app.get("/xss/attr/safe", response_class=HTMLResponse)
def xss_attr_safe(q: str = "") -> str:
    return f'<html><body><input type="text" value="{html.escape(q, quote=True)}"></body></html>'


@app.get("/xss/js/vuln", response_class=HTMLResponse)
def xss_js_vuln(q: str = "") -> str:
    return f'<html><body><script>var term = "{q}";</script></body></html>'


@app.get("/xss/js/safe", response_class=HTMLResponse)
def xss_js_safe(q: str = "") -> str:
    # Encode the characters that could break out of the JS string context.
    safe = q.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\u003c")
    return f'<html><body><script>var term = "{safe}";</script></body></html>'


@app.get("/xss/filter/vuln", response_class=HTMLResponse)
def xss_filter_vuln(q: str = "") -> str:
    # A naive blocklist strips "<script" but nothing else — the classic incomplete
    # filter. A context-aware scanner still breaks out with <svg>/<img>, which is
    # exactly the coverage the context-aware XSS work added.
    filtered = re.sub(r"<script", "", q, flags=re.IGNORECASE)
    return f"<html><body>Results for {filtered}</body></html>"


@app.get("/xss/filter/safe", response_class=HTMLResponse)
def xss_filter_safe(q: str = "") -> str:
    # Strips the angle brackets entirely, so no tag can be introduced in HTML text —
    # a crude but effective defence that must not be flagged.
    return f"<html><body>Results for {q.replace('<', '').replace('>', '')}</body></html>"


# ------------------------------------------------------------ path traversal
@app.get("/path/vuln", response_class=PlainTextResponse)
def path_vuln(file: str = "readme.txt") -> str:
    dec = unquote(file)
    if "etc/passwd" in dec or "../" in dec or "..%2f" in file.lower():
        return "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin/nologin"
    return f"Contents of {file}"


@app.get("/path/safe", response_class=PlainTextResponse)
def path_safe(file: str = "readme.txt") -> str:
    # Canonicalise and take the basename: traversal sequences cannot escape the dir.
    name = os.path.basename(unquote(file)).replace("..", "")
    return f"Contents of {name}"


# --------------------------------------------------------- command injection
def _fake_shell(cmd: str) -> str:
    """Emulate a shell just enough to reveal injection: split on separators, run any
    ``echo``, and evaluate a single ``$((a*b))`` so an injected expression shows a
    computed value. Output is HTML-escaped by the caller so this endpoint is
    vulnerable to command injection only, not incidentally to XSS."""
    subcommands = re.split(r";|\|\||&&|\||&|\n|`", cmd)
    out = []
    for sub in subcommands:
        m = re.search(r"echo\s+(.+)", sub)
        if not m:
            continue
        text = re.sub(
            r"\$\(\((\d+)\*(\d+)\)\)", lambda g: str(int(g[1]) * int(g[2])), m.group(1)
        )
        out.append(text)
    return "\n".join(out) if out else "ping: 1 packets transmitted, 1 received"


@app.get("/cmd/vuln", response_class=HTMLResponse)
def cmd_vuln(host: str = "localhost") -> HTMLResponse:
    # Escape the shell output so a reflected XSS payload cannot also fire here — the
    # only thing this endpoint is vulnerable to is the command execution.
    return HTMLResponse(f"<pre>{html.escape(_fake_shell(f'ping -c1 {host}'))}</pre>")


@app.get("/cmd/safe", response_class=HTMLResponse)
def cmd_safe(host: str = "localhost") -> HTMLResponse:
    # Allowlist validation: the host is passed to the command as a single argument
    # with no shell involved, and — like a real ping endpoint — the response shows the
    # command's *output*, not the input echoed back. Nothing attacker-controlled is
    # reflected, which is what a correctly-written handler does.
    ok = re.fullmatch(r"[A-Za-z0-9._-]+", host) is not None
    if not ok:
        return HTMLResponse("<pre>invalid host</pre>", status_code=400)
    return HTMLResponse("<pre>1 packets transmitted, 1 received, 0% packet loss</pre>")


# ------------------------------------------------------------------- SSTI
def _render(template: str) -> str:
    template = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}",
                      lambda m: str(int(m[1]) * int(m[2])), template)
    return re.sub(r"\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}",
                  lambda m: str(int(m[1]) * int(m[2])), template)


@app.get("/ssti/vuln", response_class=HTMLResponse)
def ssti_vuln(name: str = "Guest") -> HTMLResponse:
    # Escape first, THEN render: the SSTI probe (``{{7*7}}``) carries no HTML-special
    # characters so it survives escaping and still evaluates, while an XSS breakout
    # payload is neutralised — so this endpoint is vulnerable to SSTI only.
    return HTMLResponse(f"<html><body>Hello {_render(html.escape(name))}</body></html>")


@app.get("/ssti/safe", response_class=HTMLResponse)
def ssti_safe(name: str = "Guest") -> HTMLResponse:
    # The input is data, never part of the template — no evaluation.
    return HTMLResponse(f"<html><body>Hello {html.escape(name)}</body></html>")


# --------------------------------------------------------------- open redirect
@app.get("/redirect/vuln")
def redirect_vuln(url: str = "/") -> HTMLResponse:
    location = url.splitlines()[0] if url else "/"
    return HTMLResponse("", status_code=302, headers={"location": location})


_ALLOWED_REDIRECTS = ("https://github.com/acme/app", "https://blog.acme.test/")


@app.get("/redirect/allowlist-substring")
def redirect_allowlist_substring(to: str = "https://github.com/acme/app") -> HTMLResponse:
    # An allow-list that only checks the URL *contains* an allowed one (Juice Shop's
    # url.includes(allowed)): https://evil/?x=<allowed> passes.
    if any(allowed in to for allowed in _ALLOWED_REDIRECTS):
        return HTMLResponse("", status_code=302, headers={"location": to})
    return HTMLResponse("Unrecognized target URL for redirect", status_code=406)


@app.get("/redirect/allowlist-exact")
def redirect_allowlist_exact(to: str = "https://github.com/acme/app") -> HTMLResponse:
    # The same list, compared exactly: nothing but the listed URLs gets through.
    if to in _ALLOWED_REDIRECTS:
        return HTMLResponse("", status_code=302, headers={"location": to})
    return HTMLResponse("Unrecognized target URL for redirect", status_code=406)


@app.get("/redirect/safe")
def redirect_safe(url: str = "/") -> HTMLResponse:
    # Allowlist relative paths only; an absolute/scheme URL is rejected to a default.
    candidate = (url.splitlines()[0] if url else "/") or "/"
    parts = urlsplit(candidate)
    is_relative = not parts.scheme and not parts.netloc and candidate.startswith("/")
    location = candidate if is_relative else "/"
    return HTMLResponse("", status_code=302, headers={"location": location})


# --------------------------------------------------------------- CSS injection
@app.get("/css/vuln", response_class=HTMLResponse)
def css_vuln(theme: str = "blue") -> str:
    # Reflects into a <style> block. Angle brackets are stripped — so the XSS
    # </style> break-out is blocked — but CSS metacharacters ({ } : ; url()) pass
    # through unencoded, leaving this vulnerable to CSS injection *only*.
    clean = theme.replace("<", "").replace(">", "")
    return f"<html><head><style>.banner {{ color: {clean}; }}</style></head><body>x</body></html>"


@app.get("/css/safe", response_class=HTMLResponse)
def css_safe(theme: str = "blue") -> str:
    # Only allow a word — no CSS metacharacters can land in the stylesheet.
    clean = re.sub(r"[^a-zA-Z]", "", theme) or "blue"
    return f"<html><head><style>.banner {{ color: {clean}; }}</style></head><body>x</body></html>"


# ------------------------------------------------------------ mail injection
@app.get("/mail/vuln", response_class=HTMLResponse)
def mail_vuln(email: str = "a@b.com") -> str:
    # HTML-escaped (so no incidental XSS) but CRLF is NOT stripped — the newline and
    # injected header survive, which is exactly the mail-header-injection signal.
    return f"<html><body>Sending a copy to: {html.escape(email)}</body></html>"


@app.get("/mail/safe", response_class=HTMLResponse)
def mail_safe(email: str = "a@b.com") -> str:
    # Strip CR/LF before the value is used anywhere.
    clean = email.replace("\r", "").replace("\n", "")
    return f"<html><body>Sending a copy to: {html.escape(clean)}</body></html>"


# ------------------------------------------------- malformed-input handling
@app.get("/malformed/vuln", response_class=PlainTextResponse)
def malformed_vuln(id: str = "1"):  # type: ignore[no-untyped-def]
    # A normal value works; an oversized/odd one blows up unhandled (500 + trace).
    if len(id) > 100 or "\x00" in id or "%n" in id:
        raise RuntimeError(f"Traceback (most recent call last): unhandled value {id[:20]!r}")
    return f"id={id}"


@app.get("/malformed/safe", response_class=PlainTextResponse)
def malformed_safe(id: str = "1"):  # type: ignore[no-untyped-def]
    # Validates and returns a controlled 400 for anything unexpected.
    if not id.isalnum() or len(id) > 64:
        return PlainTextResponse("bad request", status_code=400)
    return f"id={id}"


# --------------------------------------------------------- dangerous methods
@app.api_route("/methods/vuln", methods=["GET", "OPTIONS", "PUT", "DELETE"])
def methods_vuln():  # type: ignore[no-untyped-def]
    return PlainTextResponse("ok", headers={"Allow": "GET, OPTIONS, PUT, DELETE"})


@app.api_route("/methods/safe", methods=["GET", "OPTIONS"])
def methods_safe():  # type: ignore[no-untyped-def]
    return PlainTextResponse("ok", headers={"Allow": "GET, HEAD, OPTIONS"})


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


# The checks beyond the classic injections: LDAP, NoSQL, parameter pollution, SSRF and
# XXE; and access control, sessions and tokens. Kept in their own modules by theme.
from .target_access import router as _access_router  # noqa: E402
from .target_auth import router as _auth_router  # noqa: E402
from .target_blind import router as _blind_router  # noqa: E402
from .target_injection import router as _injection_router  # noqa: E402

app.include_router(_injection_router)
app.include_router(_access_router)
app.include_router(_auth_router)
app.include_router(_blind_router)
