"""A tiny, purpose-built INTENTIONALLY-VULNERABLE app used as a deterministic scan
target for development and the live smoke test.

Planted bugs (each maps to a check):
  * GET /search?q=    reflects `q` unencoded              → reflected XSS   (CWE-79)
  * GET /item?id=     SQL error on a stray quote          → SQLi error      (CWE-89)
  * GET /download?file=  serves /etc/passwd on traversal  → path traversal  (CWE-22)
  * GET /ping?host=   runs a shell with the input         → command inj.    (CWE-78)
  * GET /render?name= evaluates {{ }} template expressions→ SSTI            (CWE-1336)
  * GET /go?url=      302s to an arbitrary Location        → open redirect  (CWE-601)
  * GET /fetch?url=   server-side fetches an arbitrary URL → SSRF           (CWE-918)
  * GET /api/login    JWT signed with the secret "secret", no exp       → JWT weakness (CWE-347/613)
  * GET/POST /login   "No such user" vs "Wrong password" differential   → user enum   (CWE-204)
  * POST /login       admin/admin works; no lockout on repeats  → default creds (CWE-1392/307)
  * GET /prefs        sets a Java-serialized object in a cookie  → deserialization (CWE-502)
  * no security headers anywhere                           →                 (CWE-693)

Do NOT deploy. Bind to localhost only.  Run:  python tests/targets/vulnapp.py [port]
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import sys
from urllib.parse import parse_qsl, unquote

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

app = FastAPI(title="vulnapp (intentionally vulnerable test target)")


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    return (
        "<html><body><h1>Shop</h1>"
        "<a href='/search?q=hello'>Search</a> "
        "<a href='/item?id=1'>Item</a> "
        "<a href='/download?file=readme.txt'>Download</a> "
        "<a href='/ping?host=localhost'>Ping</a> "
        "<a href='/render?name=Guest'>Greeting</a> "
        "<a href='/go?url=/'>Continue</a> "
        "<a href='/fetch?url=http://example.com/health'>Fetch</a> "
        "<a href='/login'>Sign in</a> "
        "<a href='/prefs'>Preferences</a>"
        "</body></html>"
    )


@app.get("/spa", response_class=HTMLResponse)
def spa() -> str:
    # A single-page-app shell: the links to vulnerable endpoints are injected by JS,
    # so only a JS-rendering (dynamic) crawler can discover them.
    return (
        "<html><body><div id='app'></div><script>"
        "document.getElementById('app').innerHTML ="
        " \"<a href='/search?q=hello'>Search</a> <a href='/item?id=1'>Item</a>\";"
        "</script></body></html>"
    )


@app.get("/search", response_class=HTMLResponse)
def search(q: str = "") -> str:
    return f"<html><body>Results for {q}</body></html>"  # reflected XSS (HTML text)


@app.get("/attr", response_class=HTMLResponse)
def attr(q: str = "") -> str:
    # Reflected XSS in a double-quoted attribute value: the quote is not encoded, so
    # the value can break out of the attribute. Only a context-aware check finds this.
    return f'<html><body><input type="text" value="{q}"></body></html>'


@app.get("/js", response_class=HTMLResponse)
def js(q: str = "") -> str:
    # Reflected XSS inside a JS string literal: breaking the string injects code.
    return f'<html><body><script>var term = "{q}";</script></body></html>'


@app.get("/item", response_class=HTMLResponse)
def item(id: str = "1") -> HTMLResponse:
    if id.count("'") % 2 == 1:  # error-based SQLi
        return HTMLResponse(f"You have an error in your SQL syntax; check the manual near '{id}'")
    return HTMLResponse(f"<html><body>Item {id}: Widget, $9.99</body></html>")


@app.get("/download", response_class=HTMLResponse)
def download(file: str = "readme.txt") -> HTMLResponse:
    dec = unquote(file)
    if "etc/passwd" in dec or "../" in dec or "..%2f" in file.lower():  # path traversal
        return HTMLResponse("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/nologin")
    return HTMLResponse(f"<html><body>Contents of {file}</body></html>")


@app.get("/ping", response_class=HTMLResponse)
def ping(host: str = "localhost") -> HTMLResponse:
    out = _fake_shell(f"ping -c1 {host}")  # command injection
    return HTMLResponse(f"<html><body><pre>{out}</pre></body></html>")


@app.get("/render", response_class=HTMLResponse)
def render(name: str = "Guest") -> HTMLResponse:
    # naive template: evaluates {{ a*b }} and ${ a*b } — SSTI
    def ev(m: re.Match[str]) -> str:
        return str(int(m.group(1)) * int(m.group(2)))

    rendered = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", ev, name)
    rendered = re.sub(r"\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}", ev, rendered)
    return HTMLResponse(f"<html><body>Hello {rendered}</body></html>")


@app.get("/go")
def go(url: str = "/") -> HTMLResponse:
    # open redirect: reflects arbitrary url into Location without validation.
    # (Strip CR/LF only so unrelated probes can't make us emit an illegal header.)
    location = url.splitlines()[0] if url else "/"
    return HTMLResponse("", status_code=302, headers={"location": location})


@app.get("/fetch", response_class=HTMLResponse)
def fetch(url: str = "") -> str:
    # VULNERABLE SSRF: server-side fetches whatever URL the user supplies.
    if not url.startswith(("http://", "https://")):
        return "<html><body>nothing fetched</body></html>"
    try:
        with httpx.Client(timeout=2.0) as client:
            resp = client.get(url)
        return f"<html><body>fetched {len(resp.content)} bytes</body></html>"
    except Exception:
        return "<html><body>fetch failed</body></html>"


_ACCOUNTS = {"admin", "administrator", "test"}
# VULNERABLE: a seeded account still using a default password (CWE-1392). No lockout
# is ever applied on repeated failures (CWE-307).
_DEFAULT_CREDS = {"admin": "admin"}


@app.get("/login", response_class=HTMLResponse)
def login_form() -> str:
    return (
        "<html><body><h1>Sign in</h1>"
        "<form method='post' action='/login'>"
        "<input type='text' name='username' placeholder='Username'>"
        "<input type='password' name='password' placeholder='Password'>"
        "<button type='submit'>Log in</button>"
        "</form></body></html>"
    )


@app.post("/login", response_class=HTMLResponse)
async def login_submit(request: Request) -> HTMLResponse:
    # VULNERABLE: distinct messages for existing vs non-existent accounts, so a
    # failed login discloses whether the username is valid (CWE-204). The body is
    # parsed by hand to avoid a python-multipart dependency in the test target.
    raw = (await request.body()).decode("utf-8", "replace")
    fields = dict(parse_qsl(raw))
    username = fields.get("username", "").lower()
    password = fields.get("password", "")
    if username not in _ACCOUNTS:
        return HTMLResponse("<html><body>No such user.</body></html>", status_code=200)
    if _DEFAULT_CREDS.get(username) == password:
        # Successful login: a logged-in page with no password field (and a logout link),
        # so the scanner can tell it left the login form behind.
        return HTMLResponse(
            f"<html><body>Welcome {username}. <a href='/logout'>Log out</a></body></html>",
            status_code=200,
        )
    # Wrong password — no lockout, ever, however many times we're called.
    return HTMLResponse("<html><body>Incorrect password.</body></html>", status_code=200)


@app.get("/prefs", response_class=HTMLResponse)
def prefs() -> HTMLResponse:
    # VULNERABLE: round-trips a Java-serialized object through a client cookie
    # (base64 of a java.util.HashMap stream header) → insecure deserialization
    # attack surface (CWE-502).
    blob = "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRg"
    return HTMLResponse(
        "<html><body>Preferences saved.</body></html>",
        headers={"set-cookie": f"prefs={blob}; Path=/"},
    )


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@app.get("/api/login", response_class=HTMLResponse)
def api_login() -> HTMLResponse:
    # VULNERABLE: issues a JWT (HS256) signed with the trivially guessable secret
    # "secret", and with no `exp` claim, so the session token never expires.
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps({"sub": "1001", "role": "user", "name": "Guest"}).encode())
    signing_input = f"{header}.{payload}"
    sig = _b64url(hmac.new(b"secret", signing_input.encode(), hashlib.sha256).digest())
    token = f"{signing_input}.{sig}"
    return HTMLResponse(
        '{"ok": true}',
        headers={"set-cookie": f"session={token}; Path=/", "content-type": "application/json"},
    )


def _fake_shell(cmd: str) -> str:
    """Emulate a shell just enough to be injectable: arithmetic expansion, echo,
    and actually running curl/wget (which is how blind/OOB RCE reveals itself)."""
    s = re.sub(r"\$\(\((\d+)\*(\d+)\)\)", lambda m: str(int(m.group(1)) * int(m.group(2))), cmd)
    # "Execute" curl/wget by fetching the URL — the out-of-band callback.
    for m in re.finditer(r"(?:curl|wget)\s+(?:-\S+\s+)*(https?://\S+)", s):
        try:
            with httpx.Client(timeout=2.0) as client:
                client.get(m.group(1))
        except Exception:
            pass
    m = re.search(r"(?:;|\||&&|&|\n)\s*echo\s+(\S+)", s)
    echoed = m.group(1) if m else ""
    return f"PING host: 56 data bytes\n{echoed}"


if __name__ == "__main__":
    import uvicorn

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8056
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
