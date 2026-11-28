"""Benchmark endpoints for blind sinks: out-of-band SQL injection and command
injection, a URL importer (SSRF that must not be read as either), and stored XSS.

The blind endpoints answer with one constant page whatever happens, so no in-band
oracle (error, boolean, timing) can see them; only an out-of-band callback can. The
command runs in a background job, as a "queued" diagnostic would, which is also why
timing tells the scanner nothing.

  * The SQL sink models an Oracle statement: string literals, ``||`` concatenation
    and ``UTL_HTTP.REQUEST(...)`` are evaluated where they appear as SQL *code*; text
    inside a literal is data; an unterminated literal or a second statement is an
    error the page swallows.
  * The shell sink splits on ``; | & `` newlines, backticks and ``$( )`` the way sh
    does and runs ``curl``/``wget`` with the User-Agent flag they were given.
  * The importer extracts the first http(s) URL from its input and fetches it with its
    own client — the shape that must count as SSRF, never as SQLi or RCE.

Every outbound request is confined to loopback (the in-process collaborator).

INTENTIONALLY VULNERABLE. Bind to localhost only.
"""

from __future__ import annotations

import html
import re
import shlex
import threading
import urllib.request
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

router = APIRouter()


async def form_fields(request: Request) -> dict[str, str]:
    """The urlencoded form body. Parsed directly: Starlette's ``request.form()`` needs
    python-multipart, which the scanner does not depend on."""
    from urllib.parse import parse_qsl

    body = (await request.body()).decode("utf-8", "replace")
    return dict(parse_qsl(body, keep_blank_values=True))

_RECEIVED = "<html><body><p>Thanks, your request was received.</p></body></html>"


def _fetch(url: str, user_agent: str | None = None) -> None:
    """An outbound GET, sandboxed to loopback."""
    if urlsplit(url).hostname not in {"127.0.0.1", "localhost"}:
        return
    req = urllib.request.Request(url, headers={"User-Agent": user_agent or "Python-urllib"})
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:  # noqa: S310 — sandboxed above
            resp.read()
    except Exception:  # noqa: BLE001
        pass


# ================================================================ OOB SQLi
_SQL_TOKEN = re.compile(
    r"\s*(?:(?P<str>'(?:[^']|'')*')|(?P<unterminated>'.*)|(?P<comment>--[^\n]*)"
    r"|(?P<ident>[A-Za-z_][\w.$]*)|(?P<punct>\|\||[(),;=*]))",
    re.DOTALL,
)


def _sql_tokens(sql: str) -> list[tuple[str, str]] | None:
    """Tokens of one SQL statement, or None if it would not parse (an unterminated
    string, a character outside this grammar, or a second statement)."""
    out: list[tuple[str, str]] = []
    pos = 0
    while pos < len(sql):
        if not sql[pos:].strip():
            break
        m = _SQL_TOKEN.match(sql, pos)
        if not m or m.end() == pos or m.lastgroup == "unterminated":
            return None
        pos = m.end()
        if m.lastgroup == "comment":
            continue
        if m.lastgroup == "punct" and m.group("punct") == ";":
            return None  # Oracle runs one statement per call
        out.append((m.lastgroup, m.group(m.lastgroup)))  # type: ignore[arg-type]
    return out


def _oracle_execute(sql: str) -> None:
    """Run the parts of the statement that reach the network: every
    ``UTL_HTTP.REQUEST(<literal> || <literal> ...)`` in SQL code."""
    tokens = _sql_tokens(sql)
    if tokens is None:
        return  # ORA-01756 / ORA-00933 — swallowed by the page
    i = 0
    while i < len(tokens):
        if tokens[i] == ("ident", "UTL_HTTP.REQUEST") and tokens[i + 1:i + 2] == [("punct", "(")]:
            j, parts = i + 2, []
            while j < len(tokens) and tokens[j][0] == "str":
                parts.append(tokens[j][1][1:-1].replace("''", "'"))
                if tokens[j + 1:j + 2] == [("punct", "||")]:
                    j += 2
                    continue
                j += 1
                break
            if parts and tokens[j:j + 1] == [("punct", ")")]:
                _fetch("".join(parts), user_agent="Oracle UTL_HTTP")
            i = j
        i += 1


@router.get("/oob/sqli/vuln", response_class=HTMLResponse)
def oob_sqli_vuln(name: str = "widget") -> HTMLResponse:
    _oracle_execute(f"SELECT id FROM products WHERE name = '{name}'")
    return HTMLResponse(_RECEIVED)


@router.get("/oob/sqli/safe", response_class=HTMLResponse)
def oob_sqli_safe(name: str = "widget") -> HTMLResponse:
    # Bind variable: the value never becomes SQL.
    return HTMLResponse(_RECEIVED)


# ================================================================ OOB cmdi
def _sh(command: str) -> None:
    """Run ``command`` the way /bin/sh splits it, executing only curl/wget fetches."""
    for inner in re.findall(r"`([^`]*)`|\$\(([^)]*)\)", command):
        _sh(inner[0] or inner[1])
    command = re.sub(r"`[^`]*`|\$\([^)]*\)", "", command)
    for segment in re.split(r";|\|\||&&|\||&|\n", command):
        try:
            argv = shlex.split(segment)
        except ValueError:
            continue
        if not argv:
            continue
        if argv[0] == "curl":
            ua = argv[argv.index("-A") + 1] if "-A" in argv[:-1] else "curl/8.4.0"
            _fetch(argv[-1], ua)
        elif argv[0] == "wget":
            ua = argv[argv.index("-U") + 1] if "-U" in argv[:-1] else "Wget/1.21"
            _fetch(argv[-1], ua)


@router.get("/oob/cmd/vuln", response_class=HTMLResponse)
def oob_cmd_vuln(host: str = "localhost") -> HTMLResponse:
    # os.system(f"ping -c1 {host}") in a background job; the page does not wait.
    threading.Thread(target=_sh, args=(f"ping -c1 {host}",), daemon=True).start()
    return HTMLResponse("<html><body><p>Diagnostics queued.</p></body></html>")


@router.get("/oob/cmd/safe", response_class=HTMLResponse)
def oob_cmd_safe(host: str = "localhost") -> HTMLResponse:
    # subprocess.run(["ping", "-c1", host]) — no shell, and the host is validated.
    return HTMLResponse("<html><body><p>Diagnostics queued.</p></body></html>")


# ============================================ URL importer (SSRF, not SQLi/RCE)
_URL = re.compile(r"https?://[^\s'\"<>`|;)]+")


@router.get("/import/feed", response_class=HTMLResponse)
def import_feed(source: str = "https://example.com/feed.xml") -> HTMLResponse:
    # "Import from URL": pulls the first link out of whatever was pasted and fetches it
    # with the app's own HTTP client.
    m = _URL.search(source)
    if m:
        _fetch(m.group(0))
    return HTMLResponse("<html><body><p>Import scheduled.</p></body></html>")


# ================================================================ stored XSS
_guestbook: dict[str, list[str]] = {"vuln": [], "safe": []}


def reset() -> None:
    for entries in _guestbook.values():
        entries.clear()


def _guestbook_page(kind: str) -> HTMLResponse:
    entries = _guestbook[kind][-20:]
    render = (lambda m: m) if kind == "vuln" else html.escape
    items = "".join(f"<li>{render(m)}</li>" for m in entries)
    return HTMLResponse(f"<html><body><h1>Guestbook</h1><ul>{items}</ul></body></html>")


async def _sign(request: Request, kind: str) -> HTMLResponse:
    form = await form_fields(request)
    _guestbook[kind].append(str(form.get("message", ""))[:500])
    return HTMLResponse("<html><body><p>Thanks for signing!</p></body></html>")


@router.post("/guestbook/vuln/sign", response_class=HTMLResponse)
async def guestbook_vuln_sign(request: Request) -> HTMLResponse:
    return await _sign(request, "vuln")


@router.get("/guestbook/vuln", response_class=HTMLResponse)
def guestbook_vuln() -> HTMLResponse:
    return _guestbook_page("vuln")  # stored as markup, served unencoded


@router.post("/guestbook/safe/sign", response_class=HTMLResponse)
async def guestbook_safe_sign(request: Request) -> HTMLResponse:
    return await _sign(request, "safe")


@router.get("/guestbook/safe", response_class=HTMLResponse)
def guestbook_safe() -> HTMLResponse:
    return _guestbook_page("safe")  # encoded on output
