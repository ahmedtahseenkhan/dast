"""Benchmark endpoints for LDAP, NoSQL, parameter pollution, SSRF and XXE.

Each vulnerable endpoint runs the user's input through a small but faithful model of
the real engine — an RFC 4515 LDAP filter with three-valued logic, a MongoDB
``$where`` JavaScript expression, an ASP.NET-style duplicate-parameter merge, a real
outbound fetch, a real lxml parser with entity resolution — rather than matching the
scanner's own payload strings. A case that only recognised our payloads would measure
nothing: it would pass whatever the check sent.

Each safe twin defends the way correct code does, and the ``precision`` endpoints
reproduce the shapes that produced false findings on client scans (a validation 422
echoing the bad character, a per-request nonce, a Next.js page echoing its own URL, a
link preview that never fetches).

INTENTIONALLY VULNERABLE. Bind to localhost only. Outbound fetches and external
entities are confined to 127.0.0.1 and a fixture file, so even the vulnerable
endpoints cannot reach the network or read the host's files.
"""

from __future__ import annotations

import html
import re
import urllib.request
import uuid
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

router = APIRouter()

#: Set by the harness: the in-memory collaborator the ``/oast/{token}`` route records
#: into, so the SSRF and XXE checks can see the target's callbacks.
COLLABORATOR = None


@router.api_route("/oast/{token}", methods=["GET", "POST", "HEAD"])
async def oast_callback(token: str, request: Request) -> HTMLResponse:
    if COLLABORATOR is not None:
        COLLABORATOR.record(
            token, method=request.method, path=request.url.path,
            remote_addr=request.client.host if request.client else "",
            headers=dict(request.headers),
        )
    return HTMLResponse("<!ENTITY ok 'ok'>")


def _page(body: str) -> HTMLResponse:
    return HTMLResponse(f"<html><body><h1>Directory</h1>{body}</body></html>")


# ======================================================================= LDAP
_DIRECTORY = [
    {"objectClass": "person", "uid": "alice", "cn": "Alice Admin", "mail": "alice@corp.test"},
    {"objectClass": "person", "uid": "alicia", "cn": "Alicia Ops", "mail": "alicia@corp.test"},
    {"objectClass": "person", "uid": "bob", "cn": "Bob Builder", "mail": "bob@corp.test"},
]
_TRUE, _FALSE, _UNDEFINED = "TRUE", "FALSE", "UNDEFINED"


class LdapFilterError(ValueError):
    pass


def _ldap_parse(text: str):  # type: ignore[no-untyped-def]
    """Parse an RFC 4515 filter into a tree; raise LdapFilterError on bad syntax."""
    pos = 0

    def filt():  # type: ignore[no-untyped-def]
        nonlocal pos
        if pos >= len(text) or text[pos] != "(":
            raise LdapFilterError("expected (")
        pos += 1
        if pos < len(text) and text[pos] in "&|":
            op = text[pos]
            pos += 1
            items = []
            while pos < len(text) and text[pos] == "(":
                items.append(filt())
            if not items:
                raise LdapFilterError("empty filter list")
            node = (op, items)
        elif pos < len(text) and text[pos] == "!":
            pos += 1
            node = ("!", filt())
        else:
            m = re.compile(r"([A-Za-z][\w-]*)=((?:[^()\\]|\\[0-9a-fA-F]{2})*)").match(text, pos)
            if not m:
                raise LdapFilterError("bad item")
            pos = m.end()
            node = ("=", m.group(1), m.group(2))
        if pos >= len(text) or text[pos] != ")":
            raise LdapFilterError("expected )")
        pos += 1
        return node

    tree = filt()
    if pos != len(text):
        raise LdapFilterError("trailing characters")
    return tree


def _ldap_unescape(value: str) -> str:
    return re.sub(r"\\([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), value)


def _ldap_eval(node, entry: dict) -> str:  # type: ignore[no-untyped-def]
    kind = node[0]
    if kind == "=":
        _, attr, raw = node
        if attr not in entry:
            return _UNDEFINED  # an attribute the entry lacks: neither true nor false
        if raw == "*":
            return _TRUE
        # Unescaped '*' is a wildcard; an escaped one (\2a) is a literal asterisk.
        parts = [re.escape(_ldap_unescape(p)) for p in raw.split("*")]
        return _TRUE if re.fullmatch(".*".join(parts), entry[attr], re.I) else _FALSE
    if kind == "!":
        inner = _ldap_eval(node[1], entry)
        return {_TRUE: _FALSE, _FALSE: _TRUE}.get(inner, _UNDEFINED)
    results = [_ldap_eval(n, entry) for n in node[1]]
    if kind == "&":
        if _FALSE in results:
            return _FALSE
        return _UNDEFINED if _UNDEFINED in results else _TRUE
    if _TRUE in results:  # "|"
        return _TRUE
    return _UNDEFINED if _UNDEFINED in results else _FALSE


def _ldap_search(uid_value: str) -> HTMLResponse:
    query = f"(&(objectClass=person)(uid={uid_value}))"
    try:
        tree = _ldap_parse(query)
    except LdapFilterError:
        # The PHP ldap extension prints a warning into the page and carries on.
        return _page("<p>Warning: ldap_search(): Search: Bad search filter</p>"
                     "<p>0 people found.</p>")
    rows = [e for e in _DIRECTORY if _ldap_eval(tree, e) == _TRUE]
    items = "".join(f"<li>{html.escape(e['cn'])} &lt;{html.escape(e['mail'])}&gt;</li>"
                    for e in rows)
    return _page(f"<p>{len(rows)} people found.</p><ul>{items}</ul>")


def _rfc4515_escape(value: str) -> str:
    return "".join(f"\\{ord(c):02x}" if c in "*()\\\x00" else c for c in value)


@router.get("/ldap/vuln", response_class=HTMLResponse)
def ldap_vuln(uid: str = "alice") -> HTMLResponse:
    # The uid is spliced into the search filter as typed.
    return _ldap_search(uid)


@router.get("/ldap/safe", response_class=HTMLResponse)
def ldap_safe(uid: str = "alice") -> HTMLResponse:
    # RFC 4515 escaping: the metacharacters become literal octets.
    return _ldap_search(_rfc4515_escape(uid))


@router.get("/ldap/precision/validated/{item_id}")
def ldap_precision_validated(item_id: str) -> JSONResponse:
    # FastAPI-style 422 that echoes the offending character and its position — two
    # payloads differ only in that echo (a FastAPI app: 20 false LDAP findings).
    m = re.search(r"[^0-9a-f-]", item_id)
    if m:
        return JSONResponse(status_code=422, content={"detail": [{
            "msg": f"Input should be a valid UUID, invalid character: found "
                   f"`{m.group(0)}` at {m.start() + 1}", "input": item_id}]})
    return JSONResponse({"id": item_id, "name": "Quarterly report", "owner": "finance"})


@router.get("/ldap/precision/unstable", response_class=HTMLResponse)
def ldap_precision_unstable(ref: str = "INV-1") -> HTMLResponse:
    # A report that re-encrypts a field on every request: two identical requests
    # differ (a Laravel balance report, read as LDAP injection).
    token = uuid.uuid4().hex
    return _page(f"<p>Balance for {html.escape(ref)}</p><p>Signed: {token}{token}</p>"
                 f"<p>Ledger key: {uuid.uuid4()}</p>")


# ====================================================================== NoSQL
_USERS = [
    {"user": "alice", "email": "alice@corp.test", "role": "admin"},
    {"user": "bob", "email": "bob@corp.test", "role": "member"},
    {"user": "carol", "email": "carol@corp.test", "role": "member"},
]
_UNDEF = object()


class JsSyntaxError(ValueError):
    pass


_JS_TOKEN = re.compile(
    r"\s*(?:(?P<str>'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")|(?P<num>\d+(?:\.\d+)?)"
    r"|(?P<this>this\.[A-Za-z_]\w*)|(?P<op>===|!==|==|!=|\|\||&&|\(|\)))"
)


def _js_tokens(expr: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    while pos < len(expr):
        if expr[pos:].strip() == "":
            break
        m = _JS_TOKEN.match(expr, pos)
        if not m or m.end() == pos:
            raise JsSyntaxError(f"unexpected token at {pos}")
        kind = m.lastgroup
        out.append((kind, m.group(kind)))  # type: ignore[arg-type]
        pos = m.end()
    return out


def _js_where(expr: str, doc: dict) -> bool:
    """Evaluate the subset of JavaScript a ``$where`` clause like ours uses: string and
    number literals, ``this.field`` (undefined when absent), ==/!=/===/!==, &&, ||."""
    tokens = _js_tokens(expr)
    pos = 0

    def peek():  # type: ignore[no-untyped-def]
        return tokens[pos] if pos < len(tokens) else (None, None)

    def primary():  # type: ignore[no-untyped-def]
        nonlocal pos
        kind, val = peek()
        pos += 1
        if kind == "str":
            return val[1:-1]
        if kind == "num":
            return float(val)
        if kind == "this":
            return doc.get(val[5:], _UNDEF)
        if (kind, val) == ("op", "("):
            v = or_()
            if peek() != ("op", ")"):
                raise JsSyntaxError("missing )")
            pos += 1
            return v
        raise JsSyntaxError("unexpected token")

    def compare():  # type: ignore[no-untyped-def]
        nonlocal pos
        left = primary()
        kind, val = peek()
        if kind == "op" and val in ("==", "!=", "===", "!=="):
            pos += 1
            right = primary()
            equal = left is right if _UNDEF in (left, right) else left == right
            return equal if val in ("==", "===") else not equal
        return left not in (_UNDEF, "", 0.0, False)

    def and_():  # type: ignore[no-untyped-def]
        nonlocal pos
        v = compare()
        while peek() == ("op", "&&"):
            pos += 1
            v = compare() and v
        return v

    def or_():  # type: ignore[no-untyped-def]
        nonlocal pos
        v = and_()
        while peek() == ("op", "||"):
            pos += 1
            v = and_() or v
        return v

    result = or_()
    if pos != len(tokens):
        raise JsSyntaxError("unexpected token")
    return bool(result)


def _user_table(rows: list[dict]) -> HTMLResponse:
    body = "".join(f"<tr><td>{html.escape(r['user'])}</td><td>{html.escape(r['email'])}"
                   f"</td><td>{html.escape(r['role'])}</td></tr>" for r in rows)
    return HTMLResponse(f"<html><body><h1>Members</h1><table>{body}</table>"
                        f"<p>{len(rows)} member(s)</p></body></html>")


@router.get("/nosql/vuln", response_class=HTMLResponse)
def nosql_vuln(user: str = "alice") -> HTMLResponse:
    # db.users.find({$where: "this.user == '" + user + "'"})
    try:
        rows = [d for d in _USERS if _js_where(f"this.user == '{user}'", d)]
    except JsSyntaxError as exc:
        return HTMLResponse(f"<html><body><p>MongoServerError: SyntaxError: {exc}</p>"
                            "</body></html>", status_code=500)
    return _user_table(rows)


@router.get("/nosql/safe", response_class=HTMLResponse)
def nosql_safe(user: str = "alice") -> HTMLResponse:
    # db.users.find({user: String(user)}) — an equality on a string, no operators.
    return _user_table([d for d in _USERS if d["user"] == user])


# ======================================================= parameter pollution
@router.get("/hpp/vuln", response_class=HTMLResponse)
def hpp_vuln(request: Request) -> HTMLResponse:
    # ASP.NET's Request.QueryString["q"] joins repeated values with a comma.
    q = ",".join(request.query_params.getlist("q")) or "shoes"
    return HTMLResponse(f"<html><body><p>Results for {html.escape(q)}</p></body></html>")


@router.get("/hpp/safe", response_class=HTMLResponse)
def hpp_safe(request: Request) -> HTMLResponse:
    # One canonical value (the first) at every tier.
    q = request.query_params.get("q") or "shoes"
    return HTMLResponse(f"<html><body><p>Results for {html.escape(q)}</p></body></html>")


@router.get("/hpp/precision/url-echo", response_class=HTMLResponse)
def hpp_precision_url_echo(request: Request) -> HTMLResponse:
    # A Next.js page writes its own request URL into the HTML (&amp;) and into the
    # RSC payload (&) and reads one value; that echo is not pollution
    # (a Next.js app: 23 false findings on _rsc).
    url = str(request.url)
    q = request.query_params.get("q") or "shoes"
    rsc = url.replace("&", "\\u0026")
    return HTMLResponse(
        f'<html><head><link rel="canonical" href="{html.escape(url)}"></head><body>'
        f"<p>Results for {html.escape(q)}</p>"
        f'<script>self.__next_f.push([1,"{rsc}"])</script></body></html>'
    )


# ======================================================================= SSRF
def _local_only(url: str) -> bool:
    """The sandbox: the vulnerable fetch may only reach this machine's loopback."""
    return urlsplit(url).hostname in {"127.0.0.1", "localhost"}


@router.get("/ssrf/vuln", response_class=HTMLResponse)
def ssrf_vuln(url: str = "https://example.com/") -> HTMLResponse:
    # Fetches whatever URL it is given (a "link preview"), sandboxed to loopback.
    if not _local_only(url):
        return HTMLResponse("<html><body><p>Preview unavailable.</p></body></html>")
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:  # noqa: S310 — sandboxed above
            size = len(resp.read())
    except Exception:  # noqa: BLE001
        size = 0
    return HTMLResponse(f"<html><body><p>Preview: fetched {size} bytes.</p></body></html>")


@router.get("/ssrf/safe", response_class=HTMLResponse)
def ssrf_safe(url: str = "https://example.com/") -> HTMLResponse:
    # Allow-list of destination hosts; anything else is refused before any fetch.
    if urlsplit(url).hostname not in {"cdn.example.com"}:
        return HTMLResponse("<html><body><p>That host is not allowed.</p></body></html>",
                            status_code=400)
    return HTMLResponse("<html><body><p>Preview queued.</p></body></html>")


@router.get("/ssrf/precision/reflect", response_class=HTMLResponse)
def ssrf_precision_reflect(url: str = "https://example.com/") -> HTMLResponse:
    # Shows the URL back as a link, client-side; the server never fetches it. Only an
    # http(s) URL becomes a link — an href takes javascript: too, and HTML escaping
    # does not stop that (the first draft of this case was a genuine XSS, and the
    # scanner said so).
    if urlsplit(url).scheme not in {"http", "https"}:
        return HTMLResponse(f"<html><body><p>{html.escape(url)}</p></body></html>")
    return HTMLResponse(f'<html><body><a href="{html.escape(url)}">'
                        f"{html.escape(url)}</a></body></html>")


# ======================================================================== XXE
_PASSWD_FIXTURE = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
)


def _xml_parser(vulnerable: bool):  # type: ignore[no-untyped-def]
    from lxml import etree

    if not vulnerable:
        # Hardened: no DTD loading, no entity expansion, no network.
        return etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)

    class SandboxResolver(etree.Resolver):
        """Resolves external entities like a default-configured parser would, but
        serves a fixture for /etc/passwd and only fetches loopback URLs."""

        def resolve(self, system_url, public_id, context):  # type: ignore[no-untyped-def]
            if system_url.startswith("file://"):
                text = _PASSWD_FIXTURE if system_url.endswith("/etc/passwd") else ""
                return self.resolve_string(text, context)
            if system_url.startswith("http") and _local_only(system_url):
                try:
                    with urllib.request.urlopen(system_url, timeout=3) as resp:  # noqa: S310
                        return self.resolve_string(resp.read().decode("utf-8", "replace"),
                                                   context)
                except Exception:  # noqa: BLE001
                    return self.resolve_string("", context)
            return self.resolve_string("", context)

    parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=True)
    parser.resolvers.add(SandboxResolver())
    return parser


async def _parse_xml(request: Request, vulnerable: bool) -> HTMLResponse:
    from lxml import etree

    body = await request.body()
    if b"<" not in body:
        # A form post: what the page normally receives.
        return HTMLResponse("<html><body><p>Saved.</p></body></html>")
    try:
        root = etree.fromstring(body, _xml_parser(vulnerable))
    except etree.XMLSyntaxError:
        return HTMLResponse("<html><body><p>Invalid document.</p></body></html>",
                            status_code=400)
    text = "".join(root.itertext())
    return HTMLResponse(f"<html><body><p>Imported: {html.escape(text)}</p></body></html>")


@router.post("/xxe/vuln", response_class=HTMLResponse)
async def xxe_vuln(request: Request) -> HTMLResponse:
    return await _parse_xml(request, vulnerable=True)


@router.post("/xxe/safe", response_class=HTMLResponse)
async def xxe_safe(request: Request) -> HTMLResponse:
    return await _parse_xml(request, vulnerable=False)
