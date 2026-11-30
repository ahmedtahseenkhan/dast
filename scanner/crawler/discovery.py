"""Pure discovery helpers shared by the static and dynamic crawlers.

Everything here is network-free: parsers that turn a fetched body (robots.txt, a
sitemap, a JavaScript bundle, a JSON API response) into candidate URLs, and
builders that turn observed traffic into header / cookie / JSON-body inputs. The
crawlers own the fetching, the scope gates and the budgets; these functions never
decide what is safe to request — they only propose.
"""

from __future__ import annotations

import gzip
import html
import json
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint

# ------------------------------------------------------------------ budgets

MAX_SITEMAP_FILES = 3
MAX_SITEMAP_URLS = 500
MAX_SCRIPTS = 10
MAX_SCRIPT_BYTES = 2 * 1024 * 1024
MAX_JS_ENDPOINTS_PER_SCRIPT = 200
MAX_JSON_NODES = 2000
MAX_JSON_DEPTH = 20
MAX_HEADER_ENDPOINTS = 50
MAX_BODY_FIELDS = 100
MAX_BODY_BYTES = 1024 * 1024

#: Request headers probed on every endpoint: all four are routinely logged,
#: reflected, or trusted for access decisions by the application or its proxies.
PROBED_HEADERS = ("User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host")

_ASSET_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif",
    ".css", ".js", ".mjs", ".map", ".json.map",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".webm", ".ogg", ".wav", ".pdf", ".zip", ".gz",
}

# ------------------------------------------------------------- robots.txt


def parse_robots(text: str, origin: str) -> tuple[list[str], list[str]]:
    """``(sitemap_urls, disallow_urls)`` from a robots.txt body.

    ``Disallow`` patterns are candidates, not rules: the crawl is authorised for
    the host, and the operator's scope (not the site's robots) decides what is
    fetched. Wildcard patterns are cut at the first ``*``/``$`` so ``/admin/*``
    proposes ``/admin/``; an empty or root-only Disallow proposes nothing.
    """
    if not text or _looks_like_html(text):
        return [], []
    sitemaps: list[str] = []
    disallows: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "sitemap" and value:
            sitemaps.append(urljoin(origin, value))
        elif key == "disallow" and value:
            path = re.split(r"[*$]", value, maxsplit=1)[0]
            if path and path != "/" and path.startswith("/"):
                disallows.append(urljoin(origin, path))
    return _dedupe(sitemaps), _dedupe(disallows)


# ---------------------------------------------------------------- sitemaps

_SITEMAP_BLOCK_RE = re.compile(r"<sitemap\b[^>]*>(.*?)</sitemap>", re.I | re.S)
_URL_BLOCK_RE = re.compile(r"<url\b[^>]*>(.*?)</url>", re.I | re.S)
_LOC_RE = re.compile(r"<loc\b[^>]*>\s*(?:<!\[CDATA\[)?\s*([^<\s]+?)\s*(?:\]\]>)?\s*</loc>", re.I)


def decode_sitemap_body(content: bytes) -> str:
    """Sitemaps are often served gzipped (``sitemap.xml.gz``); transparently inflate."""
    if content[:2] == b"\x1f\x8b":
        try:
            content = gzip.decompress(content)
        except Exception:  # noqa: BLE001 — a corrupt archive is just not a sitemap
            return ""
    return content.decode("utf-8", errors="replace")


def parse_sitemap(text: str) -> tuple[list[str], list[str]]:
    """``(child_sitemaps, page_urls)`` from a sitemap or sitemap-index body.

    Regex-based on purpose: a sitemap that is slightly malformed XML (a stray
    ampersand is the classic) must still yield its URLs rather than nothing.
    Anything without ``<urlset``/``<sitemapindex`` is treated as not a sitemap.
    """
    if not text:
        return [], []
    head = text[:2000].lower()
    if "<urlset" not in head and "<sitemapindex" not in head:
        return [], []
    children = [
        html.unescape(m.group(1))
        for block in _SITEMAP_BLOCK_RE.findall(text)
        for m in _LOC_RE.finditer(block)
    ]
    pages = [
        html.unescape(m.group(1))
        for block in _URL_BLOCK_RE.findall(text)
        for m in _LOC_RE.finditer(block)
    ]
    return _dedupe(children), _dedupe(pages)


# ------------------------------------------------------- JavaScript mining

# A quoted root-relative path with at least two segments: "/api/users", '/v1/x?y=1'.
_JS_PATH_RE = re.compile(
    r"""["'`](/[A-Za-z0-9_\-.~%]+(?:/[A-Za-z0-9_\-.~%]*)+(?:\?[A-Za-z0-9_\-.~%=&+]*)?)["'`]"""
)
# A quoted absolute http(s) URL; same-origin filtering happens against the page.
_JS_URL_RE = re.compile(r"""["'`](https?://[A-Za-z0-9_\-.:]+/[A-Za-z0-9_\-./~%?=&+]*)["'`]""")


def mine_js_endpoints(script: str, page_url: str) -> list[str]:
    """API-looking endpoint strings from a JavaScript bundle, resolved against the
    page and restricted to its origin. Asset paths (images, styles, fonts,
    sourcemaps) are skipped, as are template literals with interpolation."""
    if not script:
        return []
    origin = _origin(page_url)
    found: list[str] = []
    for m in _JS_PATH_RE.finditer(script):
        found.append(urljoin(origin + "/", m.group(1)))
        if len(found) >= MAX_JS_ENDPOINTS_PER_SCRIPT:
            break
    for m in _JS_URL_RE.finditer(script):
        if _origin(m.group(1)) == origin:
            found.append(m.group(1))
        if len(found) >= MAX_JS_ENDPOINTS_PER_SCRIPT:
            break
    out: list[str] = []
    for url in found:
        path = urlsplit(url).path
        if path.count("/") < 2 or is_asset_path(path) or "//" in path:
            continue
        out.append(url)
    return _dedupe(out)[:MAX_JS_ENDPOINTS_PER_SCRIPT]


# ----------------------------------------------- forms a page's script posts

_JS_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_JS_LINE_COMMENT = re.compile(r"(?m)^[ \t]*//.*$")
_AJAX_CALL = re.compile(r"(?:\$|jQuery)\.ajax\s*\(")
_FETCH_CALL = re.compile(r"""\bfetch\s*\(\s*["']([^"'\s]+)["']""")
_SHORTHAND_POST = re.compile(r"""(?:\$|jQuery|axios)\.post\s*\(\s*["']([^"'\s]+)["']""")
_XHR_OPEN = re.compile(
    r"""\.open\s*\(\s*["'](?:POST|PUT|PATCH)["']\s*,\s*["']([^"'\s]+)["']""", re.IGNORECASE)
_URL_KEY = re.compile(r"""\burl\s*:\s*["']([^"'\s]+)["']""")
_WRITE_KEY = re.compile(r"""\b(?:type|method)\s*:\s*["'](?:POST|PUT|PATCH)["']""", re.IGNORECASE)
_CALL_WINDOW = 700  # how far past ``$.ajax(`` / ``fetch(`` its options are read


def script_write_endpoints(scripts: list[str], page_url: str) -> list[str]:
    """Same-origin URLs the page's own inline scripts send a write to: ``$.ajax`` with
    ``type: "POST"``, ``$.post``/``axios.post``, ``fetch`` with ``method: "POST"`` and
    ``xhr.open("POST", …)``. Comments are dropped first: the page of a real login had
    an older, commented-out ``$.ajax`` pointing at a different URL above the live one,
    and reading both would have made the endpoint ambiguous (or wrong)."""
    origin = _origin(page_url)
    found: list[str] = []

    def add(raw: str) -> None:
        if raw.startswith(("#", "javascript:", "data:", "mailto:")):
            return
        url = urljoin(page_url, raw)
        if _origin(url) == origin and urlsplit(url).scheme in {"http", "https"}:
            found.append(canonical_endpoint(url))

    for script in scripts:
        code = _JS_LINE_COMMENT.sub("", _JS_BLOCK_COMMENT.sub("", script))
        for m in _AJAX_CALL.finditer(code):
            window = code[m.end(): m.end() + _CALL_WINDOW]
            url, write = _URL_KEY.search(window), _WRITE_KEY.search(window)
            if url and write:
                add(url.group(1))
        for m in _FETCH_CALL.finditer(code):
            if _WRITE_KEY.search(code[m.end(): m.end() + _CALL_WINDOW]):
                add(m.group(1))
        for pattern in (_SHORTHAND_POST, _XHR_OPEN):
            for m in pattern.finditer(code):
                add(m.group(1))
    return _dedupe(found)


def scripted_form_endpoint(
    form_ids: list[str], scripts: list[str], page_url: str, *, scripted_forms: int
) -> str | None:
    """Where a form with no ``action`` of its own is really sent, when the page's
    scripts say so unambiguously, else None.

    ``<form id="login_form">`` with a ``$.ajax({url: "/handlers/auth.php", …})`` submit
    handler posts to that URL, not to the page: reading it as a GET to the page tested
    its fields where nothing reads them, reported its password as a credential in the
    URL, and never reached the endpoint where another vendor found a SQL injection
    (client engagement, 2026-11-30). Only one write endpoint may be on the page, and
    the form must be the one the script means: its id or name appears in the scripts,
    or it is the page's only script-handled form."""
    endpoints = script_write_endpoints(scripts, page_url)
    if len(endpoints) != 1:
        return None
    named = any(ident and ident in script for ident in form_ids for script in scripts)
    return endpoints[0] if named or scripted_forms == 1 else None


def is_asset_path(path: str) -> bool:
    low = path.lower()
    return any(low.endswith(ext) for ext in _ASSET_EXTENSIONS)


# ------------------------------------------------------------ JSON walking


def walk_json_urls(doc: Any, page_url: str) -> list[str]:
    """Same-origin URLs and root-relative paths found in string values of a JSON
    document (bounded in nodes and depth). Keys are not inspected; only values."""
    origin = _origin(page_url)
    out: list[str] = []
    budget = [MAX_JSON_NODES]

    def visit(node: Any, depth: int) -> None:
        if budget[0] <= 0 or depth > MAX_JSON_DEPTH:
            return
        budget[0] -= 1
        if isinstance(node, dict):
            for value in node.values():
                visit(value, depth + 1)
        elif isinstance(node, list):
            for value in node:
                visit(value, depth + 1)
        elif isinstance(node, str):
            url = _string_to_url(node, origin)
            if url is not None:
                out.append(url)

    visit(doc, 0)
    return _dedupe(out)


def _string_to_url(value: str, origin: str) -> str | None:
    if len(value) > 2048 or any(c.isspace() for c in value):
        return None
    if value.startswith("/") and not value.startswith("//"):
        return urljoin(origin + "/", value)
    if value.startswith(("http://", "https://")) and _origin(value) == origin:
        return value
    return None


# ------------------------------------------------------------ query inputs

#: Parameters a real-time transport library puts on its own polling requests:
#: Engine.IO (under Socket.IO) and SignalR. They are the library's protocol, not the
#: application's inputs; the connection id in them changes on every connection, so it
#: was a new input in every scan, and secret-in-url read Engine.IO's ``sid`` as a
#: session id (proof run, Juice Shop).
_TRANSPORT_MARKERS = frozenset({"eio", "connectiontoken", "negotiateversion"})


def query_inputs(url: str, method: str = "GET") -> list[InjectableInput]:
    """One QUERY input per parameter of ``url``, a blank value included.

    ``parse_qsl`` drops blank values unless told otherwise, and an app's own calls
    often carry one: Juice Shop's product search is ``/rest/products/search?q=``, so
    both crawlers recorded no input for it and its SQL injection went untested.
    """
    pairs = [(n, v) for n, v in parse_qsl(urlsplit(url).query, keep_blank_values=True) if n]
    if any(name.lower() in _TRANSPORT_MARKERS for name, _ in pairs):
        return []
    endpoint = canonical_endpoint(url)
    return [
        InjectableInput(url=endpoint, method=method, location=InputLocation.QUERY,
                        name=name, example_value=value)
        for name, value in pairs
    ]


# ------------------------------------------------ header / cookie / body inputs


def header_inputs(endpoint: str, seed_url: str) -> list[InjectableInput]:
    """HEADER inputs for the request headers worth probing on ``endpoint``."""
    host = urlsplit(endpoint).netloc or urlsplit(seed_url).netloc
    examples = {
        "User-Agent": "Mozilla/5.0 (compatible; NovaScan)",
        "Referer": seed_url,
        "X-Forwarded-For": "203.0.113.10",  # TEST-NET-3: documentation range, benign
        "X-Forwarded-Host": host,
    }
    return [
        InjectableInput(
            url=canonical_endpoint(endpoint), method="GET", location=InputLocation.HEADER,
            name=name, example_value=examples[name],
        )
        for name in PROBED_HEADERS
    ]


def cookie_inputs(endpoint: str, cookies: dict[str, str]) -> list[InjectableInput]:
    """COOKIE inputs for every cookie the target set during the crawl."""
    return [
        InjectableInput(
            url=canonical_endpoint(endpoint), method="GET", location=InputLocation.COOKIE,
            name=name, example_value=value,
        )
        for name, value in cookies.items()
    ]


def set_cookie_pairs(set_cookie_headers: Iterable[str]) -> dict[str, str]:
    """``{name: value}`` from ``Set-Cookie`` header values (attributes dropped)."""
    out: dict[str, str] = {}
    for header in set_cookie_headers:
        first = header.split(";", 1)[0].strip()
        name, sep, value = first.partition("=")
        if sep and name.strip():
            out[name.strip()] = value.strip()
    return out


def body_inputs(
    url: str, method: str, content_type: str, body: str | None
) -> list[InjectableInput]:
    """Inputs for an observed request body: JSON_POINTER per top-level field of a
    JSON object (nested values stringified, matching the Postman/HAR importers and
    what ``transport.mutate`` can rebuild), BODY per form-urlencoded field. A body
    that is empty, oversized, or unparsable yields nothing — never an error."""
    if not body or len(body) > MAX_BODY_BYTES:
        return []
    method = (method or "POST").upper()
    if method not in {"POST", "PUT", "PATCH"}:
        return []
    ctype = (content_type or "").lower()
    endpoint = canonical_endpoint(url)
    fields: dict[str, str]
    location: InputLocation
    if "json" in ctype:
        try:
            parsed = json.loads(body)
        except ValueError:
            return []
        if not isinstance(parsed, dict):
            return []
        fields = {str(k): _stringify(v) for k, v in parsed.items()}
        location = InputLocation.JSON_POINTER
    elif "form-urlencoded" in ctype:
        fields = dict(parse_qsl(body, keep_blank_values=True))
        location = InputLocation.BODY
    elif "multipart/form-data" in ctype:
        # What ``new FormData(form)`` sends. Text fields only (a file part is the
        # file-upload check's); replayed form-encoded, which the frameworks that
        # read multipart fields (PHP's $_POST, Express, Django, Rails) read alike.
        fields = multipart_fields(content_type, body)
        if not fields:
            return []
        location = InputLocation.BODY
    else:
        return []
    names = list(fields)[:MAX_BODY_FIELDS]
    return [
        InjectableInput(
            url=endpoint, method=method, location=location, name=name,
            example_value=fields[name],
            siblings={k: v for k, v in fields.items() if k != name},
        )
        for name in names
    ]


def multipart_fields(content_type: str, body: str) -> dict[str, str]:
    """The text fields of a ``multipart/form-data`` body, in order. File parts and
    anything unparsable are left out."""
    match = re.search(r'boundary="?([^";]+)"?', content_type or "", re.IGNORECASE)
    if not match:
        return {}
    fields: dict[str, str] = {}
    for part in body.split("--" + match.group(1)):
        head, sep, value = part.partition("\r\n\r\n")
        if not sep:
            head, sep, value = part.partition("\n\n")
        if not sep:
            continue
        disposition = next((line for line in head.splitlines()
                            if line.lower().startswith("content-disposition:")), "")
        name = re.search(r'\bname="([^"]*)"', disposition)
        if not name or re.search(r"\bfilename\*?=", disposition):
            continue
        fields[name.group(1)] = value.removesuffix("\r\n").removesuffix("\n")
    return fields


def _stringify(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    return json.dumps(value)


# ------------------------------------------------------------------- utils


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _looks_like_html(text: str) -> bool:
    head = text[:500].lstrip().lower()
    return head.startswith("<!doctype") or head.startswith("<html") or "<html" in head


def _dedupe(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


__all__ = [
    "MAX_HEADER_ENDPOINTS",
    "MAX_SCRIPTS",
    "MAX_SCRIPT_BYTES",
    "MAX_SITEMAP_FILES",
    "MAX_SITEMAP_URLS",
    "PROBED_HEADERS",
    "body_inputs",
    "cookie_inputs",
    "decode_sitemap_body",
    "header_inputs",
    "is_asset_path",
    "mine_js_endpoints",
    "parse_robots",
    "parse_sitemap",
    "set_cookie_pairs",
    "walk_json_urls",
]
