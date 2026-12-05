"""Probe transport contract — the boundary between detection and the network.

A **check** (intelligence layer) decides *what* to send by building
:class:`ProbeRequest` objects and reading :class:`ProbeResult` objects back. The
**executor** (scanner core) is the only thing that actually sends them, through the
scope-guarded HTTP engine. The check never imports the engine; it only ever holds a
:class:`Prober` — which is exactly the RPC boundary that lets the intelligence
layer become a remote service later (the brain says "send this", the local agent
sends it and returns the result).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Protocol, runtime_checkable
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from scanner.inputs import InjectableInput, InputLocation

#: Statuses a rate limiter refuses with: 429 Too Many Requests, and 503, which nginx
#: ``limit_req`` answers by default. The engine backs off on exactly these (honouring
#: Retry-After), and every layer that retries a refused request retries on these.
RATE_LIMIT_STATUSES = frozenset({429, 503})


class ScanStopped(Exception):
    """Signals that a scan must stop early — time limit, request budget, or a user
    cancel. A governed prober raises it; the detection engine catches it and returns
    the findings gathered so far. ``reason`` is a short human string."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class HttpTransaction:
    method: str
    url: str
    status_code: int
    response_headers: dict[str, str]
    text: str
    elapsed_ms: float
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None


#: The boundary between two cookies in a merged ``Set-Cookie`` value: a comma followed
#: by the next ``name=``. A comma inside an ``Expires`` date ("Wed, 21 Oct 2026 …") is
#: followed by a day number and a space, never by ``name=``, so it does not split.
_SET_COOKIE_BOUNDARY = re.compile(r",(?=\s*[^;,=\s]+=)")


def set_cookies(tx: HttpTransaction) -> list[str]:
    """Each ``Set-Cookie`` the response sent, one string per cookie.

    The executor stores response headers as a dict, and httpx joins repeated headers
    with ", ", so a response that set ``sid`` and ``tracking`` arrives as one value.
    Judged as one string, ``sid``'s ``Secure``/``HttpOnly`` covered ``tracking`` too.
    Every check that reads ``Set-Cookie`` splits it here, the same way."""
    out: list[str] = []
    for name, value in (tx.response_headers or {}).items():
        if name.lower() == "set-cookie" and value:
            out += [p.strip() for p in _SET_COOKIE_BOUNDARY.split(value) if p.strip()]
    return out


def cookie_parts(set_cookie: str) -> tuple[str, str, set[str]]:
    """``(name, value, attribute names lower-cased)`` of one ``Set-Cookie``. The
    attributes are parsed, not searched for: a cookie named ``secure_pref`` is not a
    ``Secure`` flag."""
    pair, _, rest = set_cookie.partition(";")
    name, _, value = pair.partition("=")
    attrs = {a.split("=", 1)[0].strip().lower() for a in rest.split(";") if a.strip()}
    return name.strip(), value.strip(), attrs


@dataclass(frozen=True)
class ProbeRequest:
    method: str
    url: str
    params: dict[str, str] = field(default_factory=dict)  # merged into the query string
    data: dict[str, str] = field(default_factory=dict)  # form body
    headers: dict[str, str] = field(default_factory=dict)
    marker: str = ""
    meta: dict[str, Any] = field(default_factory=dict)
    # Multipart file parts: name -> (filename, content, content_type). Present only
    # for upload probes; the executor forwards these to httpx as ``files=``.
    files: dict[str, Any] = field(default_factory=dict)
    # Per-request cookie overrides (name -> value). The executor merges these OVER
    # the engine's session cookie jar, so a COOKIE-input probe replaces just the one
    # targeted cookie and every other authenticated-session cookie is still sent —
    # an authenticated scan does not log itself out by clobbering the whole Cookie
    # header. Empty for all other probes.
    cookies: dict[str, str] = field(default_factory=dict)
    # Raw request body (e.g. an XML document for XXE). Mutually exclusive with
    # ``data``/``files``; sent verbatim with the given headers' Content-Type.
    content: str | None = None


@dataclass(frozen=True)
class ProbeResult:
    request: ProbeRequest
    transaction: HttpTransaction | None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.transaction is not None


@runtime_checkable
class Prober(Protocol):
    """Sends a probe through the scope gate and returns the observed transaction."""

    async def send(self, probe: ProbeRequest) -> ProbeResult: ...


def merge_query(url: str, params: dict[str, str]) -> str:
    if not params:
        return url
    parts = urlsplit(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q.update(params)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))


#: Marks where an XML_ELEMENT input's value goes in its body template.
VALUE_PLACEHOLDER = "__DAST_VALUE__"


def xml_escape(value: str) -> str:
    """Escape a value for XML element text.

    Deliberately escaped, not raw: an unescaped ``<`` makes the document malformed,
    the server rejects it as a parse error, and the probe has tested the XML parser
    instead of the handler behind it — the same trap a mistyped GraphQL variable
    falls into. Checks that need raw XML (XXE) build their own documents.
    """
    return (
        value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    )


def json_body(fields: dict[str, str]) -> object:
    """Assemble a JSON request body from field names that may be JSON pointers.

    A name starting with ``/`` is a pointer into the body's structure —
    ``/user/address/city`` nests three levels, ``/items/0/sku`` puts an object in an
    array — because a spec-derived body is only accepted if it has the shape the
    schema describes. A name *without* a leading slash is a plain top-level key: the
    crawler and the Postman/HAR importers observe already-flat bodies and name their
    fields directly, and those must keep working unchanged.

    Sending ``{"/user/address/city": "x"}`` — which is what a flat assembly produces
    from a pointer — is rejected by any validating API, so every payload aimed at a
    nested field would have been graded against a 422 instead of the handler.
    """
    root: object = [] if any(_first_segment_is_index(k) for k in fields) else {}
    for name, value in fields.items():
        if not name.startswith("/"):
            if isinstance(root, dict):
                root[name] = value
            continue
        _set_pointer(root, name[1:].split("/"), value)
    return root


def _first_segment_is_index(name: str) -> bool:
    return name.startswith("/") and name[1:].split("/")[0].isdigit()


def _container_for(next_segment: str) -> object:
    return [] if next_segment.isdigit() else {}


def _set_pointer(root: object, segments: list[str], value: str) -> None:
    """Write ``value`` at ``segments`` in ``root``, creating containers on the way.

    Whether a level is an object or an array is decided by the *next* segment: a
    numeric one means the parent has to be a list. Unescapes RFC 6901's ``~1``/``~0``
    so a field whose real name contains a slash still lands in the right place.
    """
    cur = root
    for depth, segment in enumerate(segments[:-1]):
        nxt = segments[depth + 1]
        if isinstance(cur, list) and segment.isdigit():
            index = int(segment)
            while len(cur) <= index:
                cur.append(None)
            if not isinstance(cur[index], (dict, list)):
                cur[index] = _container_for(nxt)
            cur = cur[index]
        elif isinstance(cur, dict):
            key = _unescape(segment)
            if not isinstance(cur.get(key), (dict, list)):
                cur[key] = _container_for(nxt)
            cur = cur[key]
        else:
            return  # the body's shape contradicts this pointer; skip the field
    last = segments[-1]
    if isinstance(cur, list) and last.isdigit():
        index = int(last)
        while len(cur) <= index:
            cur.append(None)
        cur[index] = value
    elif isinstance(cur, dict):
        cur[_unescape(last)] = value


def _unescape(segment: str) -> str:
    return segment.replace("~1", "/").replace("~0", "~")


def expecting_delay(probe: ProbeRequest) -> ProbeRequest:
    """``probe``, marked as one meant to be slow or to go unanswered: a time-based
    payload that makes the server sleep, or an out-of-band one that makes it reach out.
    No answer is what such a probe often gets, so it is not sent again or counted as
    lost (detection/retry.py)."""
    return replace(probe, meta={**probe.meta, "expects_delay": True})


def mutate(inp: InjectableInput, value: str, marker: str = "") -> ProbeRequest:
    """Build a probe that sets one injectable input to ``value``, leaving the rest.

    Query params ride in the URL; form-body params ride in the form; path params
    substitute into the URL template ``{name}``; JSON-body params ride in a JSON
    document (for API endpoints); cookie inputs ride in a per-request cookie override
    merged over the session jar; header inputs ride in a single request header.
    """
    method = (inp.method or "GET").upper()
    if inp.location == InputLocation.QUERY:
        params = {**inp.siblings, inp.name: value}  # carry the rest of the form
        return ProbeRequest(method=method, url=inp.url, params=params, marker=marker)
    if inp.location == InputLocation.BODY:
        method = method if method != "GET" else "POST"
        data = {**inp.siblings, inp.name: value}
        return ProbeRequest(method=method, url=inp.url, data=data, marker=marker)
    if inp.location == InputLocation.PATH:
        # The URL keeps ``{name}`` for the injectable segment; other path params are
        # already filled with samples. Substitute (URL-encoded) our value in.
        url = inp.url.replace("{" + inp.name + "}", quote(value, safe=""))
        return ProbeRequest(method=method, url=url, marker=marker)
    if inp.location == InputLocation.JSON_POINTER:
        method = method if method != "GET" else "POST"
        body = json_body({**inp.siblings, inp.name: value})
        return ProbeRequest(
            method=method, url=inp.url, content=json.dumps(body),
            headers={"Content-Type": "application/json"}, marker=marker,
        )
    if inp.location == InputLocation.XML_ELEMENT:
        method = method if method != "GET" else "POST"
        document = (inp.body_template or "").replace(
            VALUE_PLACEHOLDER, xml_escape(value)
        )
        headers = {"Content-Type": inp.siblings.get("__content_type__", "application/xml")}
        action = inp.siblings.get("__soap_action__")
        if action is not None:
            # SOAP 1.1 routes on this header, not on the URL; without it the server
            # cannot tell which operation the envelope is for.
            headers["SOAPAction"] = action
        return ProbeRequest(
            method=method, url=inp.url, content=document, headers=headers, marker=marker
        )
    if inp.location == InputLocation.COOKIE:
        # Inject into a single cookie. The value rides in ``cookies`` (NOT a raw
        # ``Cookie`` header) so the executor merges it over the engine's session jar:
        # the target still receives every other authenticated-session cookie and the
        # scan does not log itself out by replacing the whole Cookie header. Sending
        # ``headers={inp.name: value}`` here — the old fall-through — was a bug: it
        # emitted a bogus ``sid: <payload>`` header instead of ``Cookie: sid=...``.
        return ProbeRequest(method=method, url=inp.url, cookies={inp.name: value}, marker=marker)
    # HEADER (User-Agent, Referer, X-Forwarded-For, X-Forwarded-Host, …): set the one
    # named request header to the injected value. Any location not handled above also
    # lands here as a bare single-header probe. Leading and trailing whitespace is not
    # part of a header's value (RFC 9110), and the HTTP client refuses to send a value
    # that has it: " UNION SELECT …" into an empty Referer was never sent at all, sixty
    # SQL-injection probes per page of one scan. Trimmed, it is what a server receives.
    return ProbeRequest(method=method, url=inp.url, headers={inp.name: value.strip(" \t")},
                        marker=marker)
