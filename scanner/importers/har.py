"""Import a HAR (HTTP Archive) capture into injectable inputs.

A HAR is a browser's recording of a real session — every request the application
actually made, in the order it made them, with the parameters it really sends. For a
single-page app this is often the only complete description of the API surface that
exists anywhere, and the operator can produce one in thirty seconds from devtools.

Three things make a HAR different from a spec, and each is handled below:

**It is mostly noise.** A recorded page load is images, fonts, stylesheets, and
analytics beacons. Importing those unfiltered buries the twenty requests that matter
under two hundred that do not, and wastes the scan budget probing a PNG.

**It repeats itself.** The same endpoint appears dozens of times with different
values. Deduplicating by (method, endpoint, parameter names) collapses a 400-entry
capture into the handful of distinct shapes worth testing.

**It contains live credentials.** A HAR of an authenticated session holds session
cookies, bearer tokens, and often the login request with the password in the body.
This module therefore never returns header or cookie values, and callers must treat
an uploaded HAR as credential material — see :func:`parse_har` for what is and is not
extracted.

Parsing only — no network. Produced inputs still pass the scope gate when probed, so
importing a capture of a third-party host cannot cause it to be scanned.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint

from .model import ImportResult, Operation

_MAX_INPUTS = 2000

#: Response MIME prefixes that indicate a static subresource rather than an API
#: surface. Matched against the *response* type, which is more reliable than the
#: URL extension for CDN and bundler-generated paths.
_STATIC_MIME_PREFIXES = (
    "image/",
    "font/",
    "audio/",
    "video/",
    "text/css",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "application/font",
    "application/vnd.ms-fontobject",
)

#: Fallback for entries with no usable response MIME type.
_STATIC_EXTENSIONS = (
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3",
)

#: Hosts that are never the target: telemetry and tag managers that a recorded
#: session is full of. Scope would reject them anyway; dropping them here keeps the
#: imported surface readable.
_ANALYTICS_FRAGMENTS = (
    "google-analytics.", "googletagmanager.", "doubleclick.", "facebook.com/tr",
    "segment.io", "segment.com", "sentry.io", "datadoghq.", "newrelic.",
    "hotjar.", "mixpanel.", "intercom.io", "fullstory.com",
)


def load_har(text: str) -> dict:
    try:
        doc = json.loads(text)
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


def _is_static(entry: dict, url: str) -> bool:
    response = entry.get("response")
    mime = ""
    if isinstance(response, dict):
        content = response.get("content")
        if isinstance(content, dict):
            mime = str(content.get("mimeType") or "").lower()
    if mime and any(mime.startswith(p) for p in _STATIC_MIME_PREFIXES):
        return True
    if not mime:
        path = urlsplit(url).path.lower()
        return path.endswith(_STATIC_EXTENSIONS)
    return False


def _is_analytics(url: str) -> bool:
    lowered = url.lower()
    return any(fragment in lowered for fragment in _ANALYTICS_FRAGMENTS)


def _query_params(request: dict, url: str) -> dict[str, str]:
    """Prefer the parsed queryString; fall back to splitting the URL ourselves."""
    out: dict[str, str] = {}
    entries = request.get("queryString")
    if isinstance(entries, list) and entries:
        for entry in entries:
            if isinstance(entry, dict) and entry.get("name"):
                out[str(entry["name"])] = str(entry.get("value", "") or "")
        return out
    for chunk in (urlsplit(url).query or "").split("&"):
        if not chunk:
            continue
        name, _, value = chunk.partition("=")
        if name:
            out[name] = value
    return out


def _stringify(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    return json.dumps(value)


def _body_fields(request: dict) -> tuple[dict[str, str], bool]:
    """Return (fields, is_json) from postData, or ({}, False) if there is none."""
    post = request.get("postData")
    if not isinstance(post, dict):
        return {}, False
    mime = str(post.get("mimeType") or "").lower()

    if "json" in mime:
        try:
            parsed = json.loads(post.get("text") or "")
        except ValueError:
            return {}, False
        if not isinstance(parsed, dict):
            return {}, False
        return {k: _stringify(v) for k, v in parsed.items()}, True

    params = post.get("params")
    if isinstance(params, list) and params:
        return {
            str(p["name"]): str(p.get("value", "") or "")
            for p in params
            if isinstance(p, dict) and p.get("name")
        }, False

    if "form-urlencoded" in mime:
        out: dict[str, str] = {}
        for chunk in (post.get("text") or "").split("&"):
            if not chunk:
                continue
            name, _, value = chunk.partition("=")
            if name:
                out[name] = value
        return out, False
    return {}, False


def parse_har(
    har: str | dict,
    base_url: str | None = None,
    include_hosts: set[str] | None = None,
) -> ImportResult:
    """Turn a HAR capture into injectable inputs and endpoints.

    ``include_hosts`` restricts the import to those hostnames; when omitted and
    ``base_url`` is given, the host of ``base_url`` is used. A capture of an
    authenticated session routinely includes third-party hosts the operator has no
    authorization to test, so narrowing here keeps them out of the scan configuration
    entirely rather than relying on the scope gate to refuse them later.

    **Not extracted: headers and cookies.** A HAR of a logged-in session carries live
    session cookies and bearer tokens. Turning them into injectable inputs would copy
    those secrets into the scan record, the database, and any report generated from
    it. Header and cookie injection points are better configured deliberately via the
    auth options than harvested from a capture.
    """
    doc = har if isinstance(har, dict) else load_har(har)
    log = doc.get("log") if isinstance(doc, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        return ImportResult()

    hosts = set(include_hosts or set())
    if not hosts and base_url:
        host = urlsplit(base_url).hostname
        if host:
            hosts.add(host.lower())

    result = ImportResult()
    seen_endpoints: set[str] = set()
    seen_inputs: set[tuple[str, str, str, str]] = set()
    # Distinct request *shapes*: the same endpoint hit 200 times with different ids
    # is one thing to test, not 200.
    seen_shapes: set[tuple[str, str, tuple[str, ...]]] = set()
    seen_operations: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request")
        if not isinstance(request, dict):
            continue
        url = str(request.get("url") or "")
        if not url or not urlsplit(url).scheme:
            continue
        host = (urlsplit(url).hostname or "").lower()
        if hosts and host not in hosts:
            continue
        if _is_analytics(url) or _is_static(entry, url):
            continue

        method = str(request.get("method") or "GET").upper()
        query = _query_params(request, url)
        body, body_is_json = _body_fields(request)
        endpoint = canonical_endpoint(url)

        shape = (method, endpoint, tuple(sorted([*query, *body])))
        if shape in seen_shapes:
            continue
        seen_shapes.add(shape)

        if endpoint not in seen_endpoints:
            seen_endpoints.add(endpoint)
            result.endpoints.append(endpoint)

        # A capture has no templated paths; the recorded path is the operation's
        # identity. Distinct shapes of the same path (different parameter sets) are
        # already collapsed above, so one operation per method+path is right.
        operation = Operation(
            method=method, path=urlsplit(url).path or "/", url=endpoint,
            content_type=("application/json" if body_is_json else None) if body else None,
            summary=str((entry.get("response") or {}).get("status") or "") or "",
        )
        if operation.key not in seen_operations:
            seen_operations.add(operation.key)
            result.operations.append(operation)

        staged: list[InjectableInput] = []
        for name, value in query.items():
            staged.append(
                InjectableInput(
                    url=endpoint,
                    method=method,
                    location=InputLocation.QUERY,
                    name=name,
                    example_value=value,
                    siblings={k: v for k, v in query.items() if k != name},
                    operation=operation.key,
                )
            )
        for name, value in body.items():
            staged.append(
                InjectableInput(
                    url=endpoint,
                    method=method if method != "GET" else "POST",
                    location=(
                        InputLocation.JSON_POINTER if body_is_json else InputLocation.BODY
                    ),
                    name=name,
                    example_value=value,
                    siblings={k: v for k, v in body.items() if k != name},
                    operation=operation.key,
                )
            )

        for inp in staged:
            if inp.key in seen_inputs:
                continue
            seen_inputs.add(inp.key)
            result.inputs.append(inp)

        if len(result.inputs) >= _MAX_INPUTS:
            result.warnings.append(
                f"stopped after {_MAX_INPUTS} inputs — later entries in the capture "
                "were not expanded"
            )
            break
    result.count_inputs_per_operation()
    return result
