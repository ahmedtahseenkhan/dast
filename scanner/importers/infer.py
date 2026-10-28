"""Infer an OpenAPI 3 description from recorded traffic — no model, just statistics.

Plenty of APIs have no specification: an internal service, a SPA's backend, a
partner endpoint that was never documented. What they do have is traffic. A HAR
capture of someone using the application lists every request it really makes, and
from enough of those requests the *shape* of the API can be read off directly:

* **Routes.** ``/users/41``, ``/users/42`` and ``/users/97`` are one route,
  ``/users/{userId}``. Identifier-looking segments (numbers, UUIDs, long hex, opaque
  tokens — the same classification the crawler uses, :func:`scanner.inputs.
  classify_segment`), CMS slugs and e-mail addresses become path parameters, named
  after the literal segment before them.
* **Types.** Every observed value of a parameter or field votes for a type: all
  integers → ``integer``; integers and decimals → ``number``; anything else mixed in
  → ``string``. Strings that are all UUIDs, e-mails, dates, date-times or URLs get
  that ``format``.
* **Required.** A query parameter or body field present in every observed request
  of an operation is marked required; one seen in only some is optional.
* **Responses.** Each observed status code is listed, with a schema inferred from
  the JSON response bodies the capture holds.
* **Authentication.** The *kind* of credential (bearer, basic, API-key header or
  query parameter) becomes a security scheme. Never its value.

All of it is inference from what was observed, and the document says so: an
operation seen once has guessed required fields, a parameter never sent is
invisible, and a value seen only as ``"1"`` reads as an integer even if the API
would take ``"abc"``. The point is a reviewable starting contract — far better than
no contract, and immediately usable as a scan's API definition — not a claim about
what the API promises.

**Credentials and personal data.** A capture of a logged-in session carries live
tokens, and its parameter values are often personal data. Nothing here copies a
header or cookie value; examples are withheld for any parameter whose name or value
looks secret, e-mail examples are replaced with a placeholder, response bodies
contribute types only, and observed-value lists are kept only for short enum-like
tokens (``sort=asc``). The result is still worth reviewing before it is shared.

Parsing only — no network.
"""

from __future__ import annotations

import base64
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote, urlsplit

from scanner.inputs import classify_segment

from .har import _is_analytics, _is_static, _query_params, load_har

OPENAPI_VERSION = "3.0.3"

#: Methods an OpenAPI path item can hold; anything else in a capture is skipped.
_METHODS = ("get", "put", "post", "delete", "patch", "head", "trace")

#: How many samples of one operation feed its schemas. Enough to see optional
#: fields and mixed types; beyond it a polling endpoint only costs time.
_MAX_SAMPLES_PER_OPERATION = 50

#: Observed-value lists are kept for at most this many distinct values …
_MAX_OBSERVED_VALUES = 10
#: … and only when every value looks like an enum member, not data.
_ENUM_TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,23}$")

#: Examples longer than this are withheld: long values are documents, tokens or
#: free text, none of which belong in a shared spec.
_MAX_EXAMPLE_LEN = 64

#: JSON schema inference stops descending here, and caps object width.
_MAX_DEPTH = 8
_MAX_PROPERTIES = 200

#: Parameter / field names whose values are credentials or one-time secrets. The
#: match is deliberately broad: it only decides whether an *example* is shown, so a
#: false positive (``country_code``) costs an example and nothing else.
_SENSITIVE_NAME_RE = re.compile(
    r"(?i)(pass(word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|auth|session|"
    r"sess|^sid$|signature|^sig$|otp|nonce|code|credential|cookie|jwt|bearer|private|"
    r"ssn|card|cvv|iban)"
)

#: Field names whose values identify a person. Examples for them are withheld too:
#: a spec is shared more widely than the capture it came from. Plain ``name`` is not
#: here — on a request it is as often a product's name as a person's.
_PERSONAL_NAME_RE = re.compile(
    r"(?i)(user_?name|login|phone|mobile|msisdn|address|street|postcode|zip|birth|^dob$|"
    r"first_?name|last_?name|full_?name|surname|given_?name|family_?name|national_?id|"
    r"passport|cnic)"
)

#: Values shaped like credentials, whatever the parameter is called.
_SECRET_VALUE_RES = (
    re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$"),  # JWT
    re.compile(r"^(?:AKIA|ASIA)[0-9A-Z]{16}$"),  # AWS access key id
    re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_\-+/=]{24,}$"),  # long opaque token
)

#: Query parameters that carry an API credential. Described as a security scheme
#: and left out of ``parameters`` — the scan's auth settings supply them, and a
#: scanner injecting into its own credential tests nothing.
_QUERY_CREDENTIAL_RE = re.compile(
    r"(?i)^(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|key|token)$"
)

#: Request headers that carry an API credential (besides ``Authorization``).
_HEADER_CREDENTIALS = frozenset(
    {"x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token",
     "x-session-token"}
)

_INT_RE = re.compile(r"^-?(?:0|[1-9]\d{0,17})$")
_NUM_RE = re.compile(r"^-?(?:0|[1-9]\d*)\.\d+(?:[eE][-+]?\d+)?$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_EMAIL_RE = re.compile(r"^[^@\s/]+@[^@\s/]+\.[A-Za-z]{2,}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$"
)
_URI_RE = re.compile(r"^https?://\S+$")
#: A CMS slug: three or more lowercase words joined by hyphens.
_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+){2,}$")
_EXTENSION_RE = re.compile(r"^(?P<stem>.+?)(?P<ext>\.[A-Za-z][A-Za-z0-9]{0,4})$")

_EMAIL_PLACEHOLDER = "user@example.com"


@dataclass
class InferenceResult:
    """The inferred document and an account of how it was produced."""

    spec: dict[str, Any] = field(default_factory=dict)
    operations: int = 0
    #: Requests that contributed to the document.
    samples: int = 0
    #: Why the other entries did not: static, analytics, other_host, page,
    #: preflight, unsupported_method, malformed.
    skipped: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "openapi": self.spec,
            "operations": self.operations,
            "samples": self.samples,
            "skipped": dict(self.skipped),
            "warnings": list(self.warnings),
        }


# ------------------------------------------------------------- value typing
def _is_secret_value(value: str) -> bool:
    return any(rx.match(value) for rx in _SECRET_VALUE_RES)


def _text_schema(value: str) -> dict[str, Any]:
    """Schema for a value that arrived as text (query string, form field, path)."""
    v = value.strip()
    if v in {"true", "false"}:
        return {"type": "boolean"}
    if _INT_RE.match(v):
        return {"type": "integer"}
    if _NUM_RE.match(v):
        return {"type": "number"}
    return _string_schema(value)


def _string_schema(value: str) -> dict[str, Any]:
    """Schema for a value that is a string *by type* (a JSON string). Only the
    format is inferred — ``"42"`` in JSON is the string "42", not an integer."""
    if _UUID_RE.match(value):
        return {"type": "string", "format": "uuid"}
    if _EMAIL_RE.match(value):
        return {"type": "string", "format": "email"}
    if _DATETIME_RE.match(value):
        return {"type": "string", "format": "date-time"}
    if _DATE_RE.match(value):
        return {"type": "string", "format": "date"}
    if _URI_RE.match(value):
        return {"type": "string", "format": "uri"}
    return {"type": "string"}


def _json_schema(value: Any, depth: int = 0) -> dict[str, Any]:
    """Schema for a parsed JSON value."""
    if value is None:
        return {"nullable": True}
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        return _string_schema(value)
    if depth >= _MAX_DEPTH:
        return {}
    if isinstance(value, list):
        items: dict[str, Any] | None = None
        for item in value[:20]:
            s = _json_schema(item, depth + 1)
            items = s if items is None else _merge(items, s)
        return {"type": "array", "items": items or {}}
    if isinstance(value, dict):
        props = {
            str(k): _json_schema(v, depth + 1)
            for k, v in list(value.items())[:_MAX_PROPERTIES]
        }
        out: dict[str, Any] = {"type": "object", "properties": props}
        if props:
            out["required"] = sorted(props)
        return out
    return {}


def _merge(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    """The narrowest schema both observations satisfy."""
    nullable = bool(a.get("nullable") or b.get("nullable"))
    ta, tb = a.get("type"), b.get("type")
    if ta is None and set(a) <= {"nullable"}:
        out = dict(b)
    elif tb is None and set(b) <= {"nullable"}:
        out = dict(a)
    elif ta == tb == "object":
        pa, pb = a.get("properties", {}), b.get("properties", {})
        props = {
            k: (_merge(pa[k], pb[k]) if k in pa and k in pb else dict(pa.get(k) or pb[k]))
            for k in sorted({*pa, *pb})
        }
        out = {"type": "object", "properties": props}
        required = sorted(set(a.get("required", [])) & set(b.get("required", [])))
        if required:
            out["required"] = required
    elif ta == tb == "array":
        out = {"type": "array", "items": _merge(a.get("items") or {}, b.get("items") or {})}
    elif ta == tb:
        out = {"type": ta}
        if a.get("format") and a.get("format") == b.get("format"):
            out["format"] = a["format"]
    elif {ta, tb} == {"integer", "number"}:
        out = {"type": "number"}
    elif "string" in {ta, tb} and {ta, tb} <= {"string", "integer", "number", "boolean"}:
        # A field seen as both 7 and "seven" accepts text; text is the safe reading.
        out = {"type": "string"}
    else:
        out = {"description": "Observed with more than one type."}
    if nullable:
        out["nullable"] = True
    return out


def _safe_example(name: str, value: Any) -> Any | None:
    """An example fit to publish, or None. Withholds anything secret-looking."""
    if _SENSITIVE_NAME_RE.search(name or "") or _PERSONAL_NAME_RE.search(name or ""):
        return None
    if isinstance(value, bool | int | float):
        return value
    if not isinstance(value, str) or not value:
        return None
    if len(value) > _MAX_EXAMPLE_LEN or _is_secret_value(value):
        return None
    if _EMAIL_RE.match(value):
        return _EMAIL_PLACEHOLDER
    return value


def _typed(value: str, schema: dict[str, Any]) -> Any:
    """A text value as its inferred JSON type, for an example."""
    t = schema.get("type")
    try:
        if t == "integer":
            return int(value)
        if t == "number":
            return float(value)
    except ValueError:
        return value
    if t == "boolean":
        return value == "true"
    return value


# ------------------------------------------------------------------ paths
def _camel(text: str) -> str:
    """``blog-posts`` → ``blogPosts``; ``get api products by productId`` →
    ``getApiProductsByProductId`` (later words keep their inner capitals)."""
    words = [w for w in re.split(r"[^A-Za-z0-9]+", text) if w]
    if not words:
        return ""
    return words[0].lower() + "".join(w[:1].upper() + w[1:] for w in words[1:])


def _singular(word: str) -> str:
    w = word.lower()
    if w.endswith("ies") and len(w) > 4:
        return word[:-3] + "y"
    if w.endswith("ses") and len(w) > 4:
        return word[:-2]
    if w.endswith("s") and not w.endswith("ss") and len(w) > 2:
        return word[:-1]
    return word


def _segment_kind(segment: str) -> str | None:
    """Placeholder kind for one decoded path segment, or None for a literal."""
    stem = segment
    m = _EXTENSION_RE.match(segment)
    if m:
        stem = m.group("stem")
    if _EMAIL_RE.match(stem):
        return "email"
    kind = classify_segment(segment)
    if kind is not None:
        return kind
    if _SLUG_RE.match(stem):
        return "slug"
    return None


_KIND_SUFFIX = {"id": "Id", "uuid": "Id", "hash": "Id", "token": "Token",
                "slug": "Slug", "email": "Email"}


def template_path(path: str) -> tuple[str, list[tuple[str, str, str]]]:
    """``("/users/{userId}/orders/{orderId}", [(name, kind, value), …])`` for a
    concrete path. Deterministic: the same path always yields the same template, so
    every sample of a route lands on one operation."""
    segments = path.split("/")
    out: list[str] = []
    params: list[tuple[str, str, str]] = []
    used: Counter[str] = Counter()
    prev_literal = ""
    for segment in segments:
        decoded = unquote(segment)
        kind = _segment_kind(decoded) if decoded else None
        if kind is None:
            out.append(segment)
            if decoded:
                prev_literal = decoded
            continue
        ext = ""
        m = _EXTENSION_RE.match(decoded)
        if m and kind != "email":
            decoded, ext = m.group("stem"), m.group("ext")
        base = _camel(_singular(prev_literal)) if prev_literal else ""
        name = (base + _KIND_SUFFIX[kind]) if base else kind
        used[name] += 1
        if used[name] > 1:
            name = f"{name}{used[name]}"
        out.append("{" + name + "}" + ext)
        params.append((name, kind, decoded))
        prev_literal = ""  # /a/{x}/{y}: y is not "an a"
    return "/".join(out) or "/", params


# ---------------------------------------------------------------- the capture
def _mime(value: Any) -> str:
    return str(value or "").split(";")[0].strip().lower()


def _response_json(response: dict) -> Any:
    content = response.get("content")
    if not isinstance(content, dict) or "json" not in _mime(content.get("mimeType")):
        return None
    text = content.get("text")
    if not isinstance(text, str) or not text:
        return None
    if str(content.get("encoding") or "").lower() == "base64":
        try:
            text = base64.b64decode(text).decode("utf-8", "replace")
        except ValueError:
            return None
    try:
        return json.loads(text)
    except ValueError:
        return None


@dataclass
class _Op:
    method: str
    template: str
    samples: int = 0
    path_params: dict[str, dict[str, Any]] = field(default_factory=dict)
    path_values: dict[str, list[str]] = field(default_factory=dict)
    query: dict[str, dict[str, Any]] = field(default_factory=dict)
    query_seen: Counter[str] = field(default_factory=Counter)
    query_values: dict[str, list[str]] = field(default_factory=dict)
    bodies: dict[str, dict[str, Any]] = field(default_factory=dict)  # mime -> schema
    body_examples: dict[str, dict[str, Any]] = field(default_factory=dict)
    responses: dict[str, Counter[str]] = field(default_factory=dict)  # status -> mimes
    response_schemas: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    security: set[str] = field(default_factory=set)


def _form_fields(post: dict) -> tuple[dict[str, str], set[str]]:
    """Form fields and the names of file fields, from HAR ``postData``."""
    fields: dict[str, str] = {}
    files: set[str] = set()
    params = post.get("params")
    if isinstance(params, list) and params:
        for p in params:
            if isinstance(p, dict) and p.get("name"):
                name = str(p["name"])
                if p.get("fileName"):
                    files.add(name)
                else:
                    fields[name] = str(p.get("value", "") or "")
        return fields, files
    for chunk in str(post.get("text") or "").split("&"):
        if chunk:
            name, _, value = chunk.partition("=")
            if name:
                fields[unquote(name.replace("+", " "))] = unquote(value.replace("+", " "))
    return fields, files


def _object_schema(fields: dict[str, Any]) -> dict[str, Any]:
    props = {
        k: _text_schema(v) if isinstance(v, str) else _json_schema(v) for k, v in fields.items()
    }
    out: dict[str, Any] = {"type": "object", "properties": props}
    if props:
        out["required"] = sorted(props)
    return out


def _attach_examples(schema: dict[str, Any], value: Any, name: str = "", depth: int = 0) -> None:
    """Put a publishable example on each scalar property of ``schema``, taken from
    the first observed body. Containers recurse; nothing sensitive is attached."""
    if depth > _MAX_DEPTH:
        return
    if schema.get("type") == "object" and isinstance(value, dict):
        for k, sub in (schema.get("properties") or {}).items():
            if k in value and "example" not in sub:
                _attach_examples(sub, value[k], k, depth + 1)
        return
    if schema.get("type") == "array" or isinstance(value, dict | list):
        return
    if isinstance(value, str) and schema.get("type") in {"integer", "number", "boolean"}:
        value = _typed(value, schema)
    example = _safe_example(name, value)
    if example is not None:
        schema["example"] = example


def _auth_schemes(request: dict, query: dict[str, str]) -> dict[str, dict[str, Any]]:
    """Security schemes this request used — the kind of credential, never its value."""
    out: dict[str, dict[str, Any]] = {}
    for h in request.get("headers") or []:
        if not isinstance(h, dict):
            continue
        name = str(h.get("name") or "")
        lower = name.lower()
        value = str(h.get("value") or "")
        if lower == "authorization":
            scheme = value.split(" ", 1)[0].lower()
            if scheme == "bearer":
                out["bearerAuth"] = {"type": "http", "scheme": "bearer"}
            elif scheme == "basic":
                out["basicAuth"] = {"type": "http", "scheme": "basic"}
            else:
                out["authorizationHeader"] = {
                    "type": "apiKey", "in": "header", "name": "Authorization"
                }
        elif lower in _HEADER_CREDENTIALS:
            out[f"{_camel(name)}Header"] = {"type": "apiKey", "in": "header", "name": name}
    for name in query:
        if _QUERY_CREDENTIAL_RE.match(name):
            out[f"{_camel(name)}Query"] = {"type": "apiKey", "in": "query", "name": name}
    return out


def _has_cookies(request: dict) -> bool:
    if request.get("cookies"):
        return True
    return any(
        isinstance(h, dict) and str(h.get("name") or "").lower() == "cookie"
        for h in request.get("headers") or []
    )


def _pick_host(entries: list[dict]) -> tuple[str | None, Counter[str]]:
    """The host most API-like requests went to, and the count per host."""
    hosts: Counter[str] = Counter()
    for entry in entries:
        request = entry.get("request") if isinstance(entry, dict) else None
        if not isinstance(request, dict):
            continue
        url = str(request.get("url") or "")
        host = (urlsplit(url).hostname or "").lower()
        if host and not _is_analytics(url) and not _is_static(entry, url):
            hosts[host] += 1
    return (hosts.most_common(1)[0][0] if hosts else None), hosts


def infer_openapi(
    har: str | dict,
    base_url: str | None = None,
    include_hosts: set[str] | None = None,
    title: str | None = None,
) -> InferenceResult:
    """Infer an OpenAPI 3.0 document from a HAR capture.

    The capture is narrowed to one API: ``include_hosts`` when given, else the host
    of ``base_url``, else the host most of the capture's non-static requests went to
    (the others are counted under ``skipped["other_host"]`` and named in a warning).
    Plain page navigations (a GET with no query string answered with HTML), CORS
    preflights, static assets and analytics beacons are skipped.
    """
    result = InferenceResult()
    doc = har if isinstance(har, dict) else load_har(har)
    log = doc.get("log") if isinstance(doc, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list) or not entries:
        result.warnings.append("the capture has no entries — is it a HAR file?")
        return result
    entries = [e for e in entries if isinstance(e, dict)]

    hosts = {h.lower() for h in (include_hosts or set())}
    if not hosts and base_url:
        h = urlsplit(base_url).hostname
        if h:
            hosts.add(h.lower())
    picked, per_host = _pick_host(entries)
    if not hosts and picked:
        hosts = {picked}
        others = [h for h, _ in per_host.most_common() if h != picked]
        if others:
            more = f" and {len(others) - 5} more" if len(others) > 5 else ""
            shown = ", ".join(others[:5]) + more
            result.warnings.append(
                f"the capture also reached {shown}; only {picked} is described. "
                "Infer again with that host's URL to describe another."
            )

    skipped: Counter[str] = Counter()
    ops: dict[tuple[str, str], _Op] = {}
    schemes: dict[str, dict[str, Any]] = {}
    origin = ""
    cookie_requests = 0

    for entry in entries:
        request = entry.get("request")
        if not isinstance(request, dict):
            skipped["malformed"] += 1
            continue
        url = str(request.get("url") or "")
        parts = urlsplit(url)
        if not parts.scheme or not parts.hostname:
            skipped["malformed"] += 1
            continue
        if _is_analytics(url):
            skipped["analytics"] += 1
            continue
        if _is_static(entry, url):
            skipped["static"] += 1
            continue
        if parts.hostname.lower() not in hosts:
            skipped["other_host"] += 1
            continue
        method = str(request.get("method") or "GET").lower()
        if method == "options":
            skipped["preflight"] += 1
            continue
        if method not in _METHODS:
            skipped["unsupported_method"] += 1
            continue
        response = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        resp_mime = _mime((response.get("content") or {}).get("mimeType"))
        query = _query_params(request, url)
        post = request.get("postData") if isinstance(request.get("postData"), dict) else None
        if method == "get" and not query and resp_mime == "text/html":
            skipped["page"] += 1
            continue

        origin = origin or f"{parts.scheme}://{parts.netloc}"
        template, path_params = template_path(parts.path or "/")
        op = ops.setdefault((template, method), _Op(method=method, template=template))
        op.samples += 1
        result.samples += 1
        if _has_cookies(request):
            cookie_requests += 1
        used = _auth_schemes(request, query)
        schemes.update(used)
        op.security.update(used)

        status = str(response.get("status") or "")
        if status and status != "0":
            op.responses.setdefault(status, Counter())[resp_mime] += 1

        if op.samples > _MAX_SAMPLES_PER_OPERATION:
            continue  # route and status counted; schemas have seen enough

        for name, kind, value in path_params:
            s = _text_schema(value) if kind == "id" else _string_schema(value)
            if kind in {"hash", "token", "slug"}:
                s = {"type": "string"}
            op.path_params[name] = _merge(op.path_params[name], s) if name in op.path_params else s
            op.path_values.setdefault(name, []).append(value)

        for name, value in query.items():
            if _QUERY_CREDENTIAL_RE.match(name):
                continue  # a credential, described as a security scheme instead
            s = _text_schema(value)
            op.query[name] = _merge(op.query[name], s) if name in op.query else s
            op.query_seen[name] += 1
            op.query_values.setdefault(name, []).append(value)

        if post is not None:
            mime = _mime(post.get("mimeType")) or "application/octet-stream"
            body_schema: dict[str, Any] | None = None
            example_source: Any = None
            if "json" in mime:
                try:
                    parsed = json.loads(post.get("text") or "")
                except ValueError:
                    parsed = None
                if parsed is not None:
                    body_schema, example_source = _json_schema(parsed), parsed
            elif "form" in mime:
                fields, files = _form_fields(post)
                body_schema = _object_schema(fields)
                for f in files:
                    body_schema["properties"][f] = {"type": "string", "format": "binary"}
                    body_schema.setdefault("required", []).append(f)
                    body_schema["required"].sort()
                example_source = fields
            else:
                body_schema = {"type": "string"}
            if body_schema is not None:
                prior = op.bodies.get(mime)
                op.bodies[mime] = _merge(prior, body_schema) if prior else body_schema
                op.body_examples.setdefault(mime, {"value": example_source})

        body = _response_json(response)
        if body is not None and status:
            key = (status, resp_mime)
            s = _json_schema(body)
            prior = op.response_schemas.get(key)
            op.response_schemas[key] = _merge(prior, s) if prior else s

    result.skipped = dict(skipped)
    if not ops:
        result.warnings.append(
            "no API requests left after skipping static assets, analytics, page loads "
            "and other hosts — record the capture while using the feature you want to scan"
        )
        return result

    if cookie_requests:
        result.warnings.append(
            f"{cookie_requests} request(s) carried cookies; cookie-based sessions are not "
            "described as a security scheme — configure the scan's login instead"
        )
    single = sum(1 for o in ops.values() if o.samples == 1)
    if single:
        result.warnings.append(
            f"{single} operation(s) were seen only once: every parameter they sent is "
            "marked required, which may be stricter than the API really is"
        )

    result.spec = _render(ops, schemes, base_url or origin, title, result.samples, hosts)
    result.operations = len(ops)
    return result


def _render(
    ops: dict[tuple[str, str], _Op],
    schemes: dict[str, dict[str, Any]],
    server: str,
    title: str | None,
    samples: int,
    hosts: set[str],
) -> dict[str, Any]:
    paths: dict[str, dict[str, Any]] = {}
    operation_ids: Counter[str] = Counter()
    for (template, method), op in sorted(ops.items()):
        params: list[dict[str, Any]] = []
        for name, schema in op.path_params.items():
            # Examples go on the *schema*: that is where the OpenAPI importer reads a
            # sample from, and a real observed id reaches the handler where an
            # invented "1" may only reach a 404.
            p: dict[str, Any] = {
                "name": name, "in": "path", "required": True, "schema": dict(schema),
            }
            values = op.path_values.get(name) or []
            if values and not any(_is_secret_value(v) for v in values):
                example = _safe_example(name, _typed(values[0], schema))
                if example is not None:
                    p["schema"]["example"] = example
            params.append(p)
        sampled = min(op.samples, _MAX_SAMPLES_PER_OPERATION)
        for name, schema in sorted(op.query.items()):
            p = {"name": name, "in": "query", "required": op.query_seen[name] == sampled,
                 "schema": dict(schema)}
            values = op.query_values.get(name) or []
            example = _safe_example(name, _typed(values[0], schema)) if values else None
            if example is not None:
                p["schema"]["example"] = example
            distinct = list(dict.fromkeys(values))
            if (
                1 < len(distinct) <= _MAX_OBSERVED_VALUES
                and not _SENSITIVE_NAME_RE.search(name)
                and all(_ENUM_TOKEN_RE.match(v) for v in distinct)
            ):
                # Not an ``enum``: two observed values do not prove a closed set.
                p["schema"]["x-observed-values"] = distinct
            params.append(p)

        operation: dict[str, Any] = {
            "operationId": "",
            "summary": f"{method.upper()} {template}",
            "x-observed-samples": op.samples,
        }
        base_id = _camel(f"{method} {template.replace('{', ' by ').replace('}', ' ')}") or method
        operation_ids[base_id] += 1
        operation["operationId"] = (
            base_id if operation_ids[base_id] == 1 else f"{base_id}{operation_ids[base_id]}"
        )
        if params:
            operation["parameters"] = params
        if op.bodies:
            content: dict[str, Any] = {}
            for mime, schema in sorted(op.bodies.items()):
                schema = json.loads(json.dumps(schema))  # detach before annotating
                example = (op.body_examples.get(mime) or {}).get("value")
                if example is not None:
                    _attach_examples(schema, example)
                content[mime] = {"schema": schema}
            operation["requestBody"] = {"required": True, "content": content}
        responses: dict[str, Any] = {}
        for status, mimes in sorted(op.responses.items()):
            entry: dict[str, Any] = {"description": f"Observed {sum(mimes.values())}×"}
            content = {}
            for mime in sorted(m for m in mimes if m):
                schema = op.response_schemas.get((status, mime))
                content[mime] = {"schema": schema} if schema else {}
            if content:
                entry["content"] = content
            responses[status] = entry
        operation["responses"] = responses or {
            "default": {"description": "No response was recorded for this request."}
        }
        if op.security:
            operation["security"] = [{name: []} for name in sorted(op.security)]
        paths.setdefault(template, {})[method] = operation

    host_list = ", ".join(sorted(hosts))
    spec: dict[str, Any] = {
        "openapi": OPENAPI_VERSION,
        "info": {
            "title": title or f"{host_list} (inferred from traffic)",
            "version": "inferred",
            "description": (
                f"Inferred by NovaScan from {samples} recorded request(s) on "
                f"{datetime.now(UTC):%Y-%m-%d}. Routes, types and required fields are read "
                "off observed traffic, not declared by the API — review before treating this "
                "as the contract. Example values for anything secret-looking are withheld."
            ),
        },
        "servers": [{"url": server.rstrip("/")}] if server else [],
        "paths": paths,
        "x-novascan-inferred": True,
    }
    if schemes:
        spec["components"] = {"securitySchemes": dict(sorted(schemes.items()))}
    return spec


def to_yaml(spec: dict[str, Any]) -> str:
    """The document as YAML, keys in document order."""
    import yaml

    return yaml.safe_dump(spec, sort_keys=False, allow_unicode=True, width=100)


__all__ = ["OPENAPI_VERSION", "InferenceResult", "infer_openapi", "template_path", "to_yaml"]
