"""Shared discovery contract: the injectable inputs the crawler finds.

These value objects are the hand-off between the **scanner core** (which discovers
where user-controllable data enters the app) and the **intelligence layer** (which
decides what to inject there). They live in the scanner because the scanner
*produces* them; detection *consumes* them. Keeping them here means the crawler has
zero dependency on any detection logic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import unquote, urlsplit, urlunsplit


class InputLocation(StrEnum):
    QUERY = "query"
    BODY = "body"
    HEADER = "header"
    COOKIE = "cookie"
    PATH = "path"
    JSON_POINTER = "json_pointer"
    FILE = "file"  # multipart file-upload field; probed by the file-upload check only
    # One element of an XML request body — a SOAP envelope, or a REST endpoint
    # that takes application/xml. The document is carried on the input as a
    # template rather than rebuilt from the field name, because XML namespaces
    # and envelope structure cannot be reconstructed from a path alone.
    XML_ELEMENT = "xml_element"


_DEFAULT_PORT = {"http": 80, "https": 443}


def canonical_url(url: str) -> str:
    """``url`` with the spelling differences that don't change the resource removed:
    an empty path is ``/``, scheme and host are lower-case, a default port and the
    fragment are dropped; the query is kept. ``https://host`` and ``https://host/``
    are one place. A scan's seed is stored this way, so findings recorded against
    it keep one fingerprint whichever way the URL was typed (scan-reproducibility
    V21), and the diff matches findings on it."""
    try:
        parts = urlsplit(url or "")
        port = parts.port
    except ValueError:
        return url or ""
    if not parts.scheme or not parts.hostname:
        return url or ""
    scheme = parts.scheme.lower()
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"  # an IPv6 literal keeps its brackets
    if port is not None and port != _DEFAULT_PORT.get(scheme):
        host = f"{host}:{port}"
    return urlunsplit((scheme, host, parts.path or "/", parts.query, ""))


#: A path segment that is an object's identifier: a number, a UUID, a cuid, a Mongo
#: ObjectId or a ULID.
ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|c[a-z0-9]{24}"
    r"|[0-9a-f]{24}|[0-9A-HJKMNP-TV-Z]{26})$", re.IGNORECASE)


def id_path(url: str) -> tuple[str, int] | None:
    """(template, index) for a URL whose path holds exactly one identifier segment:
    ("/posts/{id}", 2) for /posts/cm…. None for any other path, including one with
    several identifiers, where which one names the object is a guess."""
    parts = urlsplit(url).path.split("/")
    found = [k for k, part in enumerate(parts) if part and ID_SEGMENT.match(part)]
    if len(found) != 1:
        return None
    k = found[0]
    return "/".join([*parts[:k], "{id}", *parts[k + 1:]]), k


def canonical_endpoint(url: str) -> str:
    """scheme://host[:port]/path with query and fragment stripped.

    Used as the identity of an endpoint so that ``/search?q=1`` and ``/search?q=2``
    collapse to one endpoint when deduplicating injectable inputs.
    """
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


@dataclass(frozen=True)
class InjectableInput:
    """One user-controllable input point discovered on the target.

    Identity (for dedup) is (method, endpoint, location, name) — deliberately NOT
    the example value, so the same parameter seen with different values is one input.
    """

    url: str  # the endpoint URL (query stripped); full context kept in metadata
    method: str
    location: InputLocation
    name: str
    example_value: str = ""
    # Other fields of the same form (name -> default value), sent alongside the
    # injected field so the target actually processes the request. Many apps only
    # run a handler when its submit button / hidden fields are present.
    # Excluded from equality/hash (it's context, not identity).
    siblings: dict[str, str] = field(default_factory=dict, compare=False)
    # For inputs imported from an API definition: the ``Operation.key`` they came
    # from ("GET /users/{id}"). Lets a selection made against the *document* be
    # applied to the inputs, and lets coverage be reported per declared endpoint.
    # Empty for crawled inputs, and excluded from identity like ``siblings``.
    operation: str = field(default="", compare=False)
    # For XML_ELEMENT inputs: the whole request document with this field's value
    # replaced by ``VALUE_PLACEHOLDER``. A raw body cannot be assembled from a name
    # and a sibling map the way a JSON one can — the namespaces, the envelope and the
    # element order all matter — so the importer that understood the schema builds
    # the document once and the probe substitutes into it.
    body_template: str = field(default="", compare=False)

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.method.upper(), canonical_endpoint(self.url), str(self.location), self.name)


# ------------------------------------------------------------ URL templating
#
# Crawled URLs repeat the same route with different identifiers (``/users/42``,
# ``/users/43``, …). Collapsing those to one template keeps the page budget for new
# routes, and the placeholder marks the segment as a PATH input. Placeholders use
# the OpenAPI ``{name}`` style so ``transport.mutate`` substitutes them exactly as it
# does for spec-imported inputs.

_NUMERIC_RE = re.compile(r"^\d+$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-+=]{20,}$")
_EXTENSION_RE = re.compile(r"^(?P<stem>.+?)(?P<ext>\.[A-Za-z0-9]{1,5})$")


def _split_extension(segment: str) -> tuple[str, str]:
    """``("123", ".html")`` for ``123.html``; ``("1.5", "")`` when the "extension"
    is numeric (a version-like segment, not a file suffix)."""
    m = _EXTENSION_RE.match(segment)
    if m and not _NUMERIC_RE.match(m.group("ext")[1:]):
        return m.group("stem"), m.group("ext")
    return segment, ""


def classify_segment(segment: str) -> str | None:
    """The placeholder kind (``id``/``uuid``/``hash``/``token``) for one path
    segment, or None when it is a literal route word. A short file extension
    (``123.html``) is ignored for classification."""
    stem, _ = _split_extension(segment)
    if _NUMERIC_RE.match(stem):
        return "id"
    if _UUID_RE.match(stem):
        return "uuid"
    if _HEX_RE.match(stem):
        return "hash"
    if _TOKEN_RE.match(stem):
        # Base64-ish: opaque tokens mix digits and letters (or carry base64/url-safe
        # punctuation); a long plain word like "internationalization" is a route.
        has_digit = any(c.isdigit() for c in stem)
        has_alpha = any(c.isalpha() for c in stem)
        mixed_case = any(c.isupper() for c in stem) and any(c.islower() for c in stem)
        punct = any(c in "_-+=" for c in stem)
        if has_digit and has_alpha and (mixed_case or punct):
            return "token"
    return None


def path_placeholders(url: str) -> list[tuple[int, str, str]]:
    """``(segment_index, kind, concrete_value)`` for each path segment of ``url``
    that looks like an identifier, in path order. ``concrete_value`` excludes a
    trailing file extension."""
    segments = urlsplit(url).path.split("/")
    out: list[tuple[int, str, str]] = []
    for index, segment in enumerate(segments):
        kind = classify_segment(segment)
        if kind is not None:
            out.append((index, kind, _split_extension(segment)[0]))
    return out


def _placeholder_segment(segment: str, name: str) -> str:
    return "{" + name + "}" + _split_extension(segment)[1]


def template_url(url: str) -> str:
    """Replace identifier-looking path segments with ``{id}``, ``{uuid}``,
    ``{hash}`` (hex, >= 16 chars) or ``{token}`` (base64-ish, >= 20 chars).

    Pure; the query string and fragment are left untouched, so callers wanting an
    endpoint identity should pass ``canonical_endpoint(url)``.
    """
    parts = urlsplit(url)
    segments = parts.path.split("/")
    for index, kind, _ in path_placeholders(url):
        segments[index] = _placeholder_segment(segments[index], kind)
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segments), parts.query, parts.fragment))


#: A human-readable slug: words joined by ``-`` or ``_``, in any script
#: (``ahmed-hussain``, ``محمد-ظریف``).
_SLUG_RE = re.compile(r"^[^\W_]+(?:[-_][^\W_]+)+$")


def _is_slug(segment: str) -> bool:
    text = unquote(segment)
    return bool(_SLUG_RE.match(text)) or any(ord(c) > 127 and c.isalpha() for c in text)


def route_shape(url: str) -> str:
    """The route ``url`` is an instance of: its host and path with identifiers as
    ``{kind}`` and a slug that follows an identifier as ``{slug}``.

    ``/authors/48/محمد-ظریف`` and ``/authors/11/ahmed-hussain`` are one route, one
    handler: the author's id, then the name the site prints in the URL for people.
    :func:`template_url` keeps the name, so every author was a route of its own, and
    a news site's 21 author-page inputs were each sent the whole payload set (client
    engagement, 2026-11-30). A slug only counts as variable *after* an identifier:
    ``/users/{id}/edit`` and ``/users/{id}/delete`` are different handlers, and
    neither is a slug. Placeholders already in the URL (``{id2}``) are kept as they
    are, so the input a path input probes stays part of its route."""
    parts = urlsplit(canonical_endpoint(url))
    shaped: list[str] = []
    after_identifier = False
    for segment in parts.path.split("/"):
        if segment.startswith("{") and "}" in segment:
            shaped.append(segment)
            after_identifier = True
            continue
        kind = classify_segment(segment)
        if kind is not None:
            shaped.append("{" + kind + "}" + _split_extension(segment)[1])
            after_identifier = True
        elif after_identifier and _is_slug(segment):
            shaped.append("{slug}")
            after_identifier = False
        else:
            shaped.append(segment)
            after_identifier = False
    return f"{parts.netloc.lower()}{'/'.join(shaped)}"


def path_inputs(url: str, method: str = "GET") -> list[InjectableInput]:
    """One PATH input per identifier segment of ``url``, following the OpenAPI
    importer's convention: the input's URL keeps ``{name}`` for the probed segment
    only, every other identifier stays concrete, and ``example_value`` is the
    observed segment. Names repeat their kind with a suffix from the second
    occurrence on (``id``, ``id2``) so two ids in one route stay distinguishable."""
    endpoint = canonical_endpoint(url)
    placeholders = path_placeholders(endpoint)
    if not placeholders:
        return []
    parts = urlsplit(endpoint)
    segments = parts.path.split("/")
    counts: dict[str, int] = {}
    out: list[InjectableInput] = []
    for index, kind, concrete in placeholders:
        counts[kind] = counts.get(kind, 0) + 1
        name = kind if counts[kind] == 1 else f"{kind}{counts[kind]}"
        templated = list(segments)
        templated[index] = _placeholder_segment(segments[index], name)
        out.append(
            InjectableInput(
                url=urlunsplit((parts.scheme, parts.netloc, "/".join(templated), "", "")),
                method=method.upper(),
                location=InputLocation.PATH,
                name=name,
                example_value=concrete,
            )
        )
    return out


#: A field name that holds a password.
_PASSWORD_FIELD = re.compile(r"(?i)passw(?:or)?d|pwd|(?:^|[_.-])pass(?:$|[_.-])")


def sets_password(inp: InjectableInput) -> bool:
    """Whether ``inp`` belongs to a form that sets a password: two or more password
    fields (new and confirm), as on a change-password or sign-up form. A sign-in form
    has one. Testing such a form submits it, with the same fill value in both boxes:
    the active pass changed DVWA's admin password and the scan could not sign in again
    (proof run, 2026-11-16)."""
    if inp.location not in (InputLocation.QUERY, InputLocation.BODY,
                            InputLocation.JSON_POINTER):
        return False
    names = [inp.name, *inp.siblings]
    return sum(1 for n in names if _PASSWORD_FIELD.search(n)) >= 2


#: Query parameters a framework adds to its own requests as a cache key, whose value
#: the application never reads: Next.js's ``_rsc`` (on every client navigation), and
#: jQuery's ``_`` timestamp (``cache: false``). Tested as inputs, every check ran
#: against them on every page — 78 of a Next.js app's 337 inputs were
#: ``_rsc`` — and they yielded only false findings (23 parameter-pollution Lows).
_CACHE_BUSTER = re.compile(r"\d{12,14}")


def framework_cache_buster(inp: InjectableInput) -> bool:
    """Whether ``inp`` is a framework's cache-buster rather than an application input."""
    if inp.location != InputLocation.QUERY:
        return False
    if inp.name == "_rsc":
        return True
    return inp.name == "_" and _CACHE_BUSTER.fullmatch(inp.example_value or "") is not None
