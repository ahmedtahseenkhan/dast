"""Find the API definition an application publishes, so a web scan can test its API.

A scan of a contracts app found its ``/openapi.json`` — and reported it as exposed
documentation — but tested the API only through what the crawl happened to reach, so
the definition's endpoints, parameters and request bodies never met a check
(owner review, 2026-11-23). An uploaded definition drives every per-endpoint check;
a published one should too.

After the crawl, the scan asks each in-scope origin it saw (the site, and the API
origins its pages called) for a definition at the paths frameworks serve one from by
default — FastAPI ``/openapi.json``, Springdoc ``/v3/api-docs``, Swashbuckle
``/swagger/v1/swagger.json``, and the rest — plus any definition URL the crawl itself
came across. Every request is an ordinary GET through the scope-guarded engine; the
first document that parses into operations is used, through the same parser and the
same per-endpoint checks as an uploaded one.

Write operations are a real decision an uploaded definition puts to the operator, one
endpoint at a time. A discovered one has no operator to ask, so it takes the safe
answer: only operations that do not change state are tested, unless the scan opted
into destructive checks (:func:`read_only`).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from .definition import DefinitionError, parse_definition, resolved_format
from .fetch import FetchedDefinition, fetch_definition
from .model import ImportResult

#: Where frameworks publish a definition by default, most common first.
DEFINITION_PATHS: tuple[str, ...] = (
    "/openapi.json",               # FastAPI, many Node frameworks
    "/v3/api-docs",                # Springdoc (Spring Boot)
    "/swagger/v1/swagger.json",    # Swashbuckle (ASP.NET Core)
    "/swagger.json",
    "/api/openapi.json",
    "/api-docs",                   # swagger-jsdoc / Express setups
    "/openapi.yaml",
    "/api/swagger.json",
)
#: How many origins are asked: the site first, then the API origins its pages used.
MAX_ORIGINS = 4

_HINT = re.compile(
    r"(?:openapi|swagger)[\w.-]*\.(?:json|ya?ml)$|/v3/api-docs/?$|/api-docs(?:\.json)?/?$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Discovered:
    url: str
    fetched: FetchedDefinition
    format: str
    result: ImportResult


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def candidate_urls(seed_url: str, seen: Iterable[str]) -> list[str]:
    """Definition URLs to try, in order: any the crawl came across, then the default
    paths on the site's origin and on up to :data:`MAX_ORIGINS` origins it used."""
    seen = list(seen)
    hints = [u.split("#", 1)[0] for u in seen if _HINT.search(urlsplit(u).path or "")]
    origins = [o for o in dict.fromkeys(_origin(u) for u in [seed_url, *seen]) if o]
    defaults = [o + p for o in origins[:MAX_ORIGINS] for p in DEFINITION_PATHS]
    return list(dict.fromkeys([*hints, *defaults]))


async def discover_definition(
    candidates: Iterable[str], engine, allowed: Callable[[str], bool]  # type: ignore[no-untyped-def]
) -> Discovered | None:
    """The first candidate that is in scope, answers with a document, and parses into
    at least one operation — or None. A missing, refused or unparseable candidate is
    skipped: not finding a definition is the common case, not an error."""
    for url in candidates:
        if not allowed(url):
            continue
        try:
            fetched = await fetch_definition(url, engine)
            fmt = resolved_format(None, fetched.content)
            result = parse_definition(fmt, fetched.content, base_url=_origin(url))
        except DefinitionError:
            continue
        if result.operations:
            return Discovered(url=url, fetched=fetched, format=fmt, result=result)
    return None


def read_only(result: ImportResult, allowed: Callable[[str], bool]) -> tuple[ImportResult, int]:
    """The definition narrowed to in-scope operations that do not change state, and how
    many write operations were left out.

    A definition's ``servers`` may name production or another host; an operation the
    scope would refuse is dropped here rather than refused one probe at a time."""
    in_scope = [op for op in result.operations if op.url and allowed(op.url)]
    reads = [op for op in in_scope if not op.writes]
    keys = {op.key for op in reads}
    urls = {op.url for op in reads}
    narrowed = replace(
        result,
        operations=reads,
        inputs=[i for i in result.inputs if i.operation in keys],
        endpoints=[e for e in result.endpoints if e in urls],
    )
    return narrowed, len(in_scope) - len(reads)


def in_scope(result: ImportResult, allowed: Callable[[str], bool]) -> ImportResult:
    """The definition narrowed to operations the scope allows (writes included)."""
    ops = [op for op in result.operations if op.url and allowed(op.url)]
    keys = {op.key for op in ops}
    urls = {op.url for op in ops}
    return replace(result, operations=ops,
                   inputs=[i for i in result.inputs if i.operation in keys],
                   endpoints=[e for e in result.endpoints if e in urls])


__all__ = ["DEFINITION_PATHS", "Discovered", "candidate_urls", "discover_definition",
           "in_scope", "read_only"]
