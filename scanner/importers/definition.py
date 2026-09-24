"""One entry point for every API-definition format the scanner imports.

The CLI, the API (``api_definition`` on a scan or a saved target) and the worker (which
re-parses the stored definition when it picks a scan up) all go through
:func:`parse_definition`, so a format is supported everywhere or nowhere.

``detect_format`` lets an operator upload a file without saying what it is: the shape
of the document is distinctive enough for every format we accept.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from .graphql import looks_like_graphql, parse_graphql
from .har import parse_har
from .model import ImportResult
from .openapi import load_spec, parse_openapi
from .postman import parse_postman
from .raml import looks_like_raml, parse_raml
from .wadl import looks_like_wadl, parse_wadl
from .wsdl import looks_like_wsdl, parse_wsdl

#: Formats accepted as an API definition, in the order the UI lists them.
DEFINITION_FORMATS = ("openapi", "postman", "har", "graphql", "wsdl", "raml", "wadl")

# A definition is text held in memory, encrypted into the database and re-parsed by
# the worker. 10 MB covers the largest real specs (Stripe's is ~6 MB) with headroom.
MAX_DEFINITION_BYTES = 10 * 1024 * 1024


class DefinitionError(ValueError):
    """The definition is unreadable, of an unknown format, or yields nothing to test."""


@dataclass(frozen=True)
class DefinitionSummary:
    """What an imported definition contributes — shown next to a scan or target.

    Non-secret by construction: counts, the format, the filename and the *names* of
    the auth schemes the document declares. It is stored unencrypted beside the scan
    (the document itself is encrypted), so nothing here may be sensitive.
    """

    format: str
    endpoints: int
    inputs: int
    filename: str | None = None
    operations: int = 0
    selected: int = 0
    auth_schemes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "format": self.format,
            "endpoints": self.endpoints,
            "inputs": self.inputs,
            "filename": self.filename,
            "operations": self.operations,
            "selected": self.selected,
            "auth_schemes": list(self.auth_schemes),
            "warnings": list(self.warnings),
        }


def detect_format(content: str) -> str | None:
    """Guess the format from the document's shape; None when nothing matches."""
    text = content.lstrip("﻿").strip()
    if not text:
        return None
    if text.startswith("<"):
        # XML formats: decided on the root element, so a document that merely
        # mentions SOAP is not mistaken for a service description.
        if looks_like_wsdl(text):
            return "wsdl"
        if looks_like_wadl(text):
            return "wadl"
        return None
    if looks_like_raml(text):
        return "raml"  # every RAML document opens with "#%RAML"
    # SDL is neither JSON nor YAML, so it has to be recognised before those are
    # tried — a schema beginning with a comment otherwise parses as stray YAML.
    if not text.startswith(("{", "[")) and looks_like_graphql(text):
        return "graphql"
    doc: object
    try:
        doc = json.loads(text)
    except ValueError:
        try:
            doc = load_spec(text)  # YAML
        except Exception:  # noqa: BLE001 — not YAML either: unknown format
            return None
    if not isinstance(doc, dict):
        return None
    if "openapi" in doc or "swagger" in doc:
        return "openapi"
    if isinstance(doc.get("log"), dict) and "entries" in doc["log"]:
        return "har"
    if "item" in doc and ("info" in doc or "variable" in doc):
        return "postman"
    if "paths" in doc:  # an OpenAPI document missing its version key
        return "openapi"
    if looks_like_graphql(text):  # an introspection result
        return "graphql"
    return None


def parse_definition(
    fmt: str | None,
    content: str,
    base_url: str | None = None,
    *,
    environment: str | None = None,
) -> ImportResult:
    """Parse ``content`` into injectable inputs. ``fmt`` None (or "auto") detects it.

    Raises :class:`DefinitionError` for an unknown format, an oversized document, or
    a definition that produces no inputs — scanning an API with an empty attack
    surface would report "clean" while testing nothing.
    """
    if len(content.encode("utf-8", errors="ignore")) > MAX_DEFINITION_BYTES:
        raise DefinitionError(
            f"API definition is larger than {MAX_DEFINITION_BYTES // (1024 * 1024)} MB"
        )
    chosen = detect_format(content) if fmt in (None, "", "auto") else fmt
    if chosen is None:
        raise DefinitionError(
            "could not tell what kind of API definition this is; expected one of: "
            + ", ".join(DEFINITION_FORMATS)
        )
    if chosen not in DEFINITION_FORMATS:
        raise DefinitionError(
            f"unsupported API definition format {chosen!r}; expected one of: "
            + ", ".join(DEFINITION_FORMATS)
        )
    try:
        result = _parse(chosen, content, base_url, environment)
    except DefinitionError:
        raise
    except Exception as exc:  # noqa: BLE001 — a malformed document is the user's input
        raise DefinitionError(f"could not parse the {chosen} definition: {exc}") from exc
    if not result.inputs and not result.endpoints:
        raise DefinitionError(f"the {chosen} definition contains no endpoints to test")
    return result


def resolved_format(fmt: str | None, content: str) -> str:
    """The concrete format a definition will be parsed as (detection applied)."""
    chosen = detect_format(content) if fmt in (None, "", "auto") else fmt
    return chosen or "unknown"


def summarize(
    fmt: str,
    result: ImportResult,
    filename: str | None = None,
    *,
    selected: int | None = None,
) -> DefinitionSummary:
    return DefinitionSummary(
        format=fmt, endpoints=len(result.endpoints), inputs=len(result.inputs),
        filename=filename, operations=len(result.operations),
        selected=len(result.operations) if selected is None else selected,
        auth_schemes=tuple(s.name for s in result.auth_schemes),
        warnings=tuple(result.warnings),
    )


def select_operations(result: ImportResult, selection: list[dict] | None) -> ImportResult:
    """Narrow a parsed definition to the operations the operator ticked.

    ``selection`` is a list of ``{"method", "path"}`` — what the endpoint list in the
    UI sends back. An empty or absent selection means "everything", so a scan created
    before this existed, or by a client that does not send one, is unaffected.

    Filtering happens here rather than at parse time because the *document* is what
    the operator selected against: the same selection must survive a re-parse by the
    worker, and must be checkable against what the document actually declares.
    Unknown entries are ignored rather than rejected — a definition can legitimately
    change between the preview and the scan, and dropping a stale tick is kinder than
    failing the scan.
    """
    if not selection:
        return result
    wanted = {
        f"{str(entry.get('method', '')).upper()} {entry.get('path', '')}"
        for entry in selection
        if isinstance(entry, dict) and entry.get("path")
    }
    if not wanted:
        return result
    operations = [op for op in result.operations if op.key in wanted]
    kept_urls = {op.url for op in operations}
    return ImportResult(
        inputs=[i for i in result.inputs if i.operation in wanted],
        # Seeds whose operation survived. An importer that emitted seeds without
        # operations (older behaviour) keeps them all rather than losing its surface.
        endpoints=(
            [e for e in result.endpoints if e in kept_urls]
            if result.operations
            else result.endpoints
        ),
        operations=operations,
        auth_schemes=list(result.auth_schemes),
        warnings=list(result.warnings),
    )


def _parse(fmt: str, content: str, base_url: str | None, environment: str | None) -> ImportResult:
    if fmt == "openapi":
        return parse_openapi(content, base_url=base_url)
    if fmt == "postman":
        return parse_postman(content, base_url=base_url, environment=environment)
    if fmt == "har":
        return parse_har(content, base_url=base_url)
    if fmt == "graphql":
        return parse_graphql(content, base_url=base_url)
    if fmt == "wsdl":
        return parse_wsdl(content, base_url=base_url)
    if fmt == "raml":
        return parse_raml(content, base_url=base_url)
    if fmt == "wadl":
        return parse_wadl(content, base_url=base_url)
    raise DefinitionError(f"unsupported API definition format {fmt!r}")
