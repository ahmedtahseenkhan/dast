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

from .har import parse_har
from .openapi import ImportResult, load_spec, parse_openapi
from .postman import parse_postman

#: Formats accepted as an API definition, in the order the UI lists them.
DEFINITION_FORMATS = ("openapi", "postman", "har")

# A definition is text held in memory, encrypted into the database and re-parsed by
# the worker. 10 MB covers the largest real specs (Stripe's is ~6 MB) with headroom.
MAX_DEFINITION_BYTES = 10 * 1024 * 1024


class DefinitionError(ValueError):
    """The definition is unreadable, of an unknown format, or yields nothing to test."""


@dataclass(frozen=True)
class DefinitionSummary:
    """What an imported definition contributes — shown next to a scan or target."""

    format: str
    endpoints: int
    inputs: int
    filename: str | None = None

    def to_dict(self) -> dict:
        return {
            "format": self.format,
            "endpoints": self.endpoints,
            "inputs": self.inputs,
            "filename": self.filename,
        }


def detect_format(content: str) -> str | None:
    """Guess the format from the document's shape; None when nothing matches."""
    text = content.lstrip("﻿").strip()
    if not text:
        return None
    if text.startswith("<"):
        return None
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


def summarize(fmt: str, result: ImportResult, filename: str | None = None) -> DefinitionSummary:
    return DefinitionSummary(
        format=fmt, endpoints=len(result.endpoints), inputs=len(result.inputs),
        filename=filename,
    )


def _parse(fmt: str, content: str, base_url: str | None, environment: str | None) -> ImportResult:
    if fmt == "openapi":
        return parse_openapi(content, base_url=base_url)
    if fmt == "postman":
        return parse_postman(content, base_url=base_url, environment=environment)
    if fmt == "har":
        return parse_har(content, base_url=base_url)
    raise DefinitionError(f"unsupported API definition format {fmt!r}")
