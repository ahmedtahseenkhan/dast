"""Discovery importers — turn API descriptions into injectable inputs.

The crawler discovers HTML surface; importers discover API surface from a spec, so
modern JSON APIs (which spider to almost nothing) are still fully testable.
"""

from __future__ import annotations

from .definition import (
    DEFINITION_FORMATS,
    DefinitionError,
    DefinitionSummary,
    detect_format,
    parse_definition,
    resolved_format,
    summarize,
)
from .har import load_har, parse_har
from .openapi import ImportResult, load_spec, parse_openapi
from .postman import load_collection, parse_postman

__all__ = [
    "DEFINITION_FORMATS",
    "DefinitionError",
    "DefinitionSummary",
    "detect_format",
    "parse_definition",
    "resolved_format",
    "summarize",
    "ImportResult",
    "load_collection",
    "load_har",
    "load_spec",
    "parse_har",
    "parse_openapi",
    "parse_postman",
]
