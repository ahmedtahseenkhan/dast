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
    select_operations,
    summarize,
)
from .fetch import FetchedDefinition, fetch_definition
from .har import load_har, parse_har
from .infer import InferenceResult, infer_openapi
from .model import WRITE_METHODS, AuthScheme, ImportResult, Operation
from .openapi import load_spec, parse_openapi
from .postman import load_collection, parse_postman

__all__ = [
    "DEFINITION_FORMATS",
    "DefinitionError",
    "DefinitionSummary",
    "FetchedDefinition",
    "InferenceResult",
    "fetch_definition",
    "infer_openapi",
    "detect_format",
    "parse_definition",
    "resolved_format",
    "select_operations",
    "summarize",
    "WRITE_METHODS",
    "AuthScheme",
    "ImportResult",
    "Operation",
    "load_collection",
    "load_har",
    "load_spec",
    "parse_har",
    "parse_openapi",
    "parse_postman",
]
