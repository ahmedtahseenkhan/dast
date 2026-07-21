"""Discovery importers — turn API descriptions into injectable inputs.

The crawler discovers HTML surface; importers discover API surface from a spec, so
modern JSON APIs (which spider to almost nothing) are still fully testable.
"""

from __future__ import annotations

from .openapi import ImportResult, load_spec, parse_openapi

__all__ = ["ImportResult", "load_spec", "parse_openapi"]
