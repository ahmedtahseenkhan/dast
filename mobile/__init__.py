"""Mobile application scanning (Android APK, static analysis).

A separate product surface from the web DAST engine: it opens an app package and
inspects it at rest. This first slice covers **APK intake** and **static secret /
insecure-configuration scanning**; binary-manifest (AXML) analysis and dynamic
backend-API scanning (feeding the extracted endpoints into the web engine) build on
top of it.

Findings reuse the shared :class:`detection.Finding` shape (with an ``apk://`` target)
so mobile results flow through the same reporting.
"""

from __future__ import annotations

from .apk import Apk, ApkError
from .axml import AndroidManifest, AxmlError, parse_axml
from .endpoints import MobileEndpoints, extract_endpoints, extract_scan_seeds
from .static import analyze_apk

__all__ = [
    "AndroidManifest",
    "Apk",
    "ApkError",
    "AxmlError",
    "MobileEndpoints",
    "analyze_apk",
    "extract_endpoints",
    "extract_scan_seeds",
    "parse_axml",
]
