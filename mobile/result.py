"""The common result shape returned by the platform-agnostic mobile scan entry.

Both the Android and iOS analyzers emit plain ``list[detection.Finding]`` (so their
findings flow through the existing reporting untouched). :class:`MobileScanResult`
wraps that list with the small amount of context a caller needs to route the result:
which platform was detected, the ``apk://`` / ``ipa://`` reference, and the first-party
backend endpoints already shaped as scan seeds for the DAST engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from detection import Finding
from scanner.importers.openapi import ImportResult


@dataclass
class MobileScanResult:
    platform: str  # "android" | "ios"
    package_ref: str  # apk://name.apk or ipa://name.ipa
    findings: list[Finding] = field(default_factory=list)
    scan_seeds: ImportResult = field(default_factory=ImportResult)

    @property
    def has_backend_endpoints(self) -> bool:
        return bool(self.scan_seeds.endpoints)
