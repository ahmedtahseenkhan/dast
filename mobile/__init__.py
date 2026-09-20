"""Mobile application scanning (Android APK and iOS IPA, static analysis).

A separate product surface from the web DAST engine: it opens an app package and
inspects it at rest. Coverage spans **package intake** (APK and IPA), **static secret /
insecure-configuration scanning**, binary-manifest (AXML) and property-list (Info.plist,
mobileprovision) analysis, and a **backend-API bridge** that feeds the app's own
discovered endpoints into the web engine.

Findings reuse the shared :class:`detection.Finding` shape (with an ``apk://`` or
``ipa://`` target) so mobile results flow through the same reporting. :func:`scan_mobile`
is the single entry point: hand it a file and it detects the platform, runs the right
analyzer, and returns a common :class:`MobileScanResult`.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from .apk import Apk, ApkError
from .axml import AndroidManifest, AxmlError, parse_axml
from .endpoints import (
    MobileEndpoints,
    extract_endpoints,
    extract_ios_endpoints,
    extract_scan_seeds,
    extract_scan_seeds_ios,
)
from .ios_static import analyze_ipa
from .ipa import Ipa, IpaError
from .plist import InfoPlist, PlistError, parse_info_plist, parse_mobileprovision, read_plist
from .result import MobileScanResult
from .static import analyze_apk

__all__ = [
    "AndroidManifest",
    "Apk",
    "ApkError",
    "AxmlError",
    "InfoPlist",
    "Ipa",
    "IpaError",
    "MobileEndpoints",
    "MobileScanResult",
    "PlistError",
    "analyze_apk",
    "analyze_ipa",
    "detect_platform",
    "extract_endpoints",
    "extract_ios_endpoints",
    "extract_scan_seeds",
    "extract_scan_seeds_ios",
    "parse_axml",
    "parse_info_plist",
    "parse_mobileprovision",
    "read_plist",
    "scan_mobile",
]

import re as _re

_IPA_APP_RE = _re.compile(r"^Payload/[^/]+\.app/")


def detect_platform(path: str | Path) -> str | None:
    """Return ``"android"``, ``"ios"``, or ``None`` for a mobile package file.

    Decides on archive contents, not the file extension: an ``AndroidManifest.xml`` entry
    means Android, a ``Payload/*.app/`` layout means iOS. A non-zip or unrecognised
    archive returns ``None`` rather than raising.
    """
    try:
        with zipfile.ZipFile(str(path)) as z:
            names = z.namelist()
    except (zipfile.BadZipFile, OSError):
        return None
    if "AndroidManifest.xml" in names:
        return "android"
    if any(_IPA_APP_RE.match(n) for n in names):
        return "ios"
    return None


def scan_mobile(path: str | Path) -> MobileScanResult:
    """Detect the package type, run the matching analyzer, and return a common result.

    Raises :class:`ApkError` / :class:`IpaError` for a file that is neither a readable
    APK nor a readable IPA, mirroring the per-platform intake.
    """
    platform = detect_platform(path)
    name = Path(path).name
    if platform == "ios":
        return MobileScanResult(
            platform="ios",
            package_ref=f"ipa://{name}",
            findings=analyze_ipa(path),
            scan_seeds=extract_scan_seeds_ios(path),
        )
    if platform == "android":
        return MobileScanResult(
            platform="android",
            package_ref=f"apk://{name}",
            findings=analyze_apk(path),
            scan_seeds=extract_scan_seeds(path),
        )
    raise ApkError(f"{name}: not a recognised Android APK or iOS IPA package")
