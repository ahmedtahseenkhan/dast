"""Property-list parsing for iOS packages — binary (``bplist00``) and XML.

An iOS app carries its configuration in ``Info.plist`` (either a binary or an XML
property list) and its signing/entitlement data in an ``embedded.mobileprovision``
(a CMS/PKCS7 blob wrapping an XML plist). The stdlib :mod:`plistlib` reads both plist
encodings with no extra dependency — :func:`plistlib.loads` sniffs the header — so we
lean on it and add only what it does not do: extracting the plist embedded inside a
provisioning profile's signature envelope.

Defensive by design: malformed or truncated input raises :class:`PlistError` rather
than crashing the scan.
"""

from __future__ import annotations

import plistlib
from dataclasses import dataclass, field
from xml.parsers.expat import ExpatError

# plistlib raises these on bad input; expat errors surface for corrupt XML plists.
_PLIST_ERRORS = (plistlib.InvalidFileException, ValueError, ExpatError)


class PlistError(Exception):
    """The bytes are not a parseable property list."""


@dataclass
class InfoPlist:
    """The security-relevant slice of an ``Info.plist``."""

    bundle_id: str | None
    short_version: str | None
    build_version: str | None
    url_schemes: list[str] = field(default_factory=list)
    ats: dict = field(default_factory=dict)  # NSAppTransportSecurity
    raw: dict = field(default_factory=dict)


def read_plist(data: bytes) -> dict:
    """Parse a binary or XML plist to a dict, raising :class:`PlistError` otherwise."""
    try:
        obj = plistlib.loads(data)
    except _PLIST_ERRORS as exc:
        raise PlistError(f"not a readable plist: {exc}") from exc
    except Exception as exc:  # plistlib can raise assorted low-level errors on junk
        raise PlistError(f"not a readable plist: {exc}") from exc
    if not isinstance(obj, dict):
        raise PlistError("plist root is not a dictionary")
    return obj


def parse_info_plist(data: bytes) -> InfoPlist:
    """Extract bundle id, versions, URL schemes and ATS settings from an Info.plist."""
    doc = read_plist(data)

    schemes: list[str] = []
    for entry in doc.get("CFBundleURLTypes") or []:
        if not isinstance(entry, dict):
            continue
        for scheme in entry.get("CFBundleURLSchemes") or []:
            if isinstance(scheme, str) and scheme:
                schemes.append(scheme)

    ats = doc.get("NSAppTransportSecurity")
    if not isinstance(ats, dict):
        ats = {}

    return InfoPlist(
        bundle_id=_as_str(doc.get("CFBundleIdentifier")),
        short_version=_as_str(doc.get("CFBundleShortVersionString")),
        build_version=_as_str(doc.get("CFBundleVersion")),
        url_schemes=schemes,
        ats=ats,
        raw=doc,
    )


def parse_mobileprovision(data: bytes) -> dict:
    """Return the XML plist embedded in a ``.mobileprovision`` CMS signature envelope.

    A provisioning profile is a PKCS7-signed blob; the human-readable payload is an
    XML plist sitting inside it. Parsing PKCS7 needs a dependency we do not have, so we
    slice out the ``<?xml … </plist>`` region and parse that. The returned dict carries
    ``Entitlements`` (``get-task-allow``, ``application-identifier``) among other keys.
    """
    start = data.find(b"<?xml")
    if start == -1:
        start = data.find(b"<plist")
    end = data.rfind(b"</plist>")
    if start == -1 or end == -1 or end < start:
        raise PlistError("no embedded plist found in provisioning profile")
    blob = data[start : end + len(b"</plist>")]
    return read_plist(blob)


def _as_str(value: object) -> str | None:
    return value if isinstance(value, str) else None
