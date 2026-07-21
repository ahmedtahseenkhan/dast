"""Minimal binary AndroidManifest.xml (AXML) parser.

Android compiles ``AndroidManifest.xml`` to a binary resource format; there is no
library available here, so this is a from-scratch reader of exactly the parts a
security scan needs: element names and their attributes (package, permissions,
component/application flags).

Chunk layout (little-endian) that we handle:

  * file header (type 0x0003)
  * string pool (0x0001) — UTF-8 or UTF-16 strings, length-prefixed
  * resource map (0x0180) — attribute resource IDs, index-aligned with the pool
  * start element (0x0102) — name + attributes

Attribute names are read from the string pool when present; newer ``aapt`` leaves
``android:`` attribute names empty and identifies them by resource ID, so we fall back
to a small table of well-known framework attribute IDs. Malformed input raises
:class:`AxmlError` rather than crashing the scan.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

_UTF8_FLAG = 0x100
_NO_ENTRY = 0xFFFFFFFF

# Well-known android: framework attribute resource IDs (fallback when the name string
# is empty). Stable public constants from android.R.attr.
_ANDROID_ATTR = {
    0x01010003: "name",
    0x01010006: "permission",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010280: "allowBackup",
    0x0101021B: "usesCleartextTraffic",
}

_COMPONENT_TAGS = {"activity", "service", "receiver", "provider"}


class AxmlError(Exception):
    """The bytes are not a parseable binary AndroidManifest."""


@dataclass(frozen=True)
class AxmlElement:
    tag: str
    attrs: dict[str, str]


@dataclass
class AndroidManifest:
    package: str | None
    permissions: list[str]
    elements: list[AxmlElement] = field(default_factory=list)

    def application(self) -> AxmlElement | None:
        return next((e for e in self.elements if e.tag == "application"), None)

    def components(self) -> list[AxmlElement]:
        return [e for e in self.elements if e.tag in _COMPONENT_TAGS]


def _read_len8(data: bytes, p: int) -> tuple[int, int]:
    v = data[p]
    p += 1
    if v & 0x80:
        v = ((v & 0x7F) << 8) | data[p]
        p += 1
    return v, p


def _read_len16(data: bytes, p: int) -> tuple[int, int]:
    v = struct.unpack_from("<H", data, p)[0]
    p += 2
    if v & 0x8000:
        lo = struct.unpack_from("<H", data, p)[0]
        p += 2
        v = ((v & 0x7FFF) << 16) | lo
    return v, p


def _decode_string(data: bytes, p: int, is_utf8: bool) -> str:
    try:
        if is_utf8:
            _, p = _read_len8(data, p)  # character count (unused)
            n, p = _read_len8(data, p)  # byte count
            return data[p : p + n].decode("utf-8", "replace")
        n, p = _read_len16(data, p)  # character count
        return data[p : p + n * 2].decode("utf-16-le", "replace")
    except (IndexError, struct.error):
        return ""


def _parse_string_pool(data: bytes, pos: int) -> list[str]:
    string_count = struct.unpack_from("<I", data, pos + 8)[0]
    flags = struct.unpack_from("<I", data, pos + 16)[0]
    strings_start = struct.unpack_from("<I", data, pos + 20)[0]
    is_utf8 = bool(flags & _UTF8_FLAG)
    offsets = struct.unpack_from(f"<{string_count}I", data, pos + 28)
    base = pos + strings_start
    return [_decode_string(data, base + off, is_utf8) for off in offsets]


def _string(strings: list[str], ref: int) -> str:
    return strings[ref] if 0 <= ref < len(strings) else ""


def _attr_name(strings: list[str], resmap: list[int], ref: int) -> str:
    name = _string(strings, ref)
    if name:
        return name
    if 0 <= ref < len(resmap):  # empty name → identify by resource id
        return _ANDROID_ATTR.get(resmap[ref], "")
    return ""


def _attr_value(strings: list[str], raw: int, data_type: int, data_val: int) -> str:
    if raw != _NO_ENTRY:
        return _string(strings, raw)
    if data_type == 0x03:  # STRING
        return _string(strings, data_val)
    if data_type == 0x12:  # INT_BOOLEAN
        return "true" if data_val != 0 else "false"
    if data_type == 0x10:  # INT_DEC
        return str(struct.unpack("<i", struct.pack("<I", data_val))[0])
    return str(data_val)


def _parse_start_element(
    data: bytes, pos: int, strings: list[str], resmap: list[int]
) -> AxmlElement:
    name_ref = struct.unpack_from("<I", data, pos + 20)[0]
    attr_start = struct.unpack_from("<H", data, pos + 24)[0]
    attr_count = struct.unpack_from("<H", data, pos + 28)[0]
    attrs: dict[str, str] = {}
    base = pos + 16 + attr_start
    for i in range(attr_count):
        a = base + i * 20
        a_name = struct.unpack_from("<I", data, a + 4)[0]
        raw = struct.unpack_from("<I", data, a + 8)[0]
        data_type = data[a + 15]
        a_data = struct.unpack_from("<I", data, a + 16)[0]
        name = _attr_name(strings, resmap, a_name)
        if name:
            attrs[name] = _attr_value(strings, raw, data_type, a_data)
    return AxmlElement(tag=_string(strings, name_ref), attrs=attrs)


def parse_axml(data: bytes) -> AndroidManifest:
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise AxmlError("not a binary AndroidManifest (bad magic)")
    strings: list[str] = []
    resmap: list[int] = []
    elements: list[AxmlElement] = []
    pos = struct.unpack_from("<H", data, 2)[0] or 8  # header size
    try:
        while pos + 8 <= len(data):
            ctype, _hsize, csize = struct.unpack_from("<HHI", data, pos)
            if csize < 8 or pos + csize > len(data):
                break
            if ctype == 0x0001:
                strings = _parse_string_pool(data, pos)
            elif ctype == 0x0180:
                count = (csize - 8) // 4
                resmap = list(struct.unpack_from(f"<{count}I", data, pos + 8))
            elif ctype == 0x0102:
                elements.append(_parse_start_element(data, pos, strings, resmap))
            pos += csize
    except (struct.error, IndexError) as exc:
        raise AxmlError(f"corrupt AXML: {exc}") from exc

    manifest_el = next((e for e in elements if e.tag == "manifest"), None)
    package = manifest_el.attrs.get("package") if manifest_el else None
    permissions = [
        e.attrs["name"] for e in elements if e.tag == "uses-permission" and "name" in e.attrs
    ]
    return AndroidManifest(package=package, permissions=permissions, elements=elements)
