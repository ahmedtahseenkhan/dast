"""Binary AndroidManifest (AXML) parser + manifest security checks.

Builds valid AXML fixtures with a tiny in-test encoder so the parser is exercised
against known bytes (attribute names live in the string pool — the common form).
"""

from __future__ import annotations

import struct
import zipfile

import pytest

from mobile import AxmlError, analyze_apk, parse_axml


def _build_axml(elements: list[tuple[str, dict[str, str]]]) -> bytes:
    """Encode elements as binary AXML: UTF-16 string pool + string-typed attributes."""
    pool: list[str] = []
    index: dict[str, int] = {}

    def sid(s: str) -> int:
        if s not in index:
            index[s] = len(pool)
            pool.append(s)
        return index[s]

    for tag, attrs in elements:
        sid(tag)
        for k, v in attrs.items():
            sid(k)
            sid(v)

    offsets: list[int] = []
    sdata = b""
    for s in pool:
        offsets.append(len(sdata))
        sdata += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"
    while len(sdata) % 4:
        sdata += b"\x00"

    strings_start = 28 + 4 * len(pool)
    sp = struct.pack("<HHI", 0x0001, 0x001C, strings_start + len(sdata))
    sp += struct.pack("<IIIII", len(pool), 0, 0, strings_start, 0)
    for off in offsets:
        sp += struct.pack("<I", off)
    sp += sdata

    body = b""
    for tag, attrs in elements:
        n = len(attrs)
        el = struct.pack("<HHI", 0x0102, 0x0010, 36 + n * 20)
        el += struct.pack("<II", 0, 0xFFFFFFFF)          # line, comment
        el += struct.pack("<II", 0xFFFFFFFF, sid(tag))   # ns, name
        el += struct.pack("<HHH", 0x0014, 0x0014, n)     # attrStart, attrSize, count
        el += struct.pack("<HHH", 0xFFFF, 0xFFFF, 0xFFFF)  # id/class/style = none
        for k, v in attrs.items():
            el += struct.pack("<II", 0xFFFFFFFF, sid(k))          # attr ns, name
            el += struct.pack("<I", sid(v))                        # rawValue = string idx
            el += struct.pack("<HBBI", 0x0008, 0, 0x03, sid(v))    # size,res0,STRING,data
        body += el

    return struct.pack("<HHI", 0x0003, 0x0008, 8 + len(sp) + len(body)) + sp + body


def _apk_with_manifest(tmp_path, axml: bytes, extra=None):  # type: ignore[no-untyped-def]
    path = tmp_path / "app.apk"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", axml)
        for name, content in (extra or {}).items():
            z.writestr(name, content)
    return str(path)


# ----------------------------------------------------------------- parser
def test_parse_extracts_package_and_permissions() -> None:
    axml = _build_axml([
        ("manifest", {"package": "com.example.app"}),
        ("uses-permission", {"name": "android.permission.INTERNET"}),
        ("uses-permission", {"name": "android.permission.CAMERA"}),
        ("application", {"debuggable": "false"}),
    ])
    m = parse_axml(axml)
    assert m.package == "com.example.app"
    assert m.permissions == ["android.permission.INTERNET", "android.permission.CAMERA"]
    assert m.application() is not None


def test_parse_rejects_bad_magic() -> None:
    with pytest.raises(AxmlError):
        parse_axml(b"not axml at all")


# ------------------------------------------------------- manifest findings
def test_debuggable_and_backup_and_cleartext(tmp_path) -> None:  # type: ignore[no-untyped-def]
    axml = _build_axml([
        ("manifest", {"package": "com.x"}),
        ("application", {"debuggable": "true", "allowBackup": "true",
                         "usesCleartextTraffic": "true"}),
    ])
    ids = {f.check_id for f in analyze_apk(_apk_with_manifest(tmp_path, axml))}
    assert "mobile-debuggable" in ids
    assert "mobile-allow-backup" in ids
    assert "mobile-cleartext-config" in ids


def test_exported_component_without_permission_flagged(tmp_path) -> None:  # type: ignore[no-untyped-def]
    axml = _build_axml([
        ("manifest", {"package": "com.x"}),
        ("application", {}),
        ("activity", {"name": ".PublicActivity", "exported": "true"}),
        ("service", {"name": ".GuardedService", "exported": "true",
                     "permission": "com.x.PERM"}),  # guarded → not flagged
    ])
    findings = analyze_apk(_apk_with_manifest(tmp_path, axml))
    exp = [f for f in findings if f.check_id == "mobile-exported-component"]
    assert exp and exp[0].cwe == "CWE-926"
    assert exp[0].evidence["components"] == [".PublicActivity"]  # only the unguarded one


def test_dangerous_permission_is_info(tmp_path) -> None:  # type: ignore[no-untyped-def]
    axml = _build_axml([
        ("manifest", {"package": "com.x"}),
        ("uses-permission", {"name": "android.permission.READ_SMS"}),
        ("application", {}),
    ])
    findings = analyze_apk(_apk_with_manifest(tmp_path, axml))
    perm = [f for f in findings if f.check_id == "mobile-dangerous-permissions"]
    assert perm and perm[0].severity == "info"
    assert "READ_SMS" in perm[0].evidence["permissions"]


def test_clean_manifest_yields_no_manifest_findings(tmp_path) -> None:  # type: ignore[no-untyped-def]
    axml = _build_axml([
        ("manifest", {"package": "com.x"}),
        ("uses-permission", {"name": "android.permission.INTERNET"}),
        ("application", {"debuggable": "false", "allowBackup": "false"}),
        ("activity", {"name": ".Main", "exported": "false"}),
    ])
    findings = analyze_apk(_apk_with_manifest(tmp_path, axml))
    assert [f for f in findings if f.check_id.startswith("mobile-")] == []


def test_malformed_manifest_does_not_crash_scan(tmp_path) -> None:  # type: ignore[no-untyped-def]
    # A non-AXML manifest plus a real secret → scan still runs, manifest just skipped.
    path = _apk_with_manifest(tmp_path, b"\x03\x00\x08\x00garbage-not-real-axml",
                              extra={"classes.dex": b"AKIAIOSFODNN7EXAMPLE"})
    ids = {f.check_id for f in analyze_apk(path)}
    assert "mobile-aws-access-key" in ids  # secret scan unaffected by bad manifest
