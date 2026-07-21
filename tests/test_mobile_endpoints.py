"""Mobile backend-endpoint extraction and scan-seed bridge."""

from __future__ import annotations

import struct
import zipfile

from mobile import Apk, extract_endpoints, extract_scan_seeds
from mobile.endpoints import package_domain


def _manifest_axml(package: str) -> bytes:
    """Minimal AXML with just <manifest package="…">, reusing the encoder shape."""
    pool = ["manifest", "package", package]
    idx = {s: i for i, s in enumerate(pool)}
    offsets, sdata = [], b""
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
    el = struct.pack("<HHI", 0x0102, 0x0010, 36 + 20)
    el += struct.pack("<II", 0, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, idx["manifest"])
    el += struct.pack("<HHH", 0x0014, 0x0014, 1) + struct.pack("<HHH", 0xFFFF, 0xFFFF, 0xFFFF)
    el += struct.pack("<II", 0xFFFFFFFF, idx["package"]) + struct.pack("<I", idx[package])
    el += struct.pack("<HBBI", 0x0008, 0, 0x03, idx[package])
    return struct.pack("<HHI", 0x0003, 0x0008, 8 + len(sp) + len(el)) + sp + el


def _apk(tmp_path, package: str, strings: bytes):  # type: ignore[no-untyped-def]
    path = tmp_path / "app.apk"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", _manifest_axml(package))
        z.writestr("classes.dex", strings)
    return str(path)


# ------------------------------------------------------------- package domain
def test_package_domain_guess() -> None:
    assert package_domain("com.example.app") == "example.com"
    assert package_domain("org.mozilla.firefox") == "mozilla.org"
    assert package_domain("single") is None


# ------------------------------------------------------------- extraction
def test_first_party_vs_third_party(tmp_path) -> None:  # type: ignore[no-untyped-def]
    strings = (
        b"https://api.example.com/v1/login "
        b"https://cdn.example.com/img.png "
        b"https://graph.facebook.com/track "        # third-party
        b"http://schemas.android.com/apk/res "      # noise
        b"https://example.com/health"
    )
    path = _apk(tmp_path, "com.example.app", strings)
    with Apk(path) as apk:
        eps = extract_endpoints(apk, "com.example.app")
    assert eps.first_party_domain == "example.com"
    hosts = {h.split("//")[-1].split("/")[0] for h in eps.endpoints}
    assert "api.example.com" in hosts and "example.com" in hosts
    assert "graph.facebook.com" in eps.third_party_hosts
    assert "schemas.android.com" not in eps.third_party_hosts  # noise filtered


def test_scan_seeds_include_endpoints_and_query_inputs(tmp_path) -> None:  # type: ignore[no-untyped-def]
    strings = b"https://api.example.com/user?id=42&tab=info https://api.example.com/ping"
    path = _apk(tmp_path, "com.example.app", strings)
    result = extract_scan_seeds(path)
    # Endpoints are canonicalized (query stripped) and deduped.
    assert "https://api.example.com/user" in result.endpoints
    assert "https://api.example.com/ping" in result.endpoints
    # Query params become injectable inputs.
    names = {i.name for i in result.inputs}
    assert names == {"id", "tab"}


def test_no_first_party_urls_yields_empty(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = _apk(tmp_path, "com.example.app", b"https://unrelated-thirdparty.io/x nothing else")
    with Apk(path) as apk:
        eps = extract_endpoints(apk, "com.example.app")
    assert eps.endpoints == []
    assert "unrelated-thirdparty.io" in eps.third_party_hosts


def test_analyze_apk_surfaces_backend_finding(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from mobile import analyze_apk

    path = _apk(tmp_path, "com.example.app", b"https://api.example.com/v1/data endpoint")
    findings = analyze_apk(path)
    ep = [f for f in findings if f.check_id == "mobile-backend-endpoints"]
    assert ep and ep[0].severity == "info"
    assert ep[0].evidence["first_party_domain"] == "example.com"
    assert ep[0].evidence["endpoint_count"] >= 1
