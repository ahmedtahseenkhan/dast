"""Mobile scan API: upload a package, persist findings as a scan, optionally launch a
backend DAST scan, and surface the MASVS section in the HTML report.

Synthetic APKs are built in-test (a minimal AXML manifest + a strings blob), never a
real app. The package is uploaded as the raw request body with the attestation in
query params (no multipart dependency)."""

from __future__ import annotations

import io
import struct
import zipfile
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState


def _manifest_axml(package: str) -> bytes:
    """Minimal AXML with just <manifest package="…"> (same encoder as the mobile tests)."""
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


def _apk_bytes(strings: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", _manifest_axml("com.example.app"))
        z.writestr("classes.dex", strings)
    return buf.getvalue()


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def test_mobile_scan_persists_findings_and_shows_masvs(client) -> None:  # type: ignore[no-untyped-def]
    apk = _apk_bytes(b"key=AKIAIOSFODNN7EXAMPLE; https://api.example.com/v1/data?id=1")
    r = client.post(
        "/mobile/scan?authorized_by=tester&confirm=true&filename=demo.apk", content=apk
    )
    assert r.status_code == 200, r.text
    view = r.json()
    assert view["platform"] == "android"
    assert view["package_ref"] == "apk://demo.apk"
    assert view["findings"], "static analysis should surface findings"
    scan_id = view["id"]

    # Persisted as a normal scan: findings show through the standard endpoints.
    findings = client.get(f"/scans/{scan_id}/findings")
    assert findings.status_code == 200 and findings.json()
    # The mobile result view is retrievable, and MASVS appears in the HTML report.
    assert client.get(f"/mobile/scan/{scan_id}").status_code == 200
    html = client.get(f"/scans/{scan_id}/report.html").text
    # Findings by category, not a coverage claim (report-claims R43).
    assert "MASVS findings" in html and "MASVS coverage" not in html


def test_mobile_scan_auto_launches_backend_scan(client) -> None:  # type: ignore[no-untyped-def]
    apk = _apk_bytes(b"https://api.example.com/v1/data?id=1 endpoint")
    r = client.post(
        "/mobile/scan?authorized_by=tester&confirm=true&filename=demo.apk&scan_backend=true",
        content=apk,
    )
    assert r.status_code == 200, r.text
    backend_id = r.json()["backend_scan_id"]
    assert backend_id, "a backend scan should be launched from discovered endpoints"
    backend = client.get(f"/scans/{backend_id}").json()
    assert backend["seed_url"].startswith("https://api.example.com/")
    # The discovered host went through the scope + authorization gate.
    assert client.get("/authorizations").json()


def test_mobile_scan_requires_attestation(client) -> None:  # type: ignore[no-untyped-def]
    r = client.post("/mobile/scan?authorized_by=&confirm=false", content=_apk_bytes())
    assert r.status_code == 400


def test_mobile_scan_rejects_non_package(client) -> None:  # type: ignore[no-untyped-def]
    r = client.post(
        "/mobile/scan?authorized_by=t&confirm=true&filename=x.apk", content=b"not a zip"
    )
    assert r.status_code == 422


def test_mobile_scan_enforces_size_cap(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_MOBILE_MAX_UPLOAD_MB", "1")
    big = b"x" * (2 * 1024 * 1024)
    r = client.post(
        "/mobile/scan?authorized_by=t&confirm=true&filename=x.apk", content=big
    )
    assert r.status_code == 413


def test_mobile_scan_duration_is_the_analysis_time(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Every APK scan showed 0s: the record was stamped after the analysis with one
    "now" for both start and finish. The reviewer read that as a stubbed scan."""
    import time

    from mobile import scan_mobile as real_scan

    def slow_scan(path):  # type: ignore[no-untyped-def]
        time.sleep(0.05)
        return real_scan(path)

    # The route imports scan_mobile inside the handler, so patch it at its source.
    monkeypatch.setattr("mobile.scan_mobile", slow_scan)
    r = client.post(
        "/mobile/scan?authorized_by=tester&confirm=true&filename=demo.apk", content=_apk_bytes()
    )
    assert r.status_code == 200, r.text
    scan = client.get(f"/scans/{r.json()['id']}").json()
    started = datetime.fromisoformat(scan["started_at"])
    finished = datetime.fromisoformat(scan["finished_at"])
    assert (finished - started).total_seconds() >= 0.05
