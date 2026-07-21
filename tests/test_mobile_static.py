"""Mobile APK intake + static secret / insecure-config analysis."""

from __future__ import annotations

import zipfile

import pytest

from mobile import Apk, ApkError, analyze_apk


def _make_apk(tmp_path, entries: dict, *, with_manifest: bool = True):  # type: ignore[no-untyped-def]
    path = tmp_path / "app.apk"
    with zipfile.ZipFile(path, "w") as z:
        if with_manifest:
            z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00binary-manifest-placeholder")
        for name, content in entries.items():
            z.writestr(name, content)
    return str(path)


# --------------------------------------------------------------- intake
def test_apk_intake_requires_manifest(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = _make_apk(tmp_path, {"classes.dex": b"x"}, with_manifest=False)
    with pytest.raises(ApkError, match="AndroidManifest"):
        Apk(path)


def test_non_zip_is_rejected(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "notapk.apk"
    path.write_bytes(b"this is not a zip")
    with pytest.raises(ApkError):
        Apk(str(path))


def test_iter_strings_extracts_printable_runs(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = _make_apk(tmp_path, {"classes.dex": b"\x00\x01hello_world\x00\xffAKIA\x00"})
    with Apk(path) as apk:
        blob = dict(apk.entries())["classes.dex"]
        strings = list(apk.iter_strings("classes.dex", blob))
    assert "hello_world" in strings  # extracted despite surrounding binary


# --------------------------------------------------------------- secrets
def test_aws_key_detected(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = _make_apk(tmp_path, {"classes.dex": b"key=AKIAIOSFODNN7EXAMPLE;end"})
    findings = analyze_apk(path)
    aws = [f for f in findings if f.check_id == "mobile-aws-access-key"]
    assert aws and aws[0].severity == "high" and aws[0].cwe == "CWE-798"
    assert "…" in aws[0].evidence["secret_preview"]  # value not shown in full


def test_google_key_and_private_key_detected(tmp_path) -> None:  # type: ignore[no-untyped-def]
    gkey = "AIzaSyA1234567890abcdefghijklmnopqrstuv"  # 39 chars total
    pem = "-----BEGIN RSA PRIVATE KEY-----MIIB"
    path = _make_apk(tmp_path, {
        "res/values/strings.xml": f"<string>{gkey}</string>".encode(),
        "assets/key.pem": pem.encode(),
    })
    ids = {f.check_id for f in analyze_apk(path)}
    assert "mobile-google-api-key" in ids
    assert "mobile-private-key" in ids


def test_same_secret_deduped(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = _make_apk(tmp_path, {
        "a.dex": b"AKIAIOSFODNN7EXAMPLE",
        "b.dex": b"AKIAIOSFODNN7EXAMPLE",  # same key in two entries
    })
    aws = [f for f in analyze_apk(path) if f.check_id == "mobile-aws-access-key"]
    assert len(aws) == 1


# --------------------------------------------------------------- insecure config
def test_cleartext_aggregated(tmp_path) -> None:  # type: ignore[no-untyped-def]
    body = b"http://api.evil.com/x http://cdn.example.net/y http://localhost/skip"
    path = _make_apk(tmp_path, {"classes.dex": body})
    ct = [f for f in analyze_apk(path) if f.check_id == "mobile-cleartext-traffic"]
    assert len(ct) == 1
    hosts = ct[0].evidence["sample_hosts"]
    assert "api.evil.com" in hosts and "cdn.example.net" in hosts
    assert "localhost" not in hosts  # local excluded


def test_weak_crypto_detected(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = _make_apk(tmp_path, {"classes.dex": b"Cipher.getInstance(\"AES/ECB/PKCS5\") MD5 RC4"})
    wc = [f for f in analyze_apk(path) if f.check_id == "mobile-weak-crypto"]
    assert wc and wc[0].cwe == "CWE-327"
    prims = wc[0].evidence["primitives"]
    assert any("ECB" in p for p in prims) and "MD5" in prims


def test_clean_apk_yields_nothing(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = _make_apk(tmp_path, {
        "classes.dex": b"just some harmless https://api.example.com/v1 strings and AES/GCM",
    })
    assert analyze_apk(path) == []
