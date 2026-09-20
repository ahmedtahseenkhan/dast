"""iOS IPA intake, plist parsing, static analysis, endpoints, and cross-platform dispatch.

Synthetic IPAs are built entirely in-test: a zip with a ``Payload/App.app/`` layout, an
``Info.plist`` (both binary ``bplist00`` and XML forms are exercised), an
``embedded.mobileprovision`` wrapping an XML plist the way a CMS envelope does, and some
strings — never a real app.
"""

from __future__ import annotations

import plistlib
import zipfile

import pytest

from mobile import (
    ApkError,
    Ipa,
    IpaError,
    analyze_ipa,
    detect_platform,
    extract_ios_endpoints,
    extract_scan_seeds_ios,
    parse_info_plist,
    parse_mobileprovision,
    scan_mobile,
)

_APP = "Payload/App.app"


def _info_plist(fmt=plistlib.FMT_XML, **overrides) -> bytes:  # type: ignore[no-untyped-def]
    doc = {
        "CFBundleIdentifier": "com.example.app",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleVersion": "42",
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["myapp", "fb123"]}],
    }
    doc.update(overrides)
    return plistlib.dumps(doc, fmt=fmt)


def _mobileprovision(entitlements: dict) -> bytes:
    """An XML plist embedded in a fake CMS/PKCS7 envelope, like a real profile."""
    profile = {"AppIDName": "Example", "Entitlements": entitlements}
    xml = plistlib.dumps(profile, fmt=plistlib.FMT_XML)
    return b"\x30\x82\x0a\x00-fake-cms-header-" + xml + b"\x00\x00-signature-trailer-"


def _make_ipa(tmp_path, entries: dict, *, info_plist: bytes | None = _info_plist()):  # type: ignore[no-untyped-def]
    path = tmp_path / "app.ipa"
    with zipfile.ZipFile(path, "w") as z:
        if info_plist is not None:
            z.writestr(f"{_APP}/Info.plist", info_plist)
        for name, content in entries.items():
            z.writestr(name, content)
    return str(path)


# --------------------------------------------------------------- intake
def test_ipa_intake_requires_info_plist(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = _make_ipa(tmp_path, {"Payload/App.app/App": b"x"}, info_plist=None)
    with pytest.raises(IpaError, match="Info.plist"):
        Ipa(path)


def test_non_zip_is_rejected(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "notipa.ipa"
    path.write_bytes(b"this is not a zip")
    with pytest.raises(IpaError):
        Ipa(str(path))


def test_iter_strings_and_paths(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = _make_ipa(tmp_path, {f"{_APP}/App": b"\x00\x01hello_world\x00\xffAKIA\x00"})
    with Ipa(path) as ipa:
        assert ipa.info_plist_name == f"{_APP}/Info.plist"
        assert ipa.app_dir == _APP
        blob = dict(ipa.entries())[f"{_APP}/App"]
        assert "hello_world" in list(ipa.iter_strings("x", blob))


# --------------------------------------------------------------- plist parsing
@pytest.mark.parametrize("fmt", [plistlib.FMT_XML, plistlib.FMT_BINARY])
def test_info_plist_parsed_binary_and_xml(fmt) -> None:  # type: ignore[no-untyped-def]
    info = parse_info_plist(_info_plist(fmt=fmt))
    assert info.bundle_id == "com.example.app"
    assert info.short_version == "1.2.3"
    assert info.build_version == "42"
    assert info.url_schemes == ["myapp", "fb123"]


def test_mobileprovision_embedded_plist_extracted() -> None:
    profile = parse_mobileprovision(_mobileprovision({"get-task-allow": True}))
    assert profile["Entitlements"]["get-task-allow"] is True


# --------------------------------------------------------------- ATS
def test_ats_arbitrary_loads_flagged(tmp_path) -> None:  # type: ignore[no-untyped-def]
    info = _info_plist(NSAppTransportSecurity={"NSAllowsArbitraryLoads": True})
    ids = {f.check_id for f in analyze_ipa(_make_ipa(tmp_path, {}, info_plist=info))}
    assert "mobile-ats-arbitrary-loads" in ids


def test_ats_exception_domain_flagged(tmp_path) -> None:  # type: ignore[no-untyped-def]
    info = _info_plist(NSAppTransportSecurity={
        "NSExceptionDomains": {
            "insecure.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True},
            "safe.example.com": {"NSExceptionAllowsInsecureHTTPLoads": False},
        }
    })
    findings = analyze_ipa(_make_ipa(tmp_path, {}, info_plist=info))
    ats = [f for f in findings if f.check_id == "mobile-ats-exception-domain"]
    assert ats and ats[0].cwe == "CWE-319"
    assert ats[0].evidence["domains"] == ["insecure.example.com"]  # only the insecure one


# --------------------------------------------------------------- secrets / crypto
def test_secret_and_weak_crypto_reuse_android_shape(tmp_path) -> None:  # type: ignore[no-untyped-def]
    body = b"key=AKIAIOSFODNN7EXAMPLE Cipher AES/ECB/PKCS5 MD5 RC4"
    findings = analyze_ipa(_make_ipa(tmp_path, {f"{_APP}/App": body}))
    aws = [f for f in findings if f.check_id == "mobile-aws-access-key"]
    assert aws and aws[0].cwe == "CWE-798"
    assert aws[0].target_url.startswith("ipa://")  # iOS scheme, identical field otherwise
    assert "…" in aws[0].evidence["secret_preview"]  # value redacted
    wc = [f for f in findings if f.check_id == "mobile-weak-crypto"]
    assert wc and wc[0].cwe == "CWE-327"


def test_cleartext_http_aggregated(tmp_path) -> None:  # type: ignore[no-untyped-def]
    body = b"http://api.evil.com/x http://localhost/skip"
    findings = analyze_ipa(_make_ipa(tmp_path, {f"{_APP}/App": body}))
    ct = [f for f in findings if f.check_id == "mobile-cleartext-traffic"]
    assert ct and "api.evil.com" in ct[0].evidence["sample_hosts"]
    assert "localhost" not in ct[0].evidence["sample_hosts"]


# --------------------------------------------------------------- provisioning
def test_get_task_allow_and_wildcard_entitlement(tmp_path) -> None:  # type: ignore[no-untyped-def]
    prov = _mobileprovision({"get-task-allow": True, "application-identifier": "ABCDE12345.*"})
    findings = analyze_ipa(_make_ipa(tmp_path, {f"{_APP}/embedded.mobileprovision": prov}))
    ids = {f.check_id for f in findings}
    assert "mobile-ios-debuggable" in ids
    assert "mobile-ios-wildcard-entitlement" in ids
    dbg = [f for f in findings if f.check_id == "mobile-ios-debuggable"][0]
    assert dbg.severity == "high" and dbg.cwe == "CWE-489"


# --------------------------------------------------------------- endpoints
def test_ios_endpoints_first_vs_third_party(tmp_path) -> None:  # type: ignore[no-untyped-def]
    body = (
        b"https://api.example.com/v1/login "
        b"https://graph.facebook.com/track "
        b"https://example.com/health"
    )
    path = _make_ipa(tmp_path, {f"{_APP}/App": body})
    with Ipa(path) as ipa:
        eps = extract_ios_endpoints(ipa, "com.example.app")
    assert eps.first_party_domain == "example.com"
    hosts = {h.split("//")[-1].split("/")[0] for h in eps.endpoints}
    assert "api.example.com" in hosts and "example.com" in hosts
    assert "graph.facebook.com" in eps.third_party_hosts


def test_ios_scan_seeds_include_query_inputs(tmp_path) -> None:  # type: ignore[no-untyped-def]
    body = b"https://api.example.com/user?id=42&tab=info https://api.example.com/ping"
    path = _make_ipa(tmp_path, {f"{_APP}/App": body})
    result = extract_scan_seeds_ios(path)
    assert "https://api.example.com/user" in result.endpoints
    assert "https://api.example.com/ping" in result.endpoints
    assert {i.name for i in result.inputs} == {"id", "tab"}


def test_backend_endpoints_finding_surfaced(tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = _make_ipa(tmp_path, {f"{_APP}/App": b"https://api.example.com/v1/data endpoint"})
    ep = [f for f in analyze_ipa(path) if f.check_id == "mobile-backend-endpoints"]
    assert ep and ep[0].evidence["first_party_domain"] == "example.com"


# --------------------------------------------------------------- resilience
def test_malformed_plist_does_not_crash(tmp_path) -> None:  # type: ignore[no-untyped-def]
    # A non-plist Info.plist plus a real secret → scan still runs, plist just skipped.
    path = _make_ipa(tmp_path, {f"{_APP}/App": b"AKIAIOSFODNN7EXAMPLE"},
                     info_plist=b"not a real plist at all")
    ids = {f.check_id for f in analyze_ipa(path)}
    assert "mobile-aws-access-key" in ids


def test_clean_ipa_yields_no_config_findings(tmp_path) -> None:  # type: ignore[no-untyped-def]
    info = _info_plist(NSAppTransportSecurity={"NSAllowsArbitraryLoads": False})
    path = _make_ipa(tmp_path, {f"{_APP}/App": b"harmless https://api.example.com/v1 AES/GCM"},
                     info_plist=info)
    ids = {f.check_id for f in analyze_ipa(path)}
    assert "mobile-ats-arbitrary-loads" not in ids
    assert "mobile-aws-access-key" not in ids
    assert "mobile-weak-crypto" not in ids


# --------------------------------------------------------------- dispatch
def test_detect_platform(tmp_path) -> None:  # type: ignore[no-untyped-def]
    ipa = _make_ipa(tmp_path, {f"{_APP}/App": b"x"})
    assert detect_platform(ipa) == "ios"
    apk = tmp_path / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00placeholder")
    assert detect_platform(str(apk)) == "android"
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"not a zip")
    assert detect_platform(str(junk)) is None


def test_scan_mobile_dispatches_to_ios(tmp_path) -> None:  # type: ignore[no-untyped-def]
    body = b"https://api.example.com/v1/x AKIAIOSFODNN7EXAMPLE"
    result = scan_mobile(_make_ipa(tmp_path, {f"{_APP}/App": body}))
    assert result.platform == "ios"
    assert result.package_ref.startswith("ipa://")
    assert any(f.check_id == "mobile-aws-access-key" for f in result.findings)
    assert result.has_backend_endpoints


def test_scan_mobile_dispatches_to_android(tmp_path) -> None:  # type: ignore[no-untyped-def]
    apk = tmp_path / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00placeholder")
        z.writestr("classes.dex", b"AKIAIOSFODNN7EXAMPLE")
    result = scan_mobile(str(apk))
    assert result.platform == "android"
    assert any(f.check_id == "mobile-aws-access-key" for f in result.findings)


def test_scan_mobile_rejects_unknown(tmp_path) -> None:  # type: ignore[no-untyped-def]
    junk = tmp_path / "x.bin"
    junk.write_bytes(b"not a package")
    with pytest.raises(ApkError):
        scan_mobile(str(junk))
