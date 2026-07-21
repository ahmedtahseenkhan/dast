"""Insecure-deserialization exposure check — deterministic, no network."""

from __future__ import annotations

from detection.checks import DeserializationCheck
from scanner.transport import HttpTransaction

# base64 of a java.util.HashMap serialized-stream header (starts with the AC ED magic).
_JAVA_BLOB = "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwAC"
_DOTNET_BLOB = "AAEAAAD/////AQAAAAAAAAAMAgAAAF"
_PHP_BLOB = 'O:8:"stdClass":1:{s:4:"user";s:5:"admin";}'


def _tx(
    url: str = "https://app.example.com/prefs",
    *,
    set_cookie: str = "",
    cookie: str = "",
    body: str = "",
) -> HttpTransaction:
    req = {"Cookie": cookie} if cookie else {}
    resp = {"set-cookie": set_cookie} if set_cookie else {}
    return HttpTransaction("GET", url, 200, resp, body, 1.0, request_headers=req)


def test_java_serialized_cookie_flagged() -> None:
    findings = DeserializationCheck().inspect(_tx(set_cookie=f"prefs={_JAVA_BLOB}; Path=/"))
    assert findings, "expected a deserialization finding"
    f = findings[0]
    assert f.cwe == "CWE-502"
    assert f.evidence["serialization_format"] == "Java serialized object"
    assert f.severity.value == "medium"


def test_dotnet_blob_in_query_flagged() -> None:
    findings = DeserializationCheck().inspect(
        _tx(url=f"https://app.example.com/x?state={_DOTNET_BLOB}")
    )
    assert findings and "NET" in findings[0].evidence["serialization_format"]
    assert findings[0].location == "query"


def test_php_serialized_in_request_cookie_flagged() -> None:
    from urllib.parse import quote

    findings = DeserializationCheck().inspect(_tx(cookie=f"data={quote(_PHP_BLOB)}"))
    assert findings and findings[0].evidence["serialization_format"] == "PHP serialized object"


def test_ordinary_cookie_not_flagged() -> None:
    findings = DeserializationCheck().inspect(
        _tx(set_cookie="session=abc123def456; Path=/", cookie="theme=dark; lang=en")
    )
    assert findings == []


def test_plain_base64_text_not_flagged() -> None:
    # A normal base64 token that doesn't match a serialization signature must be quiet.
    findings = DeserializationCheck().inspect(
        _tx(set_cookie="t=eyJhbGciOiJIUzI1NiJ9; Path=/")
    )
    assert findings == []


def test_value_preview_truncated() -> None:
    findings = DeserializationCheck().inspect(_tx(set_cookie=f"prefs={_JAVA_BLOB}; Path=/"))
    assert findings
    assert "…" in findings[0].evidence["value_preview"]
    assert findings[0].evidence["value_preview"] != _JAVA_BLOB


def test_same_signature_deduped_per_location() -> None:
    # Two Java blobs in two cookies → one finding per distinct location bucket.
    tx = _tx(set_cookie=f"a={_JAVA_BLOB}; Path=/", cookie=f"b={_JAVA_BLOB}")
    findings = DeserializationCheck().inspect(tx)
    # One from Set-Cookie, one from request cookie (distinct locations) — but not more.
    assert 1 <= len(findings) <= 2
