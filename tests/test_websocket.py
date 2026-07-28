"""WebSocket security classifier + JWT key-source injection detection."""

from __future__ import annotations

from detection.checks import JwtFlawsCheck
from scanner.transport import HttpTransaction
from scanner.websocket import unencrypted_ws


def test_unencrypted_ws_flagged_and_wss_ok() -> None:
    weaknesses = unencrypted_ws(["ws://app.example.com/socket", "wss://app.example.com/secure"])
    assert len(weaknesses) == 1
    assert weaknesses[0].kind == "unencrypted"
    assert weaknesses[0].url == "ws://app.example.com/socket"


def test_unencrypted_ws_dedupes() -> None:
    assert len(unencrypted_ws(["ws://x/a", "ws://x/a"])) == 1


def _jwt(header_b64: str, payload_b64: str = "eyJzdWIiOiIxIn0", sig: str = "sig") -> str:
    return f"{header_b64}.{payload_b64}.{sig}"


def _tx_with_cookie(token: str) -> HttpTransaction:
    return HttpTransaction(
        "GET", "https://app.example.com/", 200,
        {"set-cookie": f"session={token}"}, "", 1.0,
    )


def test_jwt_jku_key_source_flagged() -> None:
    # header {"alg":"RS256","jku":"https://evil/keys.json"}
    import base64
    import json
    hdr = base64.urlsafe_b64encode(
        json.dumps({"alg": "RS256", "jku": "https://evil.example/keys.json"}).encode()
    ).rstrip(b"=").decode()
    findings = JwtFlawsCheck().inspect(_tx_with_cookie(_jwt(hdr)))
    assert any("key source" in f.title.lower() for f in findings)


def test_jwt_injectable_kid_flagged() -> None:
    import base64
    import json
    hdr = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "kid": "../../keys/hmac.key"}).encode()
    ).rstrip(b"=").decode()
    findings = JwtFlawsCheck().inspect(_tx_with_cookie(_jwt(hdr)))
    assert any("kid" in f.title.lower() for f in findings)


def test_jwt_normal_kid_not_flagged() -> None:
    import base64
    import json
    hdr = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "kid": "2024-key-1"}).encode()
    ).rstrip(b"=").decode()
    findings = JwtFlawsCheck().inspect(_tx_with_cookie(_jwt(hdr)))
    assert not any("kid" in f.title.lower() for f in findings)
