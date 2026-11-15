"""Passive JWT weakness check — deterministic, no network."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

from detection.checks import JwtFlawsCheck
from scanner.transport import HttpTransaction


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_jwt(header: dict, payload: dict, secret: str | None) -> str:
    h = _b64url(json.dumps(header).encode())
    p = _b64url(json.dumps(payload).encode())
    signing_input = f"{h}.{p}"
    if secret is None:  # alg=none — empty signature
        return f"{signing_input}."
    algos = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
    fn = algos[header["alg"]]
    sig = _b64url(hmac.new(secret.encode(), signing_input.encode(), fn).digest())
    return f"{signing_input}.{sig}"


def _tx(
    *, text: str = "", set_cookie: str = "", authorization: str = "", cookie: str = ""
) -> HttpTransaction:
    resp = {}
    if set_cookie:
        resp["set-cookie"] = set_cookie
    req = {}
    if authorization:
        req["Authorization"] = authorization
    if cookie:
        req["Cookie"] = cookie
    return HttpTransaction(
        method="GET",
        url="https://app.example.com/api/login",
        status_code=200,
        response_headers=resp,
        text=text,
        elapsed_ms=1.0,
        request_headers=req,
    )


def test_weak_hmac_secret_is_cracked_and_flagged() -> None:
    token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": 9999999999}, "secret")
    findings = JwtFlawsCheck().inspect(_tx(set_cookie=f"session={token}; Path=/"))
    weak = [f for f in findings if "weak" in f.title.lower()]
    assert weak, "expected a weak-secret finding"
    assert weak[0].evidence["recovered_secret"] == "secret"
    assert weak[0].confidence == 1.0
    assert weak[0].cwe == "CWE-347"
    # A recovered secret forges any token: rated as an unverified signature is.
    assert weak[0].severity.value == "critical"


def test_strong_secret_is_not_flagged() -> None:
    strong = "9f8c2b7e4a1d6039f5c8e2a1b4d7e0c3f6a9b2d5e8c1f4a7b0d3e6c9f2a5b8d1e"
    token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": 9999999999}, strong)
    findings = JwtFlawsCheck().inspect(_tx(set_cookie=f"session={token}"))
    assert [f for f in findings if "weak" in f.title.lower()] == []


def test_alg_none_is_flagged() -> None:
    token = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "1", "exp": 9999999999}, None)
    findings = JwtFlawsCheck().inspect(_tx(authorization=f"Bearer {token}"))
    none_f = [f for f in findings if "none" in f.title.lower()]
    assert none_f and none_f[0].cwe == "CWE-347"
    assert none_f[0].severity.value == "high"


def test_missing_exp_is_flagged_low() -> None:
    strong = "9f8c2b7e4a1d6039f5c8e2a1b4d7e0c3f6a9b2d5e8c1f4a7b0d3e6c9f2a5b8d1e"
    token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1"}, strong)  # no exp
    findings = JwtFlawsCheck().inspect(_tx(text=f'{{"token": "{token}"}}'))
    exp = [f for f in findings if "expiration" in f.title.lower()]
    assert exp and exp[0].severity.value == "low"
    assert exp[0].cwe == "CWE-613"


def test_token_with_exp_and_strong_secret_yields_nothing() -> None:
    strong = "9f8c2b7e4a1d6039f5c8e2a1b4d7e0c3f6a9b2d5e8c1f4a7b0d3e6c9f2a5b8d1e"
    token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": 9999999999}, strong)
    assert JwtFlawsCheck().inspect(_tx(set_cookie=f"session={token}")) == []


def test_non_jwt_eyj_string_is_ignored() -> None:
    # A base64 blob that starts with eyJ but isn't a real JWT must not crash or flag.
    fake = "eyJhbGcnotarealtoken.foobar.baz"
    assert JwtFlawsCheck().inspect(_tx(text=fake)) == []


def test_same_token_across_sources_deduped() -> None:
    token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1"}, "secret")
    # token present in both Set-Cookie and body — should not double-emit.
    findings = JwtFlawsCheck().inspect(
        _tx(set_cookie=f"session={token}", text=f"var t='{token}'")
    )
    weak = [f for f in findings if "weak" in f.title.lower()]
    assert len(weak) == 1


def test_token_preview_does_not_leak_full_token() -> None:
    token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1"}, "secret")
    findings = JwtFlawsCheck().inspect(_tx(set_cookie=f"session={token}"))
    assert findings
    assert findings[0].evidence["token_preview"] != token
    assert "…" in findings[0].evidence["token_preview"]
