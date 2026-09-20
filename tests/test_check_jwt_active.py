"""Active JWT signature-verification bypass, proven by token replay."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

from detection.checks import JwtActiveVerificationCheck
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def _make_jwt(header: dict, payload: dict, secret: str | None) -> str:
    h = _b64url(json.dumps(header).encode())
    p = _b64url(json.dumps(payload).encode())
    signing_input = f"{h}.{p}"
    if secret is None:
        return f"{signing_input}."
    algos = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
    sig = _b64url(hmac.new(secret.encode(), signing_input.encode(), algos[header["alg"]]).digest())
    return f"{signing_input}.{sig}"


def _cookie_input(token: str) -> InjectableInput:
    return InjectableInput(
        url="https://app.example.com/account",
        method="GET",
        location=InputLocation.COOKIE,
        name="session",
        example_value=token,
    )


class _JwtServer:
    """Serves an authenticated page iff a token names user '1' under the given policy.

    modes:
      * ``no-sig-check`` — accepts any token with sub==1, ignoring the signature.
      * ``alg-checked``  — rejects alg=none but does not verify signature bytes.
      * ``secure``       — verifies the HMAC signature with ``secret``.
      * ``opaque``       — same response for everything (no usable oracle).
    """

    def __init__(self, mode: str, secret: str = "secret") -> None:
        self.mode = mode
        self.secret = secret

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        token = probe.cookies.get("session", "")
        ok = self._decide(token)
        if self.mode == "opaque":
            body, status = "Home page.", 200
        else:
            body = "Welcome, user 1. Dashboard." if ok else "401 Unauthorized. Log in."
            status = 200 if ok else 401
        return ProbeResult(probe, HttpTransaction("GET", probe.url, status, {}, body, 1.0))

    def _decide(self, token: str) -> bool:
        parts = token.split(".")
        if len(parts) != 3:
            return False
        try:
            header = json.loads(_b64url_decode(parts[0]))
            claims = json.loads(_b64url_decode(parts[1]))
        except Exception:  # noqa: BLE001
            return False
        if claims.get("sub") != "1":
            return False
        if self.mode == "no-sig-check":
            return True
        if self.mode == "alg-checked":
            return str(header.get("alg", "")).lower() != "none"
        if self.mode == "secure":
            algos = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
            fn = algos.get(header.get("alg"))
            if fn is None:
                return False
            expected = _b64url(
                hmac.new(self.secret.encode(), f"{parts[0]}.{parts[1]}".encode(), fn).digest()
            )
            return hmac.compare_digest(expected, parts[2])
        return False


async def _run(mode: str, secret: str) -> list:
    token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": 9999999999}, secret)
    return await JwtActiveVerificationCheck().run(_cookie_input(token), _JwtServer(mode, secret))


# ------------------------------------------------------------------ applies_to
def test_applies_only_to_jwt_bearing_inputs() -> None:
    check = JwtActiveVerificationCheck()
    jwt = _make_jwt({"alg": "HS256"}, {"sub": "1"}, "secret")
    assert check.applies_to(_cookie_input(jwt)) is True
    assert check.applies_to(_cookie_input("not-a-token")) is False


# --------------------------------------------------------------------- replay
async def test_unsigned_forgery_accepted_is_flagged() -> None:
    # Strong secret (not crackable) + a server that never checks the signature →
    # the alg=none forgery is what proves the bypass.
    strong = "9f8c2b7e4a1d6039f5c8e2a1b4d7e0c3f6a9b2d5e8c1f4a7b0d3e6c9f2a5b8d1e"
    findings = await _run("no-sig-check", strong)
    assert findings, "expected a signature-not-verified finding"
    f = findings[0]
    assert f.check_id == "jwt-signature-not-verified"
    assert f.cwe == "CWE-347"
    assert f.severity.value == "critical"
    assert f.verified is True
    assert f.evidence["technique"] == "alg-none"


async def test_weak_secret_forgery_is_flagged() -> None:
    # A crackable secret lets us mint a valid token — the strongest proof, tried first.
    findings = await _run("no-sig-check", "secret")
    assert findings and findings[0].evidence["technique"] == "weak-secret-forgery"
    assert findings[0].verified is True


async def test_corrupted_signature_accepted_when_alg_enforced() -> None:
    # Server rejects alg=none but ignores the signature bytes → corrupted-sig proof.
    strong = "9f8c2b7e4a1d6039f5c8e2a1b4d7e0c3f6a9b2d5e8c1f4a7b0d3e6c9f2a5b8d1e"
    findings = await _run("alg-checked", strong)
    assert findings and findings[0].evidence["technique"] == "unverified-signature"


async def test_secure_server_yields_nothing() -> None:
    strong = "9f8c2b7e4a1d6039f5c8e2a1b4d7e0c3f6a9b2d5e8c1f4a7b0d3e6c9f2a5b8d1e"
    assert await _run("secure", strong) == []


async def test_no_oracle_yields_nothing() -> None:
    # If authenticated and rejected responses are indistinguishable, we cannot conclude.
    strong = "9f8c2b7e4a1d6039f5c8e2a1b4d7e0c3f6a9b2d5e8c1f4a7b0d3e6c9f2a5b8d1e"
    assert await _run("opaque", strong) == []


async def test_non_jwt_value_is_ignored() -> None:
    check = JwtActiveVerificationCheck()
    assert await check.run(_cookie_input("just-a-plain-cookie-value"), _JwtServer("secure")) == []
