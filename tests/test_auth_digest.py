"""HTTP Digest authentication: challenge parsing, header computation, login flow."""

from __future__ import annotations

import hashlib

import httpx
import respx

from scanner.http_engine import GuardedHttpEngine
from scanner.http_engine.auth import (
    DigestAuthenticator,
    DigestLoginConfig,
    digest_authorization,
    parse_digest_challenge,
)
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule

_REALM = "Protected Area"
_NONCE = "dcd98b7102dd2f0e8b11d0f600bfb0c093"
_OPAQUE = "5ccc069c403ebaf9f0171e9517f40e41"
_USER = "operator"
_PASS = "s3cret-pass"


def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


# ------------------------------------------------------- challenge parsing
def test_parse_digest_challenge() -> None:
    header = (
        f'Digest realm="{_REALM}", qop="auth", nonce="{_NONCE}", '
        f'opaque="{_OPAQUE}", algorithm=MD5'
    )
    parsed = parse_digest_challenge(header)
    assert parsed is not None
    assert parsed["realm"] == _REALM
    assert parsed["nonce"] == _NONCE
    assert parsed["qop"] == "auth"
    assert parsed["algorithm"] == "MD5"


def test_parse_non_digest_returns_none() -> None:
    assert parse_digest_challenge('Basic realm="x"') is None
    assert parse_digest_challenge("") is None


# ------------------------------------------------------- header computation
def test_digest_authorization_matches_reference() -> None:
    challenge = {"realm": _REALM, "nonce": _NONCE, "qop": "auth", "opaque": _OPAQUE,
                 "algorithm": "MD5"}
    header = digest_authorization(_USER, _PASS, "GET", "/secret", challenge, cnonce="0a4f113b")
    params = parse_digest_challenge(header)
    assert params is not None
    ha1 = _md5(f"{_USER}:{_REALM}:{_PASS}")
    ha2 = _md5("GET:/secret")
    expected = _md5(f"{ha1}:{_NONCE}:00000001:0a4f113b:auth:{ha2}")
    assert params["response"] == expected
    assert params["uri"] == "/secret"
    assert params["qop"] == "auth"
    assert params["opaque"] == _OPAQUE


def test_digest_authorization_without_qop() -> None:
    challenge = {"realm": _REALM, "nonce": _NONCE}  # no qop
    header = digest_authorization(_USER, _PASS, "GET", "/", challenge)
    params = parse_digest_challenge(header)
    assert params is not None
    ha1 = _md5(f"{_USER}:{_REALM}:{_PASS}")
    ha2 = _md5("GET:/")
    assert params["response"] == _md5(f"{ha1}:{_NONCE}:{ha2}")
    assert "qop" not in params  # not sent when the server did not offer it


# ----------------------------------------------------------- login flow
def _scope() -> ScopeManager:
    m = ScopeManager(
        ScopeConfig(rules=(ScopeRule(host="protected.example.com", schemes=frozenset({"https"})),)),
        audit=AuditLog(),
    )
    m.authorize("protected.example.com", authorized_by="tester")
    return m


def _digest_server(password: str):
    """A handler that enforces Digest with ``password`` — 401+challenge until a valid
    credentialed Authorization arrives, then 200."""

    def handler(request: httpx.Request) -> httpx.Response:
        challenge = httpx.Response(
            401,
            headers={
                "WWW-Authenticate": (
                    f'Digest realm="{_REALM}", qop="auth", nonce="{_NONCE}", '
                    f'opaque="{_OPAQUE}", algorithm=MD5'
                )
            },
            text="Authentication required",
        )
        auth = request.headers.get("authorization", "")
        params = parse_digest_challenge(auth)
        if params is None or params.get("username") != _USER:
            return challenge
        ha1 = _md5(f"{_USER}:{_REALM}:{password}")
        ha2 = _md5(f"GET:{params.get('uri', '')}")
        expected = _md5(
            f"{ha1}:{_NONCE}:{params.get('nc', '')}:{params.get('cnonce', '')}:auth:{ha2}"
        )
        if params.get("response") == expected:
            return httpx.Response(200, text="Welcome to the secret area")
        return challenge

    return handler


@respx.mock
async def test_digest_login_succeeds_with_correct_password() -> None:
    respx.route(host="protected.example.com").mock(side_effect=_digest_server(_PASS))
    config = DigestLoginConfig(
        login_url="https://protected.example.com/", username=_USER, password=_PASS
    )
    authenticator = DigestAuthenticator(config)
    async with GuardedHttpEngine(_scope()) as engine:
        result = await authenticator.authenticate(engine)
    assert result.success is True
    assert result.status_code == 200
    # The captured challenge lets the caller re-apply Digest to any later request line.
    assert authenticator.authorization_for("GET", "https://protected.example.com/data") is not None


@respx.mock
async def test_digest_login_fails_with_wrong_password() -> None:
    respx.route(host="protected.example.com").mock(side_effect=_digest_server("the-right-one"))
    config = DigestLoginConfig(
        login_url="https://protected.example.com/", username=_USER, password="wrong-password"
    )
    async with GuardedHttpEngine(_scope()) as engine:
        result = await DigestAuthenticator(config).authenticate(engine)
    assert result.success is False


@respx.mock
async def test_digest_no_challenge_is_reported() -> None:
    respx.route(host="protected.example.com").mock(
        return_value=httpx.Response(200, text="open")
    )
    config = DigestLoginConfig(
        login_url="https://protected.example.com/", username=_USER, password=_PASS
    )
    async with GuardedHttpEngine(_scope()) as engine:
        result = await DigestAuthenticator(config).authenticate(engine)
    # No WWW-Authenticate: nothing to authenticate against; reported, not crashed.
    assert "no Digest challenge" in result.detail
