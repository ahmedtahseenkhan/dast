"""OpenID Connect relying party: discovery, PKCE, code exchange, ID-token validation.

Only the authorization-code flow with PKCE (S256) is implemented. The ID token is
the sole source of identity and is validated strictly:

* signature against the issuer's JWKS, with the algorithm taken from an allow-list
  of asymmetric algorithms (RS256/ES256/PS256). ``none`` and every HS* algorithm are
  refused before any key is chosen, so a public key can never be used as an HMAC
  secret (algorithm confusion);
* a ``kid`` missing from the cached JWKS triggers one refetch (the IdP rotated its
  keys), rate-limited so forged kids cannot make us hammer the IdP;
* ``iss`` exact match, ``aud`` contains the client id, ``azp`` required and equal to
  the client id when there are several audiences, ``exp``/``iat``/``nbf`` with 60 s
  leeway, and ``nonce`` equal to the one stored with the login request.

Every HTTP call uses verified TLS and a timeout.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

ALLOWED_ALGORITHMS = ("RS256", "ES256", "PS256")
LEEWAY_SECONDS = 60
HTTP_TIMEOUT_SECONDS = 10.0
_CACHE_TTL_SECONDS = 3600.0
_JWKS_REFETCH_MIN_INTERVAL = 30.0

_discovery_cache: dict[str, tuple[float, dict]] = {}
_jwks_cache: dict[str, tuple[float, dict]] = {}


class OidcError(Exception):
    """A failed OIDC step. ``reason`` is a short machine code, safe to show and to
    audit (it never contains a token or secret)."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


def clear_caches() -> None:
    _discovery_cache.clear()
    _jwks_cache.clear()


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=HTTP_TIMEOUT_SECONDS, verify=True, follow_redirects=False)


# ------------------------------------------------------------------- PKCE
def new_state() -> str:
    return secrets.token_urlsafe(32)


def new_pkce_verifier() -> str:
    return secrets.token_urlsafe(64)[:96]


def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


# -------------------------------------------------------------- discovery
async def discover(issuer: str) -> dict:
    """``{issuer}/.well-known/openid-configuration``, cached for an hour. The
    document's own ``issuer`` must equal the configured one exactly (a mix-up here
    would let one IdP's tokens validate as another's)."""
    issuer = issuer.rstrip("/")
    cached = _discovery_cache.get(issuer)
    if cached is not None and time.monotonic() - cached[0] < _CACHE_TTL_SECONDS:
        return cached[1]
    url = f"{issuer}/.well-known/openid-configuration"
    try:
        async with _client() as client:
            resp = await client.get(url)
    except httpx.HTTPError as exc:
        raise OidcError("discovery_failed", type(exc).__name__) from exc
    if resp.status_code != 200:
        raise OidcError("discovery_failed", f"HTTP {resp.status_code}")
    try:
        doc = resp.json()
    except ValueError as exc:
        raise OidcError("discovery_failed", "not JSON") from exc
    if not isinstance(doc, dict) or str(doc.get("issuer", "")).rstrip("/") != issuer:
        raise OidcError("discovery_failed", "issuer mismatch in discovery document")
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not str(doc.get(key, "")).startswith("https://"):
            raise OidcError("discovery_failed", f"{key} missing or not https")
    _discovery_cache[issuer] = (time.monotonic(), doc)
    return doc


async def _jwks(jwks_uri: str, force: bool = False) -> dict:
    cached = _jwks_cache.get(jwks_uri)
    now = time.monotonic()
    if cached is not None:
        age = now - cached[0]
        if not force and age < _CACHE_TTL_SECONDS:
            return cached[1]
        if force and age < _JWKS_REFETCH_MIN_INTERVAL:
            return cached[1]
    try:
        async with _client() as client:
            resp = await client.get(jwks_uri)
    except httpx.HTTPError as exc:
        raise OidcError("jwks_failed", type(exc).__name__) from exc
    if resp.status_code != 200:
        raise OidcError("jwks_failed", f"HTTP {resp.status_code}")
    try:
        doc = resp.json()
    except ValueError as exc:
        raise OidcError("jwks_failed", "not JSON") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
        raise OidcError("jwks_failed", "no keys")
    _jwks_cache[jwks_uri] = (now, doc)
    return doc


def _pick_key(jwks: dict, kid: str | None, alg: str) -> jwt.PyJWK | None:
    candidates = []
    for k in jwks.get("keys", []):
        if not isinstance(k, dict):
            continue
        if k.get("use") not in (None, "sig"):
            continue
        if k.get("alg") not in (None, alg):
            continue
        if kid is not None and k.get("kid") != kid:
            continue
        candidates.append(k)
    # Without a kid, only an unambiguous single key is acceptable.
    if len(candidates) != 1 and (kid is None or not candidates):
        return None
    try:
        return jwt.PyJWK(candidates[0], algorithm=alg)
    except (jwt.PyJWKError, jwt.InvalidKeyError, ValueError, TypeError):
        return None


# --------------------------------------------------------------- the flow
def authorization_url(
    discovery: dict, *, client_id: str, redirect_uri: str, scopes: list[str], state: str,
    nonce: str, verifier: str,
) -> str:
    scope = " ".join(dict.fromkeys(["openid", *scopes]))
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "nonce": nonce,
        "code_challenge": pkce_challenge(verifier),
        "code_challenge_method": "S256",
    }
    endpoint = discovery["authorization_endpoint"]
    sep = "&" if "?" in endpoint else "?"
    return f"{endpoint}{sep}{urlencode(params)}"


async def exchange_code(
    discovery: dict, *, code: str, redirect_uri: str, client_id: str, client_secret: str,
    verifier: str,
) -> dict:
    """POST the code to the token endpoint. client_secret_basic unless the IdP
    only advertises client_secret_post."""
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }
    methods = discovery.get("token_endpoint_auth_methods_supported") or [
        "client_secret_basic"
    ]
    auth = None
    if "client_secret_basic" in methods or "client_secret_post" not in methods:
        auth = httpx.BasicAuth(client_id, client_secret)
    else:
        data.update(client_id=client_id, client_secret=client_secret)
    try:
        async with _client() as client:
            resp = await client.post(
                discovery["token_endpoint"], data=data, auth=auth,
                headers={"Accept": "application/json"},
            )
    except httpx.HTTPError as exc:
        raise OidcError("token_exchange_failed", type(exc).__name__) from exc
    if resp.status_code != 200:
        raise OidcError("token_exchange_failed", f"HTTP {resp.status_code}")
    try:
        body = resp.json()
    except ValueError as exc:
        raise OidcError("token_exchange_failed", "not JSON") from exc
    if not isinstance(body, dict) or not isinstance(body.get("id_token"), str):
        raise OidcError("token_exchange_failed", "no id_token in response")
    return body


async def validate_id_token(
    id_token: str, *, discovery: dict, issuer: str, client_id: str, nonce: str,
) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.InvalidTokenError as exc:
        raise OidcError("invalid_id_token", "malformed") from exc
    alg = header.get("alg")
    if alg not in ALLOWED_ALGORITHMS:
        raise OidcError("invalid_id_token", f"algorithm {alg!r} not allowed")
    kid = header.get("kid")
    jwks_uri = discovery["jwks_uri"]
    key = _pick_key(await _jwks(jwks_uri), kid, alg)
    if key is None:
        key = _pick_key(await _jwks(jwks_uri, force=True), kid, alg)  # key rotation
    if key is None:
        raise OidcError("invalid_id_token", "no matching signing key")
    try:
        claims = jwt.decode(
            id_token,
            key.key,
            algorithms=[alg],
            audience=client_id,
            issuer=issuer,
            leeway=LEEWAY_SECONDS,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.InvalidTokenError as exc:
        raise OidcError("invalid_id_token", type(exc).__name__) from exc
    # PyJWT compares iss for equality already; re-check exactly, without any
    # normalisation, because this is the one comparison that must never be lenient.
    if claims.get("iss") != issuer:
        raise OidcError("invalid_id_token", "issuer mismatch")
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    azp = claims.get("azp")
    if len(audiences) > 1 and azp is None:
        raise OidcError("invalid_id_token", "azp required with multiple audiences")
    if azp is not None and azp != client_id:
        raise OidcError("invalid_id_token", "azp mismatch")
    got_nonce = claims.get("nonce")
    if not isinstance(got_nonce, str) or not hmac.compare_digest(got_nonce, nonce):
        raise OidcError("invalid_id_token", "nonce mismatch")
    return claims


@dataclass(frozen=True)
class OidcIdentity:
    subject: str
    email: str | None
    email_verified: bool
    preferred_username: str | None
    name: str | None
    claims: dict[str, Any]


def identity_from_claims(claims: dict[str, Any]) -> OidcIdentity:
    verified = claims.get("email_verified")
    if isinstance(verified, str):  # some IdPs send "true"
        verified = verified.strip().lower() == "true"
    email = claims.get("email")
    return OidcIdentity(
        subject=str(claims["sub"]),
        email=email.strip().lower() if isinstance(email, str) and email.strip() else None,
        email_verified=bool(verified),
        preferred_username=(
            str(claims["preferred_username"]) if claims.get("preferred_username") else None
        ),
        name=str(claims["name"]) if claims.get("name") else None,
        claims=claims,
    )
