"""OIDC single sign-on end to end against a fake IdP (respx) that signs ID tokens
with a test RSA key, plus the negative cases that must never produce a session."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

import api.main as apimain
from api import auth_oidc
from api.state import AppState

ISSUER = "https://idp.example.test"
CLIENT_ID = "novascan-client"
CLIENT_SECRET = "very-secret-client-value"
DASH = "https://dash.example.test"
API = "https://api.example.test"
ADMIN_PW = "Admin-Secret-2026"


def _key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


KEY1, KEY2, EVIL = _key(), _key(), _key()


def _jwk(key: rsa.RSAPrivateKey, kid: str) -> dict:
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid=kid, use="sig", alg="RS256")
    return jwk


class FakeIdP:
    def __init__(self) -> None:
        self.jwks = {"keys": [_jwk(KEY1, "k1")]}
        self.claims: dict = {}
        self.header: dict = {"kid": "k1"}
        self.sign_key = KEY1
        self.raw_token: str | None = None
        self.last_form: dict = {}
        self.last_auth: str = ""
        self.nonce = ""
        self.challenge = ""

    def install(self, mock: respx.MockRouter) -> None:
        mock.get(f"{ISSUER}/.well-known/openid-configuration").mock(
            return_value=httpx.Response(200, json={
                "issuer": ISSUER,
                "authorization_endpoint": f"{ISSUER}/authorize",
                "token_endpoint": f"{ISSUER}/token",
                "jwks_uri": f"{ISSUER}/jwks",
            })
        )
        mock.get(f"{ISSUER}/jwks").mock(side_effect=lambda _r: httpx.Response(200,
                                                                             json=self.jwks))
        mock.post(f"{ISSUER}/token").mock(side_effect=self._token)

    def _token(self, request: httpx.Request) -> httpx.Response:
        self.last_form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        self.last_auth = request.headers.get("authorization", "")
        verifier = self.last_form.get("code_verifier", "")
        digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        if digest.decode().rstrip("=") != self.challenge:
            return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(200, json={"id_token": self.raw_token or self.id_token(),
                                         "access_token": "at", "token_type": "Bearer"})

    def id_token(self) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER, "aud": CLIENT_ID, "sub": "user-123", "iat": now, "exp": now + 300,
            "nonce": self.nonce, "email": "alice@corp.example", "email_verified": True,
            "name": "Alice", "groups": ["sec-team"], "roles": ["dast-admins"],
        }
        claims.update(self.claims)
        claims = {k: v for k, v in claims.items() if v is not None}
        return jwt.encode(claims, self.sign_key, algorithm=self.header.get("alg", "RS256"),
                          headers=self.header)


@pytest.fixture
def env(monkeypatch):  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_PUBLIC_URL", DASH)
    monkeypatch.setenv("DAST_API_PUBLIC_URL", API)
    auth_oidc.clear_caches()
    apimain.state = AppState(audit_path=None, auth_enabled=True)
    apimain.state.create_user("root", ADMIN_PW, role="admin")
    client = TestClient(apimain.app)
    admin = client.post("/login", json={"username": "root", "password": ADMIN_PW}).json()["token"]
    idp = FakeIdP()
    with respx.mock(assert_all_called=False) as mock:
        idp.install(mock)
        yield client, {"Authorization": f"Bearer {admin}"}, idp
    auth_oidc.clear_caches()


def _configure(client: TestClient, admin: dict, **overrides) -> dict:  # type: ignore[no-untyped-def]
    body = {
        "enabled": True, "issuer": ISSUER, "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET, "scopes": ["openid", "email", "profile"],
        "auto_provision": True, "default_role": "viewer",
    }
    body.update(overrides)
    r = client.put("/auth/sso/oidc", json=body, headers=admin)
    assert r.status_code == 200, r.text
    return r.json()


def _start(client: TestClient, idp: FakeIdP, redirect: str = "/scans") -> dict:
    r = client.get("/auth/sso/oidc/login", params={"redirect": redirect},
                   follow_redirects=False)
    assert r.status_code == 302, r.text
    location = urlsplit(r.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == f"{ISSUER}/authorize"
    params = {k: v[0] for k, v in parse_qs(location.query).items()}
    idp.nonce, idp.challenge = params["nonce"], params["code_challenge"]
    return params


def _callback(client: TestClient, state: str, code: str = "auth-code") -> str:
    r = client.get("/auth/sso/oidc/callback", params={"code": code, "state": state},
                   follow_redirects=False)
    assert r.status_code == 302, r.text
    return r.headers["location"]


def _fragment(location: str) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(location).fragment).items()}


def _events(name: str) -> list:
    return [e for e in apimain.state.audit.events() if e.event == name]


# ------------------------------------------------------------------ happy path
def test_full_oidc_flow_provisions_and_signs_in(env) -> None:  # type: ignore[no-untyped-def]
    client, admin, idp = env
    ws = client.post("/workspaces", json={"name": "Security"}, headers=admin).json()
    config = _configure(client, admin, role_claim="roles",
                        role_mapping={"dast-admins": "operator"}, group_claim="groups",
                        group_workspace_mapping={"sec-team": ws["id"]})
    assert config["client_secret_set"] is True and "client_secret" not in config
    assert config["redirect_uri"] == f"{API}/auth/sso/oidc/callback"

    params = _start(client, idp)
    assert params["code_challenge_method"] == "S256" and params["client_id"] == CLIENT_ID
    assert params["redirect_uri"] == f"{API}/auth/sso/oidc/callback"
    assert "openid" in params["scope"].split()
    location = _callback(client, params["state"])
    assert location.startswith(f"{DASH}/scans#sso_code=")
    assert "token" not in urlsplit(location).query
    # Code exchange used HTTP Basic client auth and the PKCE verifier.
    assert idp.last_auth.startswith("Basic ") and idp.last_form["grant_type"] == \
        "authorization_code"

    code = _fragment(location)["sso_code"]
    session = client.post("/auth/sso/exchange", json={"code": code})
    assert session.status_code == 200
    body = session.json()
    assert body["username"] == "alice@corp.example" and body["role"] == "operator"
    headers = {"Authorization": f"Bearer {body['token']}"}
    me = client.get("/me", headers=headers).json()
    assert me["auth_source"] == "oidc" and me["sso_only"] is True
    # Workspace mapping applied.
    members = client.get(f"/workspaces/{ws['id']}/members", headers=admin).json()
    assert [m["user_id"] for m in members] == [me["id"]]
    # The exchange code is single use.
    assert client.post("/auth/sso/exchange", json={"code": code}).status_code == 401
    # An SSO account has no password to sign in with.
    assert client.post("/login", json={"username": "alice@corp.example",
                                       "password": "anything"}).status_code == 401
    assert _events("sso.login_succeeded") and _events("sso.user_provisioned")


def test_second_login_reuses_account_and_role_follows_idp(env) -> None:  # type: ignore[no-untyped-def]
    client, admin, idp = env
    _configure(client, admin, role_claim="roles", role_mapping={"dast-admins": "admin"})
    for expected in ("admin", "viewer"):
        params = _start(client, idp)
        loc = _callback(client, params["state"])
        body = client.post("/auth/sso/exchange", json={"code": _fragment(loc)["sso_code"]}).json()
        assert body["role"] == expected
        idp.claims = {"roles": ["someone-else"]}  # next login: unmapped -> default role
    assert len([u for u in apimain.state.list_users() if u["auth_source"] == "oidc"]) == 1


def test_key_rotation_refetches_jwks(env) -> None:  # type: ignore[no-untyped-def]
    client, admin, idp = env
    _configure(client, admin)
    params = _start(client, idp)
    assert "sso_code" in _fragment(_callback(client, params["state"]))
    # IdP rotates: new kid signed by a new key, JWKS now publishes it.
    idp.jwks = {"keys": [_jwk(KEY2, "k2")]}
    idp.sign_key, idp.header = KEY2, {"kid": "k2"}
    for uri, (_, doc) in list(auth_oidc._jwks_cache.items()):  # noqa: SLF001
        auth_oidc._jwks_cache[uri] = (time.monotonic() - 3600 + 60, doc)  # aged, not expired
    params = _start(client, idp)
    assert "sso_code" in _fragment(_callback(client, params["state"]))


def test_client_secret_encrypted_and_kept_on_update(env) -> None:  # type: ignore[no-untyped-def]
    client, admin, _ = env
    _configure(client, admin)
    from storage.models import SsoConfigRow

    with apimain.state.repo._db.Session() as s:  # noqa: SLF001
        assert CLIENT_SECRET not in s.get(SsoConfigRow, "oidc").config_ciphertext
    body = {"enabled": True, "issuer": ISSUER, "client_id": CLIENT_ID}  # no secret: keep it
    assert client.put("/auth/sso/oidc", json=body, headers=admin).json()["client_secret_set"]
    assert apimain.state.repo.get_sso_config("oidc")["client_secret"] == CLIENT_SECRET
    got = client.get("/auth/sso/oidc", headers=admin)
    assert CLIENT_SECRET not in got.text
    assert not any(CLIENT_SECRET in json.dumps(e.detail, default=str)
                   for e in apimain.state.audit.events())
    providers = client.get("/auth/sso/providers").json()["providers"]
    assert [p["kind"] for p in providers] == ["oidc"]
    assert providers[0]["name"] == "OpenID Connect"
    named = client.put("/auth/sso/oidc", json={**body, "display_name": "  Okta "},
                       headers=admin)
    assert named.status_code == 200 and named.json()["display_name"] == "Okta"
    assert client.get("/auth/sso/oidc", headers=admin).json()["display_name"] == "Okta"
    assert client.get("/auth/sso/providers").json()["providers"][0]["name"] == "Okta"
    too_long = client.put("/auth/sso/oidc", json={**body, "display_name": "x" * 61},
                          headers=admin)
    assert too_long.status_code == 422


def test_config_requires_admin_and_https(env) -> None:  # type: ignore[no-untyped-def]
    client, admin, _ = env
    apimain.state.create_user("op", "Operator-Pass-77", role="operator")
    op = client.post("/login", json={"username": "op", "password": "Operator-Pass-77"}).json()
    assert client.get("/auth/sso/oidc",
                      headers={"Authorization": f"Bearer {op['token']}"}).status_code == 403
    r = client.put("/auth/sso/oidc", json={"enabled": True, "issuer": "http://idp",
                                           "client_id": "x", "client_secret": "y"},
                   headers=admin)
    assert r.status_code == 422


# ------------------------------------------------------------------ negatives
def _rejected(env, reason: str = "invalid_id_token", **setup) -> None:  # type: ignore[no-untyped-def]
    client, admin, idp = env
    _configure(client, admin, **setup.pop("config", {}))
    params = _start(client, idp)
    for k, v in setup.items():
        setattr(idp, k, v)
    location = _callback(client, params["state"])
    assert _fragment(location).get("sso_error") == reason, location
    assert "sso_code" not in location
    assert apimain.state.repo.find_users(auth_source="oidc") == []


def test_bad_signature_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _rejected(env, sign_key=EVIL)


def test_wrong_audience_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _rejected(env, claims={"aud": "someone-else"})


def test_multiple_audiences_require_matching_azp(env) -> None:  # type: ignore[no-untyped-def]
    _rejected(env, claims={"aud": [CLIENT_ID, "other"], "azp": "other"})


def test_wrong_issuer_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _rejected(env, claims={"iss": "https://evil.example.test"})


def test_expired_token_rejected(env) -> None:  # type: ignore[no-untyped-def]
    now = int(time.time())
    _rejected(env, claims={"iat": now - 7200, "exp": now - 3600})


def test_nonce_mismatch_rejected(env) -> None:  # type: ignore[no-untyped-def]
    _rejected(env, claims={"nonce": "attacker-nonce"})


def test_alg_none_rejected(env) -> None:  # type: ignore[no-untyped-def]
    now = int(time.time())

    def b64(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    client, admin, idp = env
    _configure(client, admin)
    params = _start(client, idp)
    idp.raw_token = b64({"alg": "none", "kid": "k1"}) + "." + b64({
        "iss": ISSUER, "aud": CLIENT_ID, "sub": "x", "iat": now, "exp": now + 300,
        "nonce": idp.nonce, "email": "alice@corp.example", "email_verified": True,
    }) + "."
    assert _fragment(_callback(client, params["state"]))["sso_error"] == "invalid_id_token"


def test_hs256_with_public_key_rejected(env) -> None:  # type: ignore[no-untyped-def]
    client, admin, idp = env
    _configure(client, admin)
    params = _start(client, idp)
    public_pem = KEY1.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    now = int(time.time())
    import hmac as _hmac

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    signing_input = b64(json.dumps({"alg": "HS256", "kid": "k1"}).encode()) + "." + b64(
        json.dumps({"iss": ISSUER, "aud": CLIENT_ID, "sub": "x", "iat": now, "exp": now + 300,
                    "nonce": idp.nonce}).encode())
    sig = _hmac.new(public_pem, signing_input.encode(), hashlib.sha256).digest()
    idp.raw_token = signing_input + "." + b64(sig)
    assert _fragment(_callback(client, params["state"]))["sso_error"] == "invalid_id_token"


def test_replayed_state_rejected(env) -> None:  # type: ignore[no-untyped-def]
    client, admin, idp = env
    _configure(client, admin)
    params = _start(client, idp)
    assert "sso_code" in _fragment(_callback(client, params["state"]))
    replay = _callback(client, params["state"])
    assert _fragment(replay)["sso_error"] == "invalid_state"
    assert _fragment(_callback(client, "forged-state"))["sso_error"] == "invalid_state"


def test_open_redirect_refused(env) -> None:  # type: ignore[no-untyped-def]
    client, admin, _ = env
    _configure(client, admin)
    for target in ("https://evil.example/", "//evil.example/x", "/\\evil.example",
                   "https://dash.example.test.evil.example/"):
        r = client.get("/auth/sso/oidc/login", params={"redirect": target},
                       follow_redirects=False)
        assert r.status_code == 400, target
    ok = client.get("/auth/sso/oidc/login", params={"redirect": f"{DASH}/findings?x=1"},
                    follow_redirects=False)
    assert ok.status_code == 302


def test_not_provisioned_when_auto_provision_off(env) -> None:  # type: ignore[no-untyped-def]
    _rejected(env, reason="not_provisioned", config={"auto_provision": False})


def test_allowed_domains_enforced(env) -> None:  # type: ignore[no-untyped-def]
    _rejected(env, reason="domain_not_allowed", config={"allowed_domains": ["other.example"]})


def test_unverified_email_cannot_satisfy_domain_rule(env) -> None:  # type: ignore[no-untyped-def]
    _rejected(env, reason="domain_not_allowed", config={"allowed_domains": ["corp.example"]},
              claims={"email_verified": False})


def test_sso_identity_never_takes_over_local_account(env) -> None:  # type: ignore[no-untyped-def]
    client, admin, idp = env
    apimain.state.create_user("alice@corp.example", "Local-Account-99", role="admin")
    _rejected(env, reason="local_account_conflict")


def test_disabled_oidc_login_is_404(env) -> None:  # type: ignore[no-untyped-def]
    client, _, _ = env
    assert client.get("/auth/sso/oidc/login", follow_redirects=False).status_code == 404
