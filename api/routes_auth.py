"""Identity routes: sessions, self-service password and MFA, user administration,
OIDC and SAML single sign-on, and SCIM token issuance.

Access (enforced by the auth middleware in api.main unless noted):

* public (``_AUTH_EXEMPT``): ``POST /login/mfa``, ``GET /auth/sso/providers``,
  ``POST /auth/sso/exchange``, the OIDC ``login``/``callback`` and the SAML
  ``metadata``/``login``/``acs`` endpoints;
* any signed-in user: ``/me``, ``/me/*``, ``/logout``, ``/sessions`` (each acts on
  the caller only; an admin may list or revoke anyone's sessions);

401 means only "no valid session". A wrong password or code while already signed in
(``/me/password``, ``/me/mfa/disable``, ``/me/mfa/recovery-codes``) is 403 with the
same detail, so a dashboard does not sign the user out over a typo.
* admin: ``/users/*``, ``/auth/sso/oidc``, ``/auth/sso/saml`` (config),
  ``/auth/scim/token``.

The SSO browser flow never puts a session token in a URL: after the IdP round trip
the browser is sent to the dashboard with a single-use ``#sso_code=`` fragment
(two minutes), which the dashboard swaps for a session via
``POST /auth/sso/exchange``. Failures land on the same page as ``#sso_error=<code>``.
"""

from __future__ import annotations

import hmac
import secrets
from datetime import UTC, datetime
from urllib.parse import parse_qs, quote, urlsplit

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse

from . import auth_identity as ident
from . import auth_oidc as oidc
from . import auth_saml as saml
from .auth_identity import AuthError, SsoDenied, hash_secret
from .auth_passwords import PasswordPolicyError
from .schemas import (
    LoginMfaIn,
    LoginResp,
    MeOut,
    MfaCodeIn,
    MfaConfirmOut,
    MfaDisableIn,
    MfaEnrollOut,
    OidcConfigIn,
    OidcConfigOut,
    PasswordChangeIn,
    SamlConfigIn,
    SamlConfigOut,
    ScimTokenIn,
    ScimTokenOut,
    SessionOut,
    SsoExchangeIn,
    SsoProviderOut,
    SsoProvidersOut,
    UserOut,
    UserPatchIn,
)

router = APIRouter()

_MAX_ACS_BODY = 1_000_000


def _m():  # type: ignore[no-untyped-def]
    # api.main owns `state` (tests swap it per test), so look it up per request.
    from . import main

    return main


def _client(request: Request) -> str | None:
    return request.client.host if request.client else None


def _http(exc: AuthError) -> HTTPException:
    headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
    return HTTPException(status_code=exc.status, detail=exc.detail, headers=headers)


def _reauth_http(exc: AuthError) -> HTTPException:
    """For re-authentication inside a valid session: a 401 would read as "signed
    out", so a wrong password / code (and its lockout) becomes 403."""
    err = _http(exc)
    if err.status_code == 401:
        err.status_code = 403
    return err


def _login_resp(result: dict) -> LoginResp:
    return LoginResp(**{k: v for k, v in result.items() if k in LoginResp.model_fields})


def _require_user(request: Request) -> dict:
    """The signed-in user behind a session; API tokens have no password or MFA."""
    caller = _m()._caller(request)
    if caller.get("kind") != "user":
        raise HTTPException(status_code=403, detail="requires a signed-in user session")
    user = _m().state.repo.get_user(caller["id"])
    if user is None:
        raise HTTPException(status_code=401, detail="invalid or missing API token")
    return user


# ------------------------------------------------------------------ sign-in
@router.post("/login/mfa", response_model=LoginResp)
async def login_mfa(payload: LoginMfaIn, request: Request) -> LoginResp:
    """Public. Second step of a password sign-in: the ``mfa_token`` from /login
    plus a TOTP ``code`` or a one-time ``recovery_code``. Wrong codes count toward
    the account lockout."""
    if not payload.code and not payload.recovery_code:
        raise HTTPException(status_code=422, detail="code or recovery_code is required")
    try:
        result = _m().state.complete_mfa_login(
            payload.mfa_token, payload.code, payload.recovery_code, client=_client(request)
        )
    except AuthError as exc:
        raise _http(exc) from exc
    return _login_resp(result)


@router.post("/logout", status_code=204)
async def logout(request: Request) -> Response:
    """Revoke the session presenting this request. API tokens are revoked with
    DELETE /tokens/{id} instead."""
    m = _m()
    caller = m._caller(request)
    if caller.get("token_kind") != "session":
        raise HTTPException(status_code=400, detail="not a session; revoke API tokens via "
                                                    "DELETE /tokens/{id}")
    m.state.revoke_token(caller["token_id"])
    m.state.audit.record("logout", actor=caller["id"], session_id=caller["token_id"])
    return Response(status_code=204)


@router.get("/me", response_model=MeOut)
async def me(request: Request) -> MeOut:
    m = _m()
    caller = m._caller(request)
    if caller.get("kind") != "user":
        token = m.state.repo.get_token(caller.get("token_id") or "") if caller.get(
            "token_id") else None
        return MeOut(
            id=caller["id"], username=(token or {}).get("name") or caller["id"],
            role=caller["role"],
            auth_source="api_token" if token else "anonymous", sso_only=False,
        )
    user = _require_user(request)
    return MeOut(
        id=user["id"], username=user["username"], role=user["role"],
        mfa_enabled=user["mfa_enabled"], auth_source=user["auth_source"],
        sso_only=m.state.user_sso_only(user), email=user["email"],
        mfa_enrollment_required=caller.get("scope") == ident.SCOPE_MFA_ENROLL,
        recovery_codes_remaining=(
            m.state.repo.count_unused_recovery_codes(user["id"]) if user["mfa_enabled"]
            else None
        ),
    )


@router.post("/me/password", status_code=204)
async def change_password(payload: PasswordChangeIn, request: Request) -> Response:
    """Change your own password. Other sessions of the account are revoked; the
    one making this request stays signed in."""
    m = _m()
    user = _require_user(request)
    try:
        m.state.change_password(
            user["id"], payload.current_password, payload.new_password,
            keep_session=m._caller(request).get("token_id"), client=_client(request),
        )
    except PasswordPolicyError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except AuthError as exc:
        raise _reauth_http(exc) from exc
    return Response(status_code=204)


# ---------------------------------------------------------------------- MFA
@router.post("/me/mfa/enroll", response_model=MfaEnrollOut)
async def mfa_enroll(request: Request) -> MfaEnrollOut:
    """Start (or restart) TOTP enrollment. The secret is shown here once and
    stored encrypted; MFA is not active until /me/mfa/confirm."""
    user = _require_user(request)
    try:
        return MfaEnrollOut(**_m().state.mfa_enroll(user["id"]))
    except AuthError as exc:
        raise _http(exc) from exc


@router.post("/me/mfa/confirm", response_model=MfaConfirmOut)
async def mfa_confirm(payload: MfaCodeIn, request: Request) -> MfaConfirmOut:
    """Activate MFA with a current code; returns 10 recovery codes, shown once.
    A session restricted to enrollment becomes a full session."""
    user = _require_user(request)
    try:
        codes = _m().state.mfa_confirm(user["id"], payload.code)
    except AuthError as exc:
        raise _http(exc) from exc
    return MfaConfirmOut(recovery_codes=codes)


@router.post("/me/mfa/disable", status_code=204)
async def mfa_disable(payload: MfaDisableIn, request: Request) -> Response:
    user = _require_user(request)
    try:
        _m().state.mfa_disable(user["id"], payload.password, payload.code,
                               client=_client(request))
    except AuthError as exc:
        raise _reauth_http(exc) from exc
    return Response(status_code=204)


@router.post("/me/mfa/recovery-codes", response_model=MfaConfirmOut)
async def mfa_recovery_codes(payload: MfaDisableIn, request: Request) -> MfaConfirmOut:
    """Replace all recovery codes with 10 new ones (shown once). Needs the password
    and a current code; a wrong one is 403 and counts toward the lockout."""
    user = _require_user(request)
    try:
        codes = _m().state.mfa_regenerate_recovery_codes(
            user["id"], payload.password, payload.code, client=_client(request)
        )
    except AuthError as exc:
        raise _reauth_http(exc) from exc
    return MfaConfirmOut(recovery_codes=codes)


# ----------------------------------------------------------------- sessions
@router.get("/sessions", response_model=list[SessionOut])
async def list_sessions(
    request: Request, user_id: str | None = Query(default=None, description="Admin only.")
) -> list[SessionOut]:
    """Your active sessions; an admin may pass ``user_id`` to see anyone's."""
    m = _m()
    caller = m._caller(request)
    target = user_id or (caller["id"] if caller.get("kind") == "user" else None)
    if target is None:
        return []
    if target != caller["id"] and not m._is_admin(caller):
        raise HTTPException(status_code=404, detail="user not found")
    return [
        SessionOut(
            id=s["id"], prefix=s["prefix"], created_at=s["created_at"],
            expires_at=s["expires_at"], last_used_at=s["last_used_at"],
            current=s["id"] == caller.get("token_id"), restricted=bool(s["scope"]),
        )
        for s in m.state.list_sessions(target)
    ]


@router.delete("/sessions/{session_id}", status_code=204)
async def revoke_session(session_id: str, request: Request) -> Response:
    m = _m()
    caller = m._caller(request)
    session = m.state.repo.get_token(session_id)
    if (
        session is None or session["kind"] != "session"
        or (session["user_id"] != caller["id"] and not m._is_admin(caller))
    ):
        raise HTTPException(status_code=404, detail="session not found")
    m.state.revoke_token(session_id)
    m.state.audit.record("session.revoked", actor=caller["id"], session_id=session_id,
                         user_id=session["user_id"])
    return Response(status_code=204)


# ------------------------------------------------------------ user admin
def _require_target_user(user_id: str) -> dict:
    user = _m().state.repo.get_user(user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="user not found")
    return user


@router.patch("/users/{user_id}", response_model=UserOut)
async def update_user(user_id: str, payload: UserPatchIn, request: Request) -> UserOut:
    """Change role, disable/enable, or flag break-glass. Disabling revokes the
    user's sessions. The last enabled admin cannot be demoted or disabled."""
    m = _m()
    caller = m._caller(request)
    user = _require_target_user(user_id)
    fields = payload.model_dump(exclude_unset=True)
    fields = {k: v for k, v in fields.items() if v is not None or k == "email"}
    if "email" in fields:
        fields["email"] = (fields["email"] or "").strip().lower() or None
    losing_admin = user["role"] == "admin" and not user["disabled"] and (
        fields.get("role", "admin") != "admin" or fields.get("disabled") is True
    )
    if losing_admin:
        others = [u for u in m.state.repo.list_users()
                  if u["role"] == "admin" and not u["disabled"] and u["id"] != user_id]
        if not others:
            raise HTTPException(status_code=409, detail="cannot demote or disable the last "
                                                        "enabled admin")
    if fields:
        m.state.repo.update_user(user_id, **fields)
    if fields.get("disabled") is True and not user["disabled"]:
        m.state.revoke_user_sessions(user_id, actor=caller["id"], reason="user_disabled")
    m.state.audit.record("user.updated", actor=caller["id"], user_id=user_id,
                         fields=sorted(fields), **{k: fields[k] for k in fields
                                                   if k in ("role", "disabled", "break_glass")})
    return m._user_out(_require_target_user(user_id))


@router.post("/users/{user_id}/unlock", status_code=204)
async def unlock_user(user_id: str, request: Request) -> Response:
    m = _m()
    if not m.state.unlock_user(user_id, actor=m._caller(request)["id"]):
        raise HTTPException(status_code=404, detail="user not found")
    return Response(status_code=204)


@router.post("/users/{user_id}/mfa/reset", status_code=204)
async def reset_user_mfa(user_id: str, request: Request) -> Response:
    """Remove a user's second factor (lost device) and sign them out everywhere."""
    m = _m()
    if not m.state.mfa_reset(user_id, actor=m._caller(request)["id"]):
        raise HTTPException(status_code=404, detail="user not found")
    return Response(status_code=204)


# ------------------------------------------------------------ SCIM token
@router.post("/auth/scim/token", response_model=ScimTokenOut, status_code=201)
async def create_scim_token(payload: ScimTokenIn, request: Request) -> ScimTokenOut:
    """Mint a SCIM provisioning token (shown once). It works only on /scim/v2/*;
    list and revoke it with /tokens."""
    m = _m()
    token_id, secret, prefix = m.state.create_token(payload.name, role="viewer", kind="scim")
    m.state.audit.record("scim.token_created", actor=m._caller(request)["id"],
                         token_id=token_id, name=payload.name)
    return ScimTokenOut(id=token_id, name=payload.name, prefix=prefix, token=secret,
                        created_at=datetime.now(UTC))


# ------------------------------------------------------------ SSO common
@router.get("/auth/sso/providers", response_model=SsoProvidersOut)
async def sso_providers() -> SsoProvidersOut:
    """Public. What the login page should offer."""
    repo = _m().state.repo
    providers = []
    oidc_config = repo.get_sso_config("oidc") or {}
    if oidc_config.get("enabled"):
        providers.append(SsoProviderOut(
            kind="oidc", name=(oidc_config.get("display_name") or "").strip()
            or "OpenID Connect", login_url="/auth/sso/oidc/login",
        ))
    saml_config = repo.get_sso_config("saml") or {}
    if saml_config.get("enabled"):
        providers.append(SsoProviderOut(
            kind="saml", name=(saml_config.get("display_name") or "").strip() or "SAML",
            login_url="/auth/sso/saml/login",
        ))
    return SsoProvidersOut(providers=providers, password_login_enabled=not ident.sso_only())


@router.post("/auth/sso/exchange", response_model=LoginResp)
async def sso_exchange(payload: SsoExchangeIn, request: Request) -> LoginResp:
    """Public. Swap the single-use ``sso_code`` from the SSO redirect for a session."""
    try:
        return _login_resp(_m().state.redeem_sso_exchange_code(payload.code,
                                                               client=_client(request)))
    except AuthError as exc:
        raise _http(exc) from exc


def _redirect_target(redirect: str | None) -> str:
    try:
        return ident.safe_redirect(redirect)
    except ValueError as exc:
        if not ident.dashboard_url():
            raise HTTPException(status_code=503,
                                detail="single sign-on requires DAST_PUBLIC_URL") from exc
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _require_api_url() -> str:
    base = ident.api_public_url()
    if not base:
        raise HTTPException(status_code=503, detail="single sign-on requires DAST_PUBLIC_URL "
                                                    "(or DAST_API_PUBLIC_URL)")
    return base


def _fail(kind: str, target: str | None, reason: str, request: Request,
          status: int = 302) -> Response:
    """Audit an SSO failure and send the browser back to the dashboard with a reason
    code (no details: those are in the audit log)."""
    _m().state.audit.record("sso.login_failed", provider=kind, reason=reason,
                            client=_client(request))
    base = target or (ident.dashboard_url() + "/" if ident.dashboard_url() else None)
    if base is None:
        raise HTTPException(status_code=400, detail=f"single sign-on failed: {reason}")
    return RedirectResponse(f"{base}#sso_error={quote(reason)}", status_code=status)


def _succeed(kind: str, target: str, user: dict, request: Request, status: int = 302
             ) -> Response:
    m = _m()
    code = m.state.issue_sso_exchange_code(user, kind)
    m.state.audit.record("sso.login_succeeded", provider=kind, actor=user["id"],
                         username=user["username"], client=_client(request))
    return RedirectResponse(f"{target}#sso_code={quote(code)}", status_code=status)


def _as_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


def _check_workspaces(mapping: dict[str, str]) -> None:
    repo = _m().state.repo
    missing = sorted({ws for ws in mapping.values() if repo.get_workspace(ws) is None})
    if missing:
        raise HTTPException(status_code=422, detail=f"unknown workspace ids: {missing}")


# ---------------------------------------------------------------------- OIDC
def _oidc_out(config: dict) -> OidcConfigOut:
    api = ident.api_public_url()
    return OidcConfigOut(
        enabled=bool(config.get("enabled")), display_name=config.get("display_name"),
        issuer=config.get("issuer", ""),
        client_id=config.get("client_id", ""),
        client_secret_set=bool(config.get("client_secret")),
        scopes=list(config.get("scopes") or ["openid", "email", "profile"]),
        role_claim=config.get("role_claim"), role_mapping=dict(config.get("role_mapping") or {}),
        default_role=config.get("default_role", "viewer"),
        allowed_domains=list(config.get("allowed_domains") or []),
        auto_provision=bool(config.get("auto_provision")),
        group_claim=config.get("group_claim"),
        group_workspace_mapping=dict(config.get("group_workspace_mapping") or {}),
        redirect_uri=f"{api}/auth/sso/oidc/callback" if api else None,
        updated_at=config.get("updated_at"),
    )


@router.get("/auth/sso/oidc", response_model=OidcConfigOut)
async def get_oidc_config() -> OidcConfigOut:
    """Admin. The client secret is never returned (``client_secret_set`` only)."""
    return _oidc_out(_m().state.repo.get_sso_config("oidc") or {})


@router.put("/auth/sso/oidc", response_model=OidcConfigOut)
async def put_oidc_config(payload: OidcConfigIn, request: Request) -> OidcConfigOut:
    m = _m()
    existing = m.state.repo.get_sso_config("oidc") or {}
    config = payload.model_dump()
    config["client_secret"] = payload.client_secret or existing.get("client_secret") or ""
    config["issuer"] = payload.issuer.strip()
    config["display_name"] = (payload.display_name or "").strip() or None
    config["allowed_domains"] = sorted({d.strip().lower().lstrip("@")
                                        for d in payload.allowed_domains if d.strip()})
    if payload.enabled:
        parts = urlsplit(config["issuer"])
        if parts.scheme != "https" or not parts.netloc:
            raise HTTPException(status_code=422, detail="issuer must be an https URL")
        if not payload.client_id.strip() or not config["client_secret"]:
            raise HTTPException(status_code=422,
                                detail="client_id and client_secret are required")
    _check_workspaces(payload.group_workspace_mapping)
    m.state.repo.save_sso_config("oidc", config)
    oidc.clear_caches()
    m.state.audit.record(
        "sso.config_updated", provider="oidc", actor=m._caller(request)["id"],
        enabled=payload.enabled, issuer=config["issuer"],
        client_secret_changed=bool(payload.client_secret),
    )
    return _oidc_out(m.state.repo.get_sso_config("oidc") or {})


def _oidc_enabled() -> dict:
    config = _m().state.repo.get_sso_config("oidc")
    if not config or not config.get("enabled"):
        raise HTTPException(status_code=404, detail="OIDC single sign-on is not enabled")
    return config


@router.get("/auth/sso/oidc/login")
async def oidc_login(request: Request, redirect: str | None = None) -> Response:
    """Public. Redirect the browser to the IdP (state, nonce and PKCE verifier are
    stored server-side, single use, 10 minutes)."""
    m = _m()
    config = _oidc_enabled()
    target = _redirect_target(redirect)
    api = _require_api_url()
    try:
        discovery = await oidc.discover(config["issuer"])
    except oidc.OidcError as exc:
        m.state.audit.record("sso.login_failed", provider="oidc", reason=exc.reason,
                             client=_client(request))
        raise HTTPException(status_code=502, detail="identity provider unavailable") from exc
    state_value, nonce, verifier = oidc.new_state(), secrets.token_urlsafe(24), \
        oidc.new_pkce_verifier()
    now = ident.utcnow()
    m.state.repo.create_sso_request(
        hash_secret("oidc:" + state_value), "oidc", redirect=target, created_at=now,
        expires_at=now + ident.SSO_REQUEST_TTL, nonce=nonce, pkce_verifier=verifier,
    )
    m.state.audit.record("sso.login_started", provider="oidc", client=_client(request))
    url = oidc.authorization_url(
        discovery, client_id=config["client_id"], redirect_uri=f"{api}/auth/sso/oidc/callback",
        scopes=list(config.get("scopes") or []), state=state_value, nonce=nonce,
        verifier=verifier,
    )
    return RedirectResponse(url, status_code=302)


@router.get("/auth/sso/oidc/callback")
async def oidc_callback(
    request: Request, code: str | None = None, state: str | None = None,
    error: str | None = None,
) -> Response:
    """Public. The IdP's redirect back: consume state, exchange the code, validate
    the ID token, map the user, and hand the dashboard a single-use exchange code."""
    m = _m()
    pending = (
        m.state.repo.consume_sso_request(hash_secret("oidc:" + state), "oidc",
                                         ident.utcnow())
        if state else None
    )
    if pending is None:
        return _fail("oidc", None, "invalid_state", request)
    target = pending["redirect"]
    if error:
        return _fail("oidc", target, "idp_error", request)
    config = m.state.repo.get_sso_config("oidc")
    if not config or not config.get("enabled") or not code:
        return _fail("oidc", target, "not_enabled" if code else "missing_code", request)
    api = ident.api_public_url()
    try:
        discovery = await oidc.discover(config["issuer"])
        tokens = await oidc.exchange_code(
            discovery, code=code, redirect_uri=f"{api}/auth/sso/oidc/callback",
            client_id=config["client_id"], client_secret=config["client_secret"],
            verifier=pending["pkce_verifier"] or "",
        )
        claims = await oidc.validate_id_token(
            tokens["id_token"], discovery=discovery, issuer=config["issuer"],
            client_id=config["client_id"], nonce=pending["nonce"] or "",
        )
    except oidc.OidcError as exc:
        return _fail("oidc", target, exc.reason, request)
    identity = oidc.identity_from_claims(claims)
    role_claim, group_claim = config.get("role_claim"), config.get("group_claim")
    try:
        user = m.state.map_sso_user(
            source="oidc", config=config, external_id=identity.subject,
            email=identity.email if identity.email_verified else None,
            email_verified=identity.email_verified,
            username_hint=identity.preferred_username, display_name=identity.name,
            claimed_roles=_as_list(claims.get(role_claim)) if role_claim else None,
            groups=_as_list(claims.get(group_claim)) if group_claim else [],
        )
    except SsoDenied as exc:
        return _fail("oidc", target, exc.reason, request)
    return _succeed("oidc", target, user, request)


# ---------------------------------------------------------------------- SAML
def _saml_urls(config: dict) -> tuple[str | None, str | None, str]:
    api = ident.api_public_url()
    acs = f"{api}/auth/sso/saml/acs" if api else None
    metadata = f"{api}/auth/sso/saml/metadata" if api else None
    return acs, metadata, config.get("sp_entity_id") or metadata or ""


def _saml_out(config: dict) -> SamlConfigOut:
    acs, metadata, entity = _saml_urls(config)
    return SamlConfigOut(
        enabled=bool(config.get("enabled")), display_name=config.get("display_name"),
        idp_entity_id=config.get("idp_entity_id", ""),
        idp_sso_url=config.get("idp_sso_url", ""), idp_x509_cert=config.get("idp_x509_cert", ""),
        sp_entity_id=entity, acs_url=acs, metadata_url=metadata,
        attribute_email=config.get("attribute_email"),
        attribute_role=config.get("attribute_role"),
        attribute_groups=config.get("attribute_groups"),
        role_mapping=dict(config.get("role_mapping") or {}),
        default_role=config.get("default_role", "viewer"),
        auto_provision=bool(config.get("auto_provision")),
        group_workspace_mapping=dict(config.get("group_workspace_mapping") or {}),
        want_assertions_signed=bool(config.get("want_assertions_signed", True)),
        updated_at=config.get("updated_at"),
    )


@router.get("/auth/sso/saml", response_model=SamlConfigOut)
async def get_saml_config() -> SamlConfigOut:
    return _saml_out(_m().state.repo.get_sso_config("saml") or {})


@router.put("/auth/sso/saml", response_model=SamlConfigOut)
async def put_saml_config(payload: SamlConfigIn, request: Request) -> SamlConfigOut:
    m = _m()
    config = payload.model_dump()
    config["idp_x509_cert"] = payload.idp_x509_cert.strip()
    config["display_name"] = (payload.display_name or "").strip() or None
    if payload.enabled:
        if not payload.idp_entity_id.strip():
            raise HTTPException(status_code=422, detail="idp_entity_id is required")
        if urlsplit(payload.idp_sso_url).scheme != "https":
            raise HTTPException(status_code=422, detail="idp_sso_url must be an https URL")
        try:
            saml.load_certificate(config["idp_x509_cert"])
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    _check_workspaces(payload.group_workspace_mapping)
    m.state.repo.save_sso_config("saml", config)
    m.state.audit.record("sso.config_updated", provider="saml",
                         actor=m._caller(request)["id"], enabled=payload.enabled,
                         idp_entity_id=payload.idp_entity_id)
    return _saml_out(m.state.repo.get_sso_config("saml") or {})


def _saml_enabled() -> dict:
    config = _m().state.repo.get_sso_config("saml")
    if not config or not config.get("enabled"):
        raise HTTPException(status_code=404, detail="SAML single sign-on is not enabled")
    return config


@router.get("/auth/sso/saml/metadata")
async def saml_metadata() -> Response:
    """Public. SP metadata for the IdP administrator to import."""
    config = _m().state.repo.get_sso_config("saml") or {}
    _require_api_url()
    acs, _, entity = _saml_urls(config)
    return Response(content=saml.sp_metadata(entity, acs or ""),
                    media_type="application/samlmetadata+xml")


@router.get("/auth/sso/saml/login")
async def saml_login(request: Request, redirect: str | None = None) -> Response:
    """Public. HTTP-Redirect AuthnRequest; the request id and RelayState are kept
    server-side (single use, 10 minutes)."""
    m = _m()
    config = _saml_enabled()
    target = _redirect_target(redirect)
    _require_api_url()
    acs, _, entity = _saml_urls(config)
    request_id = "_" + secrets.token_hex(20)
    relay = secrets.token_urlsafe(24)
    now = ident.utcnow()
    m.state.repo.create_sso_request(
        hash_secret("saml:" + request_id), "saml", redirect=target, created_at=now,
        expires_at=now + ident.SSO_REQUEST_TTL, relay_state=relay,
    )
    xml = saml.authn_request(request_id, sp_entity_id=entity, acs_url=acs or "",
                             idp_sso_url=config["idp_sso_url"], now=now)
    m.state.audit.record("sso.login_started", provider="saml", client=_client(request))
    return RedirectResponse(saml.redirect_url(config["idp_sso_url"], xml, relay),
                            status_code=302)


@router.post("/auth/sso/saml/acs")
async def saml_acs(request: Request) -> Response:
    """Public. HTTP-POST binding assertion consumer."""
    m = _m()
    body = await request.body()
    if len(body) > _MAX_ACS_BODY:
        return _fail("saml", None, "malformed_response", request, 303)
    form = parse_qs(body.decode("utf-8", "replace"), max_num_fields=10)
    response_b64 = (form.get("SAMLResponse") or [""])[0]
    relay = (form.get("RelayState") or [""])[0]
    config = m.state.repo.get_sso_config("saml")
    if not config or not config.get("enabled") or not response_b64:
        return _fail("saml", None, "not_enabled" if response_b64 else "malformed_response",
                     request, 303)
    acs, _, entity = _saml_urls(config)
    try:
        assertion = saml.validate_response(
            response_b64, idp_cert_pem=config["idp_x509_cert"],
            idp_entity_id=config["idp_entity_id"], sp_entity_id=entity, acs_url=acs or "",
            want_assertions_signed=bool(config.get("want_assertions_signed", True)),
            now=ident.utcnow(),
        )
    except saml.SamlError as exc:
        return _fail("saml", None, exc.reason, request, 303)
    pending = m.state.repo.consume_sso_request(
        hash_secret("saml:" + assertion.in_response_to), "saml", ident.utcnow()
    )
    if pending is None:
        return _fail("saml", None, "unknown_or_replayed_request", request, 303)
    target = pending["redirect"]
    if pending["relay_state"] and not hmac.compare_digest(pending["relay_state"], relay):
        return _fail("saml", target, "relay_state_mismatch", request, 303)

    attrs = assertion.attributes
    email_attr = config.get("attribute_email")
    email = (attrs.get(email_attr) or [None])[0] if email_attr else (
        assertion.name_id if "@" in assertion.name_id else None
    )
    role_attr, group_attr = config.get("attribute_role"), config.get("attribute_groups")
    try:
        user = m.state.map_sso_user(
            source="saml", config=config, external_id=assertion.name_id,
            # The IdP signed this assertion: its e-mail is as verified as it gets.
            email=email, email_verified=bool(email), username_hint=assertion.name_id,
            display_name=None,
            claimed_roles=list(attrs.get(role_attr) or []) if role_attr else None,
            groups=list(attrs.get(group_attr) or []) if group_attr else [],
        )
    except SsoDenied as exc:
        return _fail("saml", target, exc.reason, request, 303)
    return _succeed("saml", target, user, request, 303)
