"""Sign-in profiles: one login shared by several targets.

  GET    /sign-in-profiles         every profile (no secrets)
  POST   /sign-in-profiles         save one
  PATCH  /sign-in-profiles/{id}    rename, re-scope, or replace its credentials
  DELETE /sign-in-profiles/{id}    delete one no saved target uses

A profile is used only where someone picks it (a quick scan, a group scan, a saved
target), and only for hosts matching its patterns (api/state.py profile_scan_kwargs).
Saving one authorizes nothing: its token endpoints are authorized when a scan uses it,
under that scan's attestation. Credentials are stored encrypted and never returned.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Request

from .schemas import SignInProfileIn, SignInProfileOut, SignInProfilePatchIn

router = APIRouter()


def _m():  # type: ignore[no-untyped-def]
    from . import main

    return main


def _out(row: dict, *, usage: bool = False) -> SignInProfileOut:
    used = _m().state.repo.targets_using_profile(row["id"]) if usage else []
    return SignInProfileOut(**row, used_by=used)


def credentials_and_summary(payload) -> tuple[dict | None, dict]:  # type: ignore[no-untyped-def]
    """The credential set a profile stores, and its non-secret summary; (None, {})
    when the payload carries no credential (an edit that keeps them)."""
    m = _m()
    given = [k for k in ("login", "auth_headers", "oauth", "dynamic_token")
             if getattr(payload, k, None)]
    if not given:
        return None, {}
    if len(given) > 1 and not (set(given) == {"login", "auth_headers"}
                               and getattr(payload.login, "mode", None) == "basic"):
        raise HTTPException(status_code=422, detail="give one kind of credential: "
                                                    + ", ".join(given))
    creds = m.state.target_credentials(
        login=m._login_from(payload.login, check_scope=False),
        digest=m._digest_from(payload.login),
        auth_headers={**(payload.auth_headers or {}),
                      **(m._basic_auth_headers(payload.login) or {})} or None,
        # Authorized when a scan uses the profile (main._profile_credentials), under
        # that scan's attestation; saving one authorizes and checks nothing.
        oauth=m._oauth_from(payload.oauth, check_scope=False),
        dynamic_token=m._dynamic_token_from(payload.dynamic_token, check_scope=False),
    )
    summary = {"kinds": sorted(creds)}
    login = creds.get("login") or {}
    if login:
        summary.update(login_url=login.get("login_url") or "", username=login.get("username") or "",
                       browser=bool(login.get("browser")), mode=login.get("mode") or "form",
                       has_totp=bool(login.get("totp_secret")))
    if creds.get("auth_headers"):
        summary["header_names"] = sorted(creds["auth_headers"])
    if creds.get("oauth"):
        summary["token_url"] = creds["oauth"].get("token_url")
    if creds.get("dynamic_token"):
        summary["token_url"] = creds["dynamic_token"].get("token_url")
    return creds, summary


def _hosts(raw: list[str]) -> list[str]:
    hosts = sorted({h.strip().lower() for h in raw if h.strip()})
    if not hosts:
        raise HTTPException(status_code=422, detail="name at least one host it is for")
    if "*" in hosts:
        raise HTTPException(status_code=422, detail="a profile for every host is refused: "
                                                    "name the hosts or a domain (*.example.com)")
    return hosts


@router.get("/sign-in-profiles", response_model=list[SignInProfileOut])
async def list_profiles() -> list[SignInProfileOut]:
    return [_out(r) for r in _m().state.repo.list_sign_in_profiles()]


@router.post("/sign-in-profiles", response_model=SignInProfileOut, status_code=201)
async def create_profile(payload: SignInProfileIn, request: Request) -> SignInProfileOut:
    m = _m()
    caller = m._caller(request)
    creds, summary = credentials_and_summary(payload)
    if creds is None:
        raise HTTPException(status_code=422, detail="give the credentials it signs in with")
    row = m.state.repo.save_sign_in_profile(
        uuid.uuid4().hex, name=payload.name.strip(), description=payload.description.strip(),
        hosts=_hosts(payload.hosts), credentials=creds, summary=summary, actor=caller["id"])
    m.state.audit.record("sign_in_profile.created", actor=caller["id"], profile_id=row["id"],
                         hosts=row["hosts"], kinds=row["auth_kinds"])
    return _out(row, usage=True)


@router.patch("/sign-in-profiles/{profile_id}", response_model=SignInProfileOut)
async def update_profile(profile_id: str, payload: SignInProfilePatchIn,
                         request: Request) -> SignInProfileOut:
    m = _m()
    caller = m._caller(request)
    row = m.state.repo.get_sign_in_profile(profile_id)
    if row is None:
        raise HTTPException(status_code=404, detail="sign-in profile not found")
    creds, summary = credentials_and_summary(payload)
    row = m.state.repo.save_sign_in_profile(
        profile_id, name=(payload.name or row["name"]).strip(),
        description=(payload.description if payload.description is not None
                     else row["description"]).strip(),
        hosts=_hosts(payload.hosts) if payload.hosts is not None else row["hosts"],
        credentials=creds, summary=summary if creds is not None else None, actor=caller["id"])
    m.state.audit.record("sign_in_profile.updated", actor=caller["id"], profile_id=profile_id,
                         credentials_replaced=creds is not None)
    return _out(row, usage=True)


@router.delete("/sign-in-profiles/{profile_id}", status_code=204)
async def delete_profile(profile_id: str, request: Request) -> None:
    m = _m()
    caller = m._caller(request)
    used = m.state.repo.targets_using_profile(profile_id)
    if used:
        raise HTTPException(status_code=409, detail="used by saved target(s) "
                            + ", ".join(t["name"] for t in used[:5]) + "; change them first")
    if not m.state.repo.delete_sign_in_profile(profile_id):
        raise HTTPException(status_code=404, detail="sign-in profile not found")
    m.state.audit.record("sign_in_profile.deleted", actor=caller["id"], profile_id=profile_id)
