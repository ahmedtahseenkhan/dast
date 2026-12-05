"""Saved targets: applications and APIs registered once, scanned many times.

A target keeps everything a scan of it needs — seed URL, scan settings, credentials
(encrypted) and API definition (encrypted) — so a schedule, a CI job or the
dashboard's "Scan now" starts a fully configured, authenticated scan by id or name:

  POST   /targets                        register (records the host's authorization)
  GET    /targets                        list what the caller can see
  GET    /targets/{ref}                  one target (``ref`` = id or exact name)
  PATCH  /targets/{ref}                  edit settings / replace credentials
  DELETE /targets/{ref}                  delete (its schedules go with it)
  PUT    /targets/{ref}/api-definition   upload / replace the API definition
  DELETE /targets/{ref}/api-definition   remove it (the target crawls again)
  POST   /targets/{ref}/scan             start a scan, with optional per-scan overrides
  GET    /targets/{ref}/scans            scan history, newest first

Secrets never come back out: responses carry which credential kinds are stored, the
non-secret parts of the login, header names and the definition's summary only.
Visibility follows the scan rules (owner, workspace membership, admin).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response

from reports.completeness import scan_completeness
from scanner.importers import DefinitionError
from scanner.scope import host_of, origin_of

from .schemas import (
    ApiDefinitionIn,
    ScanOut,
    TargetIn,
    TargetLastScanOut,
    TargetOut,
    TargetPatchIn,
    TargetScanIn,
)

router = APIRouter()

_CREDENTIAL_FIELDS = (
    "auth_headers", "login", "oauth", "dynamic_token", "secondary_login", "personas",
)


def _m():  # type: ignore[no-untyped-def]
    # api.main owns `state` (tests swap it per test), so look it up per request.
    from . import main

    return main


def _visible(caller: dict, target: dict) -> bool:
    return bool(_m()._visible(caller, target.get("owner"), target.get("workspace_id")))


def require_target(request: Request, ref: str) -> dict:
    """The target ``ref`` names — an id, or else an exact name — if the caller can
    see it. 404 when not found (or not visible); 409 when a name is ambiguous."""
    m = _m()
    caller = m._caller(request)
    target = m.state.repo.get_target(ref)
    if target is not None and _visible(caller, target):
        return target
    named = [t for t in m.state.repo.list_targets() if t["name"] == ref and _visible(caller, t)]
    if len(named) == 1:
        return named[0]
    if len(named) > 1:
        raise HTTPException(
            status_code=409,
            detail=f"more than one target is named {ref!r}; use the target id instead",
        )
    raise HTTPException(status_code=404, detail="target not found")


def _definition_summary(  # type: ignore[no-untyped-def]
    state, definition: dict, seed_url: str, endpoint_filter: list[dict] | None = None
) -> dict:
    """The stored, non-secret description of a target's definition.

    The endpoint selection is passed in so ``selected`` reflects what this target
    will actually test — otherwise the dashboard reads "18 of 18" for a target
    configured to scan two endpoints."""
    try:
        _, summary = state.parse_api_definition(definition, seed_url, endpoint_filter)
    except DefinitionError as exc:
        raise HTTPException(status_code=422, detail=f"api_definition: {exc}") from exc
    return {**summary, "updated_at": datetime.now(UTC).isoformat()}


def _stored_definition(definition_in: ApiDefinitionIn, summary: dict) -> dict:
    return {
        "format": summary["format"],
        "content": definition_in.content,
        "environment": definition_in.environment,
        "filename": definition_in.filename,
    }


def _credentials_from(payload, *, authorized_by: str) -> dict:  # type: ignore[no-untyped-def]
    """Validated credential configs → the dict a target stores. Enforces the same
    scope/authorization rules on login, verify and token URLs as a scan does."""
    m = _m()
    if getattr(payload, "oauth", None) is not None:
        m._authorize_token_endpoint(
            payload.oauth.token_url, authorized_by, "target (oauth token endpoint)"
        )
    if getattr(payload, "dynamic_token", None) is not None:
        # Same rule as OAuth: the auth service is a real outbound request, usually on
        # a different host, so it is authorized to its own path under this
        # attestation — configuring one cannot widen what the scanner may touch.
        m._authorize_token_endpoint(
            payload.dynamic_token.token_url, authorized_by, "target (token service)"
        )
    return m.state.target_credentials(
        login=m._login_from(payload.login),
        digest=m._digest_from(payload.login),
        auth_headers=payload.auth_headers,
        oauth=m._oauth_from(payload.oauth),
        dynamic_token=m._dynamic_token_from(getattr(payload, "dynamic_token", None)),
        secondary_login=m._secondary_login_from(payload.secondary_login),
        personas=m._personas_from(getattr(payload, "personas", None)),
    )


def _checked_profile(m, profile_id: str | None, seed_url: str, authorized_by: str) -> str | None:  # type: ignore[no-untyped-def]
    """A sign-in profile id this target may use (it exists, and is for this host), or
    None. Its token endpoint is authorized under the target's attestation."""
    if not profile_id:
        return None
    m._profile_credentials(profile_id, seed_url, authorized_by, "target")
    return profile_id


def _profile_name(m, profile_id: str | None) -> str | None:  # type: ignore[no-untyped-def]
    if not profile_id:
        return None
    row = m.state.repo.get_sign_in_profile(profile_id)
    return row["name"] if row else None


def _origin_key(url: str | None) -> str:
    """``host:port`` of a URL, lowercased — the same key the dashboard uses to tell two
    services on one address apart. Empty when the URL does not parse."""
    try:
        return (urlsplit(url or "").netloc or "").lower()
    except ValueError:
        return ""


def _created(d: dict) -> datetime:
    return d.get("created_at") or datetime.min.replace(tzinfo=UTC)


def _index() -> tuple[dict[str, dict], dict[str, list[str]], dict[str, dict]]:
    """(latest scan row per target id, schedule ids per target id, latest *unlinked*
    scan row per origin) — built once per request so listing many targets does not
    re-read every scan per target.

    Only a scan launched from a target carries its id. A quick scan, a New Scan
    without "Save as target" or an "Edit & re-run" of the same site does not, so a
    target whose newest scan was one of those read as stale on the dashboard — its
    linked history was older — while the scan itself sat in the list, a day old.
    The by-origin index lets ``_target_out`` take the newer of the two.
    """
    m = _m()
    latest: dict[str, dict] = {}
    unlinked: dict[str, dict] = {}
    for d in m.state.repo.list_scans():  # oldest first, so the last one wins
        if d.get("saved_target_id"):
            latest[d["saved_target_id"]] = d
        elif key := _origin_key(d.get("seed_url")):
            unlinked[key] = d
    schedules: dict[str, list[str]] = {}
    for d in m.state.repo.list_schedules():
        if d.get("target_id"):
            schedules.setdefault(d["target_id"], []).append(d["id"])
    return latest, schedules, unlinked


def _target_out(
    target: dict, index: tuple[dict[str, dict], dict[str, list[str]]] | None = None
) -> TargetOut:
    m = _m()
    latest, schedules, unlinked = index or _index()
    creds = m.state.repo.get_target_credentials(target["id"])
    oauth = creds.get("oauth") or {}
    last = None
    d = latest.get(target["id"])
    other = unlinked.get(_origin_key(target["seed_url"]))
    if other is not None and (d is None or _created(other) > _created(d)):
        d = other
    if d is not None:
        last = TargetLastScanOut(
            id=d["id"], status=d["status"], created_at=d["created_at"],
            finished_at=d["finished_at"],
            findings_by_severity=dict((d.get("result") or {}).get("findings_by_severity") or {}),
            error=d.get("error"),
            stop_reason=(d.get("result") or {}).get("stop_reason"),
            completeness=scan_completeness(d["status"], d.get("result")).to_dict(),
        )
    return TargetOut(
        id=target["id"],
        name=target["name"],
        seed_url=target["seed_url"],
        host=host_of(target["seed_url"]),
        kind="api" if target.get("api_definition") else "web",
        owner=target.get("owner"),
        workspace_id=target.get("workspace_id"),
        authorized_by=target.get("authorized_by") or "",
        notes=target.get("notes") or "",
        max_depth=target["max_depth"],
        max_pages=target["max_pages"],
        active=target["active"],
        dynamic=target["dynamic"],
        profile=target["profile"],
        policy_name=m.state.policy_name(target["profile"]),
        allow_destructive=target["allow_destructive"],
        rate_limit_rps=target["rate_limit_rps"],
        speed=target.get("speed") or None,
        window=target.get("window") or None,
        sign_in_profile_id=target.get("sign_in_profile_id"),
        sign_in_profile_name=_profile_name(m, target.get("sign_in_profile_id")),
        exclude_paths=list(target.get("exclude_paths") or []),
        auth_kinds=list(target.get("auth_kinds") or []),
        login=m._login_summary_from(creds.get("login")),
        auth_header_names=sorted((creds.get("auth_headers") or {}).keys()),
        oauth_token_url=oauth.get("token_url"),
        api_definition=target.get("api_definition"),
        site_type=target.get("site_type") or "web",
        endpoint_filter=list(target.get("endpoint_filter") or []),
        additional_origins=list(target.get("additional_origins") or []),
        last_scan=last,
        schedule_ids=schedules.get(target["id"], []),
        created_at=target.get("created_at"),
        updated_at=target.get("updated_at"),
    )


def _already_scoped(m, url: str) -> bool:  # type: ignore[no-untyped-def]
    """Whether ``url`` is in scope and its host authorized, as things stand."""
    return bool(
        m.state.scope.evaluate(url).allowed and m.state.scope.is_authorized(host_of(url) or "")
    )


@router.post("/targets", response_model=TargetOut, status_code=201)
async def create_target(payload: TargetIn, request: Request) -> TargetOut:
    m = _m()
    caller = m._caller(request)
    workspace_id = m._resolve_workspace(caller, payload.workspace_id)
    m._require_policy(payload.profile)
    speed = m._speed(payload.speed)
    if payload.sign_in_profile:
        m._no_credentials_beside(payload)
        m._profile_precheck(payload.sign_in_profile, payload.seed_url)
    seed_url, origins = m._scope_authorize_origins(
        payload.seed_url, payload.authorized_by, payload.confirm, "target",
        caller, payload.override_verification, payload.exclude_paths,
        payload.additional_origins,
    )
    credentials = _credentials_from(payload, authorized_by=payload.authorized_by)
    definition = summary = None
    if payload.api_definition is not None:
        definition_dict = m._definition_from(payload.api_definition)
        summary = _definition_summary(
            m.state, definition_dict, seed_url, m._endpoint_filter(payload.endpoint_filter)
        )
        definition = _stored_definition(payload.api_definition, summary)
    try:
        target = m.state.repo.create_target(
            uuid.uuid4().hex,
            name=payload.name.strip(),
            seed_url=seed_url,
            owner=caller["id"],
            credentials=credentials,
            api_definition=definition,
            api_summary=summary,
            workspace_id=workspace_id,
            authorized_by=payload.authorized_by,
            notes=payload.notes,
            max_depth=payload.max_depth,
            max_pages=payload.max_pages,
            active=payload.active,
            dynamic=payload.dynamic,
            profile=payload.profile,
            allow_destructive=payload.allow_destructive,
            rate_limit_rps=payload.rate_limit_rps,
            speed=speed,
            window=m._window(payload.window),
            sign_in_profile_id=_checked_profile(m, payload.sign_in_profile, seed_url,
                                                payload.authorized_by),
            exclude_paths=list(payload.exclude_paths),
            site_type=payload.site_type,
            endpoint_filter=m._endpoint_filter(payload.endpoint_filter) or [],
            additional_origins=origins,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    m.state.audit.record(
        "target.created", target=host_of(seed_url), target_id=target["id"],
        name=target["name"], auth_kinds=target["auth_kinds"],
        api_definition=(summary or {}).get("format"), actor=caller["id"],
        allow_destructive=payload.allow_destructive,
    )
    return _target_out(target)


@router.get("/targets", response_model=list[TargetOut])
async def list_targets(request: Request, workspace_id: str | None = None) -> list[TargetOut]:
    m = _m()
    caller = m._caller(request)
    index = _index()
    return [
        _target_out(t, index)
        for t in m.state.repo.list_targets(workspace_id)
        if _visible(caller, t)
    ]


@router.get("/targets/{ref}", response_model=TargetOut)
async def get_target(ref: str, request: Request) -> TargetOut:
    return _target_out(require_target(request, ref))


@router.patch("/targets/{ref}", response_model=TargetOut)
async def update_target(ref: str, payload: TargetPatchIn, request: Request) -> TargetOut:
    m = _m()
    caller = m._caller(request)
    target = require_target(request, ref)
    if payload.profile is not None:
        m._require_policy(payload.profile)
    fields = payload.model_dump(exclude_unset=True)
    if "speed" in fields:
        fields["speed"] = m._speed(payload.speed)
    if "window" in fields:
        fields["window"] = m._window(payload.window)
    if "sign_in_profile" in fields:
        # An empty value goes back to the target's own credentials.
        fields["sign_in_profile_id"] = _checked_profile(
            m, fields.pop("sign_in_profile"), fields.get("seed_url") or target["seed_url"],
            payload.authorized_by or target.get("authorized_by") or "")
    for transient in ("confirm", "override_verification", "additional_origins"):
        fields.pop(transient, None)
    authorized_by = (payload.authorized_by or "").strip()
    # Only an origin the target does not have yet grants anything new.
    saved = {origin_of(o) for o in target.get("additional_origins") or []}
    added = [o for o in payload.additional_origins or [] if origin_of(o) not in saved]
    if added and not (payload.confirm and authorized_by):
        raise HTTPException(status_code=400, detail="authorization attestation required")

    if fields.get("seed_url"):
        new_url = m._apply_gateway(fields["seed_url"]) or fields["seed_url"]
        same_host = (host_of(new_url) or "") == (host_of(target["seed_url"]) or "")
        if not same_host or not _already_scoped(m, new_url):
            # A new host, or another port or scheme of this one that scope does not
            # cover yet: that can be a different app, so it needs the attestation.
            fields["seed_url"] = m._scope_and_authorize(
                new_url, authorized_by, payload.confirm, "target",
                caller, payload.override_verification, None, payload.additional_origins,
            )
        else:
            fields["seed_url"] = new_url
    elif "seed_url" in fields:
        raise HTTPException(status_code=422, detail="seed_url cannot be empty")
    if payload.additional_origins is not None:
        # The target's list is replaced: its scans reach exactly these. An empty list
        # clears it and needs no attestation; it grants nothing.
        seed = fields.get("seed_url", target["seed_url"])
        origins = m._checked_origins(
            payload.additional_origins, seed, caller, payload.override_verification, "target"
        )
        fresh = [o for o in origins if o not in saved]
        if fresh:
            excluded = fields.get("exclude_paths")
            if excluded is None:
                excluded = target.get("exclude_paths") or []
            m._add_origins(fresh, seed, authorized_by, "target", caller, list(excluded))
        fields["additional_origins"] = origins
    if "exclude_paths" in fields and fields["exclude_paths"]:
        try:
            m.state.apply_exclusions(
                fields.get("seed_url", target["seed_url"]), list(fields["exclude_paths"])
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    if "workspace_id" in fields:
        fields["workspace_id"] = m._resolve_workspace(caller, fields["workspace_id"])

    credentials = None
    changed_creds = [k for k in _CREDENTIAL_FIELDS if k in fields]
    if changed_creds:
        stored = dict(m.state.repo.get_target_credentials(target["id"]))
        fresh = _credentials_from(
            payload, authorized_by=payload.authorized_by or target.get("authorized_by") or ""
        )
        for key in changed_creds:
            fields.pop(key)
            if fresh.get(key):
                stored[key] = fresh[key]
            else:
                stored.pop(key, None)
        credentials = stored
    for key in [k for k, v in fields.items()
                if v is None and k not in {"rate_limit_rps", "speed", "window",
                                           "sign_in_profile_id"}]:
        fields.pop(key)  # a null setting means "leave it" (the rate limit and speed clear)
    if "name" in fields:
        fields["name"] = fields["name"].strip()
    try:
        updated = m.state.repo.update_target(target["id"], credentials=credentials, **fields)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    assert updated is not None
    m.state.audit.record(
        "target.updated", target_id=target["id"], fields=sorted([*fields, *changed_creds]),
        actor=caller["id"],
    )
    return _target_out(updated)


@router.delete("/targets/{ref}", status_code=204)
async def delete_target(ref: str, request: Request) -> Response:
    m = _m()
    target = require_target(request, ref)
    m.state.repo.delete_target(target["id"])
    m.state.audit.record(
        "target.deleted", target=host_of(target["seed_url"]), target_id=target["id"],
        actor=m._caller(request)["id"],
    )
    return Response(status_code=204)


@router.put("/targets/{ref}/api-definition", response_model=TargetOut)
async def put_api_definition(ref: str, payload: ApiDefinitionIn, request: Request) -> TargetOut:
    """Upload or replace the target's API definition. Parsed first: a document that
    yields nothing to test is refused rather than stored."""
    m = _m()
    target = require_target(request, ref)
    definition_dict = m._definition_from(payload)
    summary = _definition_summary(
        m.state, definition_dict, target["seed_url"],
        list(target.get("endpoint_filter") or []) or None,
    )
    updated = m.state.repo.update_target(
        target["id"], api_definition=_stored_definition(payload, summary), api_summary=summary,
    )
    assert updated is not None
    m.state.audit.record(
        "target.api_definition_set", target_id=target["id"], format=summary["format"],
        endpoints=summary["endpoints"], inputs=summary["inputs"],
        actor=m._caller(request)["id"],
    )
    return _target_out(updated)


@router.delete("/targets/{ref}/api-definition", response_model=TargetOut)
async def delete_api_definition(ref: str, request: Request) -> TargetOut:
    m = _m()
    target = require_target(request, ref)
    updated = m.state.repo.update_target(target["id"], api_definition={})
    assert updated is not None
    m.state.audit.record(
        "target.api_definition_removed", target_id=target["id"],
        actor=m._caller(request)["id"],
    )
    return _target_out(updated)


@router.post("/targets/{ref}/scan", response_model=ScanOut, status_code=201)
async def scan_target(ref: str, request: Request, payload: TargetScanIn | None = None) -> ScanOut:
    """Start a scan of a saved target with its stored credentials and definition.
    Overrides apply to this scan only; the target itself is unchanged."""
    m = _m()
    caller = m._caller(request)
    target = require_target(request, ref)
    payload = payload or TargetScanIn()
    m._require_policy(payload.profile or target.get("profile"))
    m._speed(payload.speed)
    host = host_of(target["seed_url"]) or ""
    if not m.state.scope.evaluate(target["seed_url"]).allowed or not m.state.scope.is_authorized(
        host
    ):
        raise HTTPException(
            status_code=403,
            detail="target out of scope or no longer authorized — re-authorize it",
        )
    m._enforce_verification(host, caller, payload.override_verification, "target-scan")
    overrides = payload.model_dump(exclude_none=True, exclude={"override_verification"})
    if payload.api_definition is not None:
        overrides["api_definition"] = m._definition_from(payload.api_definition)
    if payload.endpoint_filter is not None:
        # An empty list here is meaningful: "this run, test every operation",
        # overriding a narrower selection stored on the target.
        overrides["endpoint_filter"] = m._endpoint_filter(payload.endpoint_filter) or []
    try:
        record = m.state.create_scan_from_target(target, owner=caller["id"], overrides=overrides)
    except DefinitionError as exc:
        raise HTTPException(status_code=422, detail=f"api_definition: {exc}") from exc
    await m._dispatch(record, record.login)
    return m._scan_out(record)


@router.get("/targets/{ref}/scans", response_model=list[ScanOut])
async def target_scans(ref: str, request: Request) -> list[ScanOut]:
    m = _m()
    target = require_target(request, ref)
    caller = m._caller(request)
    records = [
        r for r in m.state.load_scans()
        if r.saved_target_id == target["id"] and m._visible(caller, r.owner, r.workspace_id)
    ]
    records.sort(key=lambda r: r.created_at or r.started_at or 0, reverse=True)  # type: ignore[arg-type,return-value]
    return [m._scan_out(r) for r in records]
