"""Workspaces (tenancy boundaries), their members, and the asset inventory.

Roles: creating/renaming/deleting workspaces and changing membership is admin-only
(enforced by the auth middleware's ``_required_role``). Anyone may list the
workspaces they belong to; a workspace's member list is visible to its members and
to admins. Assets in a workspace are visible to its members; workspace-less assets
are the organisation-wide inventory and visible to everyone.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Request, Response

from scanner.scope import host_of

from .schemas import (
    AssetIn,
    AssetOut,
    AssetPatchIn,
    ScanOut,
    WorkspaceIn,
    WorkspaceMemberIn,
    WorkspaceMemberOut,
    WorkspaceOut,
    WorkspacePatchIn,
)

router = APIRouter()


def _m():  # type: ignore[no-untyped-def]
    # api.main owns `state` (tests swap it per test), so look it up per request.
    from . import main

    return main


def _clean_host(raw: str) -> str:
    host = (host_of(raw) if "://" in raw else raw).strip().lower().rstrip(".")
    if not host or "/" in host or any(c.isspace() for c in host):
        raise HTTPException(status_code=422, detail=f"invalid host {raw!r}")
    return host


# ------------------------------------------------------------------ workspaces
def _require_workspace(workspace_id: str) -> dict:
    ws = _m().state.repo.get_workspace(workspace_id)
    if ws is None:
        raise HTTPException(status_code=404, detail="workspace not found")
    return ws


@router.post("/workspaces", response_model=WorkspaceOut, status_code=201)
async def create_workspace(payload: WorkspaceIn, request: Request) -> WorkspaceOut:
    m = _m()
    ws = m.state.repo.create_workspace(uuid.uuid4().hex, payload.name.strip())
    m.state.audit.record(
        "workspace.created", workspace_id=ws["id"], name=ws["name"],
        actor=m._caller(request)["id"],
    )
    return WorkspaceOut(**ws)


@router.get("/workspaces", response_model=list[WorkspaceOut])
async def list_workspaces(request: Request) -> list[WorkspaceOut]:
    m = _m()
    caller = m._caller(request)
    mine = None if m._is_admin(caller) else m._caller_workspaces(caller)
    return [
        WorkspaceOut(**w)
        for w in m.state.repo.list_workspaces()
        if mine is None or w["id"] in mine
    ]


@router.get("/workspaces/{workspace_id}", response_model=WorkspaceOut)
async def get_workspace(workspace_id: str, request: Request) -> WorkspaceOut:
    m = _m()
    caller = m._caller(request)
    ws = m.state.repo.get_workspace(workspace_id)
    if ws is None or not (
        m._is_admin(caller) or workspace_id in m._caller_workspaces(caller)
    ):
        raise HTTPException(status_code=404, detail="workspace not found")
    return WorkspaceOut(**ws)


@router.patch("/workspaces/{workspace_id}", response_model=WorkspaceOut)
async def update_workspace(
    workspace_id: str, payload: WorkspacePatchIn, request: Request
) -> WorkspaceOut:
    m = _m()
    _require_workspace(workspace_id)
    m.state.repo.update_workspace(workspace_id, payload.name.strip())
    m.state.audit.record(
        "workspace.updated", workspace_id=workspace_id, name=payload.name.strip(),
        actor=m._caller(request)["id"],
    )
    return WorkspaceOut(**_require_workspace(workspace_id))


@router.delete("/workspaces/{workspace_id}", status_code=204)
async def delete_workspace(workspace_id: str, request: Request) -> Response:
    m = _m()
    if not m.state.repo.delete_workspace(workspace_id):
        raise HTTPException(status_code=404, detail="workspace not found")
    m.state.audit.record(
        "workspace.deleted", workspace_id=workspace_id, actor=m._caller(request)["id"]
    )
    return Response(status_code=204)


@router.get("/workspaces/{workspace_id}/members", response_model=list[WorkspaceMemberOut])
async def list_members(workspace_id: str, request: Request) -> list[WorkspaceMemberOut]:
    m = _m()
    caller = m._caller(request)
    if not (m._is_admin(caller) or workspace_id in m._caller_workspaces(caller)):
        raise HTTPException(status_code=404, detail="workspace not found")
    _require_workspace(workspace_id)
    return [WorkspaceMemberOut(**r) for r in m.state.repo.list_workspace_members(workspace_id)]


@router.put(
    "/workspaces/{workspace_id}/members/{user_id}", response_model=WorkspaceMemberOut
)
async def set_member(
    workspace_id: str, user_id: str, payload: WorkspaceMemberIn, request: Request
) -> WorkspaceMemberOut:
    """Add a member (a user id, or an API token id for automation) or change role."""
    m = _m()
    _require_workspace(workspace_id)
    try:
        m.state.repo.set_workspace_member(workspace_id, user_id, payload.role)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    m.state.audit.record(
        "workspace.member_set", workspace_id=workspace_id, user_id=user_id,
        role=payload.role, actor=m._caller(request)["id"],
    )
    return WorkspaceMemberOut(workspace_id=workspace_id, user_id=user_id, role=payload.role)


@router.delete("/workspaces/{workspace_id}/members/{user_id}", status_code=204)
async def remove_member(workspace_id: str, user_id: str, request: Request) -> Response:
    m = _m()
    if not m.state.repo.remove_workspace_member(workspace_id, user_id):
        raise HTTPException(status_code=404, detail="membership not found")
    m.state.audit.record(
        "workspace.member_removed", workspace_id=workspace_id, user_id=user_id,
        actor=m._caller(request)["id"],
    )
    return Response(status_code=204)


# ---------------------------------------------------------------------- assets
def _asset_visible(caller: dict, asset: dict) -> bool:
    m = _m()
    ws = asset.get("workspace_id")
    return ws is None or m._is_admin(caller) or ws in m._caller_workspaces(caller)


def _require_asset(request: Request, asset_id: str) -> dict:
    m = _m()
    asset = m.state.repo.get_asset(asset_id)
    if asset is None or not _asset_visible(m._caller(request), asset):
        raise HTTPException(status_code=404, detail="asset not found")
    return asset


@router.post("/assets", response_model=AssetOut, status_code=201)
async def create_asset(payload: AssetIn, request: Request) -> AssetOut:
    m = _m()
    caller = m._caller(request)
    workspace_id = m._resolve_workspace(caller, payload.workspace_id)
    try:
        asset = m.state.repo.create_asset(
            uuid.uuid4().hex,
            _clean_host(payload.host),
            workspace_id=workspace_id,
            environment=payload.environment,
            owner=payload.owner,
            criticality=payload.criticality,
            tags=payload.tags,
        )
    except ValueError as exc:
        # Duplicate host in the workspace → conflict; a bad enum is caught by pydantic.
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    m.state.audit.record(
        "asset.created", target=asset["host"], asset_id=asset["id"], actor=caller["id"]
    )
    return AssetOut(**asset)


@router.get("/assets", response_model=list[AssetOut])
async def list_assets(request: Request, workspace_id: str | None = None) -> list[AssetOut]:
    m = _m()
    caller = m._caller(request)
    return [
        AssetOut(**a)
        for a in m.state.repo.list_assets(workspace_id)
        if _asset_visible(caller, a)
    ]


@router.get("/assets/{asset_id}", response_model=AssetOut)
async def get_asset(asset_id: str, request: Request) -> AssetOut:
    return AssetOut(**_require_asset(request, asset_id))


@router.patch("/assets/{asset_id}", response_model=AssetOut)
async def update_asset(asset_id: str, payload: AssetPatchIn, request: Request) -> AssetOut:
    m = _m()
    caller = m._caller(request)
    _require_asset(request, asset_id)
    fields = payload.model_dump(exclude_unset=True)
    if "host" in fields:
        if fields["host"] is None:
            raise HTTPException(status_code=422, detail="host cannot be null")
        fields["host"] = _clean_host(fields["host"])
    if "workspace_id" in fields:
        fields["workspace_id"] = m._resolve_workspace(caller, fields["workspace_id"])
    for key in ("environment", "criticality", "owner", "tags"):
        if key in fields and fields[key] is None:
            fields.pop(key)
    try:
        m.state.repo.update_asset(asset_id, **fields)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 — unique (workspace, host) violated
        raise HTTPException(
            status_code=409, detail="an asset with that host already exists in the workspace"
        ) from exc
    m.state.audit.record(
        "asset.updated", asset_id=asset_id, fields=sorted(fields), actor=caller["id"]
    )
    return AssetOut(**_require_asset(request, asset_id))


@router.delete("/assets/{asset_id}", status_code=204)
async def delete_asset(asset_id: str, request: Request) -> Response:
    m = _m()
    asset = _require_asset(request, asset_id)
    m.state.repo.delete_asset(asset_id)
    m.state.audit.record(
        "asset.deleted", target=asset["host"], asset_id=asset_id,
        actor=m._caller(request)["id"],
    )
    return Response(status_code=204)


@router.get("/assets/{asset_id}/scans", response_model=list[ScanOut])
async def asset_scans(asset_id: str, request: Request) -> list[ScanOut]:
    """Scan history for an asset (newest first), limited to scans the caller sees."""
    m = _m()
    _require_asset(request, asset_id)
    caller = m._caller(request)
    records = [
        r
        for r in m.state.load_scans()
        if r.asset_id == asset_id and m._visible(caller, r.owner, r.workspace_id)
    ]
    records.sort(key=lambda r: r.created_at or r.started_at or 0, reverse=True)  # type: ignore[arg-type,return-value]
    return [m._scan_out(r) for r in records]
