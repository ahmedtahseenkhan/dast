"""SCIM 2.0 provisioning (RFC 7643 / RFC 7644 subset) for identity providers.

Authentication: a SCIM token (``POST /auth/scim/token``) — enforced by the auth
middleware, which accepts nothing else under ``/scim/v2`` and refuses SCIM tokens
everywhere else.

Mapping:

* **User** -> a NovaScan account with ``auth_source="scim"`` and no password (the
  person signs in with SSO). ``active: false`` disables the account and revokes its
  sessions; ``roles[].value`` sets the platform role (default
  ``DAST_SCIM_DEFAULT_ROLE``). Break-glass accounts are invisible to SCIM, so an IdP
  can never disable the way back in.
* **Group** -> a workspace (``displayName`` = workspace name); ``members`` are
  workspace members, added with ``DAST_SCIM_DEFAULT_ROLE``.

Supported: ``GET /Users?filter=userName eq "x"`` (also ``externalId``,
``emails.value``), ``startIndex``/``count`` paging, PATCH ``add``/``replace``/
``remove`` on active, userName, externalId, name, displayName, emails, roles, and
group displayName/members. Errors use the SCIM error schema.
"""

from __future__ import annotations

import re
import uuid

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from . import auth_identity as ident

router = APIRouter(prefix="/scim/v2")

SCIM_JSON = "application/scim+json"
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
MAX_COUNT = 200


class ScimError(Exception):
    def __init__(self, status: int, detail: str, scim_type: str | None = None) -> None:
        super().__init__(detail)
        self.status, self.detail, self.scim_type = status, detail, scim_type


async def scim_error_handler(_: Request, exc: ScimError) -> JSONResponse:
    body = {"schemas": [ERROR_SCHEMA], "status": str(exc.status), "detail": exc.detail}
    if exc.scim_type:
        body["scimType"] = exc.scim_type
    return JSONResponse(status_code=exc.status, content=body, media_type=SCIM_JSON)


def _m():  # type: ignore[no-untyped-def]
    from . import main

    return main


def _json(body: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status, content=body, media_type=SCIM_JSON)


def _actor(request: Request) -> str:
    token = getattr(request.state, "token", None) or {}
    return f"scim:{token.get('id', '')}"


async def _body(request: Request) -> dict:
    try:
        data = await request.json()
    except ValueError as exc:
        raise ScimError(400, "request body is not valid JSON", "invalidSyntax") from exc
    if not isinstance(data, dict):
        raise ScimError(400, "request body must be a JSON object", "invalidSyntax")
    return data


def _base(request: Request) -> str:
    return str(request.base_url).rstrip("/") + "/scim/v2"


def _bool(value: object) -> bool:
    if isinstance(value, str):  # Azure AD sends "False"
        return value.strip().lower() == "true"
    return bool(value)


# ------------------------------------------------------------------ discovery
@router.get("/ServiceProviderConfig")
async def service_provider_config() -> JSONResponse:
    return _json({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": MAX_COUNT},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [{
            "type": "oauthbearertoken", "name": "Bearer token",
            "description": "A NovaScan SCIM token from POST /auth/scim/token",
        }],
    })


@router.get("/ResourceTypes")
async def resource_types() -> JSONResponse:
    types = [
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User",
         "name": "User", "endpoint": "/Users", "schema": USER_SCHEMA},
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "Group",
         "name": "Group", "endpoint": "/Groups", "schema": GROUP_SCHEMA},
    ]
    return _json({"schemas": [LIST_SCHEMA], "totalResults": 2, "startIndex": 1,
                  "itemsPerPage": 2, "Resources": types})


def _attr(name: str, type_: str = "string", multi: bool = False, **extra: object) -> dict:
    return {"name": name, "type": type_, "multiValued": multi, "required": False,
            "mutability": "readWrite", "returned": "default", **extra}


@router.get("/Schemas")
async def schemas() -> JSONResponse:
    resources = [
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"], "id": USER_SCHEMA,
         "name": "User", "attributes": [
             _attr("userName", uniqueness="server", required=True), _attr("externalId"),
             _attr("name", "complex"), _attr("displayName"), _attr("active", "boolean"),
             _attr("emails", "complex", True), _attr("roles", "complex", True),
             _attr("groups", "complex", True, mutability="readOnly"),
         ]},
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"], "id": GROUP_SCHEMA,
         "name": "Group", "attributes": [
             _attr("displayName", required=True), _attr("members", "complex", True),
         ]},
    ]
    return _json({"schemas": [LIST_SCHEMA], "totalResults": len(resources), "startIndex": 1,
                  "itemsPerPage": len(resources), "Resources": resources})


# ------------------------------------------------------------------- helpers
_FILTER = re.compile(r'^\s*([A-Za-z][\w.]*)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$', re.IGNORECASE)


def _parse_filter(raw: str | None, allowed: dict[str, str]) -> tuple[str, str] | None:
    if not raw:
        return None
    match = _FILTER.match(raw)
    if match is None or match.group(1).lower() not in allowed:
        raise ScimError(400, "only 'attribute eq \"value\"' filters on "
                             f"{sorted(set(allowed.values()))} are supported", "invalidFilter")
    return allowed[match.group(1).lower()], match.group(2).replace('\\"', '"')


def _page(request: Request, items: list[dict]) -> JSONResponse:
    try:
        start = max(1, int(request.query_params.get("startIndex", "1")))
        count = min(MAX_COUNT, max(0, int(request.query_params.get("count", str(MAX_COUNT)))))
    except ValueError as exc:
        raise ScimError(400, "startIndex and count must be integers", "invalidValue") from exc
    window = items[start - 1:start - 1 + count]
    return _json({"schemas": [LIST_SCHEMA], "totalResults": len(items), "startIndex": start,
                  "itemsPerPage": len(window), "Resources": window})


def _visible_users() -> list[dict]:
    return [u for u in _m().state.repo.list_users() if not u["break_glass"]]


def _require_user(user_id: str) -> dict:
    user = _m().state.repo.get_user(user_id)
    if user is None or user["break_glass"]:
        raise ScimError(404, f"User {user_id} not found")
    return user


def _user_resource(request: Request, user: dict) -> dict:
    repo = _m().state.repo
    profile = user.get("profile") or {}
    groups = []
    for membership in repo.workspaces_for_user(user["id"]):
        ws = repo.get_workspace(membership["workspace_id"])
        if ws is not None:
            groups.append({"value": ws["id"], "display": ws["name"],
                           "$ref": f"{_base(request)}/Groups/{ws['id']}"})
    created = user["created_at"].isoformat() if user["created_at"] else None
    resource = {
        "schemas": [USER_SCHEMA],
        "id": user["id"],
        "userName": user["username"],
        "active": not user["disabled"],
        "roles": [{"value": user["role"], "primary": True}],
        "groups": groups,
        "meta": {"resourceType": "User", "created": created, "lastModified": created,
                 "location": f"{_base(request)}/Users/{user['id']}"},
    }
    if user["external_id"] and user["auth_source"] == "scim":
        resource["externalId"] = user["external_id"]
    if profile.get("name"):
        resource["name"] = profile["name"]
    if profile.get("displayName"):
        resource["displayName"] = profile["displayName"]
    if user["email"]:
        resource["emails"] = [{"value": user["email"], "primary": True, "type": "work"}]
    return resource


def _primary_email(emails: object) -> str | None:
    if not isinstance(emails, list) or not emails:
        return None
    chosen = next((e for e in emails if isinstance(e, dict) and e.get("primary")), emails[0])
    value = chosen.get("value") if isinstance(chosen, dict) else None
    return str(value).strip().lower() if value else None


def _role_from(roles: object) -> str:
    values = [str(r.get("value", "")).lower() if isinstance(r, dict) else str(r).lower()
              for r in (roles if isinstance(roles, list) else [])]
    invalid = [v for v in values if v not in ident.ROLES]
    if invalid:
        raise ScimError(400, f"invalid role(s) {invalid}; expected viewer|operator|admin",
                        "invalidValue")
    return ident.highest_role(values) or ident.scim_default_role()


def _apply_active(request: Request, user: dict, active: bool) -> None:
    m = _m()
    m.state.repo.update_user(user["id"], disabled=not active)
    if not active and not user["disabled"]:
        m.state.revoke_user_sessions(user["id"], actor=_actor(request),
                                     reason="scim_deactivated")


def _set_username(user: dict, username: object) -> None:
    name = str(username or "").strip().lower()
    if not name:
        raise ScimError(400, "userName is required", "invalidValue")
    other = _m().state.repo.get_user_by_username(name)
    if other is not None and other["id"] != user["id"]:
        raise ScimError(409, f"userName {name!r} is already taken", "uniqueness")
    _m().state.repo.update_user(user["id"], username=name)


# --------------------------------------------------------------------- Users
@router.get("/Users")
async def list_users(request: Request) -> JSONResponse:
    flt = _parse_filter(request.query_params.get("filter"), {
        "username": "userName", "externalid": "externalId", "emails.value": "emails.value",
        "emails": "emails.value",
    })
    users = _visible_users()
    if flt is not None:
        attr, value = flt
        if attr == "userName":
            users = [u for u in users if u["username"] == value.strip().lower()]
        elif attr == "externalId":
            users = [u for u in users if u["external_id"] == value]
        else:
            users = [u for u in users if (u["email"] or "") == value.strip().lower()]
    return _page(request, [_user_resource(request, u) for u in users])


@router.get("/Users/{user_id}")
async def get_user(user_id: str, request: Request) -> JSONResponse:
    return _json(_user_resource(request, _require_user(user_id)))


@router.post("/Users")
async def create_user(request: Request) -> JSONResponse:
    m = _m()
    body = await _body(request)
    username = str(body.get("userName") or "").strip().lower()
    if not username:
        raise ScimError(400, "userName is required", "invalidValue")
    if m.state.repo.get_user_by_username(username) is not None:
        raise ScimError(409, f"userName {username!r} already exists", "uniqueness")
    profile = {k: body[k] for k in ("name", "displayName") if body.get(k)}
    user_id = m.state.create_user(
        username, "", role=_role_from(body.get("roles")), auth_source="scim",
        email=_primary_email(body.get("emails")),
        external_id=str(body["externalId"]) if body.get("externalId") else None,
        profile=profile or None, disabled=not _bool(body.get("active", True)),
    )
    user = m.state.repo.get_user(user_id)
    m.state.audit.record("scim.user_created", actor=_actor(request), user_id=user_id,
                         username=username, role=user["role"], active=not user["disabled"])
    return _json(_user_resource(request, user), 201)


@router.put("/Users/{user_id}")
async def replace_user(user_id: str, request: Request) -> JSONResponse:
    m = _m()
    user = _require_user(user_id)
    body = await _body(request)
    _set_username(user, body.get("userName"))
    profile = {k: body[k] for k in ("name", "displayName") if body.get(k)}
    m.state.repo.update_user(
        user_id, email=_primary_email(body.get("emails")), profile=profile or None,
        role=_role_from(body.get("roles")),
        external_id=str(body["externalId"]) if body.get("externalId") else None,
    )
    _apply_active(request, user, _bool(body.get("active", True)))
    m.state.audit.record("scim.user_updated", actor=_actor(request), user_id=user_id,
                         operation="replace")
    return _json(_user_resource(request, _require_user(user_id)))


_EMAIL_PATH = re.compile(r"^emails(\[.*\])?(\.value)?$", re.IGNORECASE)


def _patch_user_attr(request: Request, user: dict, op: str, path: str, value: object) -> str:
    """Apply one PATCH operation to one attribute; returns the attribute touched."""
    repo = _m().state.repo
    lower = path.lower()
    remove = op == "remove"
    if lower == "active":
        _apply_active(request, user, False if remove else _bool(value))
        user["disabled"] = remove or not _bool(value)
        return "active"
    if lower == "username":
        if remove:
            raise ScimError(400, "userName cannot be removed", "mutability")
        _set_username(user, value)
        return "userName"
    if lower == "externalid":
        repo.update_user(user["id"], external_id=None if remove else str(value))
        return "externalId"
    if lower == "displayname" or lower == "name" or lower.startswith("name."):
        profile = dict(user.get("profile") or {})
        if lower == "displayname":
            if remove:
                profile.pop("displayName", None)
            else:
                profile["displayName"] = value
        elif lower == "name":
            if remove:
                profile.pop("name", None)
            else:
                profile["name"] = value if isinstance(value, dict) else {"formatted": value}
        else:
            name = dict(profile.get("name") or {})
            sub = path.split(".", 1)[1]
            if remove:
                name.pop(sub, None)
            else:
                name[sub] = value
            profile["name"] = name
        user["profile"] = profile
        repo.update_user(user["id"], profile=profile or None)
        return "name"
    if _EMAIL_PATH.match(path):
        if remove:
            email = None
        elif isinstance(value, list):
            email = _primary_email(value)
        elif isinstance(value, dict):
            email = _primary_email([value])
        else:
            email = str(value).strip().lower() or None
        repo.update_user(user["id"], email=email)
        return "emails"
    if lower == "roles" or lower.startswith("roles"):
        role = ident.scim_default_role() if remove else _role_from(
            value if isinstance(value, list) else [value]
        )
        repo.update_user(user["id"], role=role)
        return "roles"
    raise ScimError(400, f"unsupported attribute path {path!r}", "invalidPath")


def _operations(body: dict) -> list[dict]:
    ops = body.get("Operations")
    if not isinstance(ops, list) or not ops:
        raise ScimError(400, "PatchOp requires Operations", "invalidSyntax")
    for operation in ops:
        if not isinstance(operation, dict) or str(operation.get("op", "")).lower() not in (
            "add", "replace", "remove"
        ):
            raise ScimError(400, "op must be add, replace or remove", "invalidSyntax")
    return ops


@router.patch("/Users/{user_id}")
async def patch_user(user_id: str, request: Request) -> JSONResponse:
    m = _m()
    user = _require_user(user_id)
    touched: list[str] = []
    for operation in _operations(await _body(request)):
        op = str(operation["op"]).lower()
        path, value = operation.get("path"), operation.get("value")
        if path:
            touched.append(_patch_user_attr(request, user, op, str(path), value))
        elif op != "remove" and isinstance(value, dict):
            for key, val in value.items():
                touched.append(_patch_user_attr(request, user, op, key, val))
        else:
            raise ScimError(400, "operation needs a path or an object value", "noTarget")
        user = _require_user(user_id)
    m.state.audit.record("scim.user_updated", actor=_actor(request), user_id=user_id,
                         operation="patch", fields=sorted(set(touched)))
    return _json(_user_resource(request, user))


@router.delete("/Users/{user_id}", status_code=204)
async def delete_user(user_id: str, request: Request) -> Response:
    m = _m()
    user = _require_user(user_id)
    m.state.delete_user(user_id, actor=_actor(request))
    m.state.audit.record("scim.user_deleted", actor=_actor(request), user_id=user_id,
                         username=user["username"])
    return Response(status_code=204)


# -------------------------------------------------------------------- Groups
def _require_group(group_id: str) -> dict:
    ws = _m().state.repo.get_workspace(group_id)
    if ws is None:
        raise ScimError(404, f"Group {group_id} not found")
    return ws


def _group_resource(request: Request, ws: dict) -> dict:
    repo = _m().state.repo
    members = []
    for membership in repo.list_workspace_members(ws["id"]):
        user = repo.get_user(membership["user_id"])
        if user is not None and not user["break_glass"]:
            members.append({"value": user["id"], "display": user["username"],
                            "$ref": f"{_base(request)}/Users/{user['id']}"})
    created = ws["created_at"].isoformat() if ws["created_at"] else None
    return {
        "schemas": [GROUP_SCHEMA], "id": ws["id"], "displayName": ws["name"],
        "members": members,
        "meta": {"resourceType": "Group", "created": created, "lastModified": created,
                 "location": f"{_base(request)}/Groups/{ws['id']}"},
    }


def _member_ids(value: object) -> list[str]:
    items = value if isinstance(value, list) else [value]
    ids = []
    for item in items:
        member_id = item.get("value") if isinstance(item, dict) else item
        if not member_id:
            raise ScimError(400, "member value is required", "invalidValue")
        ids.append(str(member_id))
    return ids


def _add_members(request: Request, ws_id: str, ids: list[str]) -> None:
    repo = _m().state.repo
    existing = {m["user_id"] for m in repo.list_workspace_members(ws_id)}
    for member_id in ids:
        _require_member(member_id)
        if member_id not in existing:
            repo.set_workspace_member(ws_id, member_id, ident.scim_default_role())
            _m().state.audit.record("workspace.member_set", workspace_id=ws_id,
                                    user_id=member_id, role=ident.scim_default_role(),
                                    actor=_actor(request))


def _require_member(member_id: str) -> None:
    user = _m().state.repo.get_user(member_id)
    if user is None or user["break_glass"]:
        raise ScimError(400, f"unknown member {member_id!r}", "invalidValue")


def _remove_members(request: Request, ws_id: str, ids: list[str]) -> None:
    for member_id in ids:
        if _m().state.repo.remove_workspace_member(ws_id, member_id):
            _m().state.audit.record("workspace.member_removed", workspace_id=ws_id,
                                    user_id=member_id, actor=_actor(request))


@router.get("/Groups")
async def list_groups(request: Request) -> JSONResponse:
    flt = _parse_filter(request.query_params.get("filter"), {"displayname": "displayName"})
    groups = _m().state.repo.list_workspaces()
    if flt is not None:
        groups = [g for g in groups if g["name"] == flt[1]]
    return _page(request, [_group_resource(request, g) for g in groups])


@router.get("/Groups/{group_id}")
async def get_group(group_id: str, request: Request) -> JSONResponse:
    return _json(_group_resource(request, _require_group(group_id)))


@router.post("/Groups")
async def create_group(request: Request) -> JSONResponse:
    m = _m()
    body = await _body(request)
    name = str(body.get("displayName") or "").strip()
    if not name:
        raise ScimError(400, "displayName is required", "invalidValue")
    if any(w["name"] == name for w in m.state.repo.list_workspaces()):
        raise ScimError(409, f"a group named {name!r} already exists", "uniqueness")
    ids = _member_ids(body["members"]) if body.get("members") else []
    for member_id in ids:
        _require_member(member_id)
    ws = m.state.repo.create_workspace(uuid.uuid4().hex, name)
    m.state.audit.record("scim.group_created", actor=_actor(request), workspace_id=ws["id"],
                         name=name)
    _add_members(request, ws["id"], ids)
    return _json(_group_resource(request, ws), 201)


@router.patch("/Groups/{group_id}")
async def patch_group(group_id: str, request: Request) -> JSONResponse:
    m = _m()
    ws = _require_group(group_id)
    for operation in _operations(await _body(request)):
        op = str(operation["op"]).lower()
        path = str(operation.get("path") or "")
        value = operation.get("value")
        lower = path.lower()
        if not path and isinstance(value, dict) and op != "remove":
            if "displayName" in value:
                m.state.repo.update_workspace(group_id, str(value["displayName"]).strip())
            if "members" in value:
                ids = _member_ids(value["members"])
                if op == "replace":
                    current = [x["user_id"] for x in m.state.repo.list_workspace_members(
                        group_id)]
                    _remove_members(request, group_id, [i for i in current if i not in ids])
                _add_members(request, group_id, ids)
        elif lower == "displayname" and op != "remove":
            m.state.repo.update_workspace(group_id, str(value).strip())
        elif lower == "members":
            ids = _member_ids(value) if value is not None else []
            if op == "add":
                _add_members(request, group_id, ids)
            elif op == "replace":
                current = [x["user_id"] for x in m.state.repo.list_workspace_members(group_id)]
                _remove_members(request, group_id, [i for i in current if i not in ids])
                _add_members(request, group_id, ids)
            else:
                targets = ids or [x["user_id"] for x in
                                  m.state.repo.list_workspace_members(group_id)]
                _remove_members(request, group_id, targets)
        elif lower.startswith("members[") and op == "remove":
            match = re.match(r'^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$', path, re.IGNORECASE)
            if match is None:
                raise ScimError(400, f"unsupported path {path!r}", "invalidPath")
            _remove_members(request, group_id, [match.group(1)])
        else:
            raise ScimError(400, f"unsupported operation {op} on {path!r}", "invalidPath")
    m.state.audit.record("scim.group_updated", actor=_actor(request), workspace_id=group_id)
    return _json(_group_resource(request, _require_group(ws["id"])))


@router.delete("/Groups/{group_id}", status_code=204)
async def delete_group(group_id: str, request: Request) -> Response:
    m = _m()
    _require_group(group_id)
    m.state.repo.delete_workspace(group_id)
    m.state.audit.record("scim.group_deleted", actor=_actor(request), workspace_id=group_id)
    return Response(status_code=204)
