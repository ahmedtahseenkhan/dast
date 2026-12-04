"""The check catalog and scan policies.

  GET    /checks                 every check a scan can run, with its metadata
  GET    /policies               built-in policies, then custom ones
  GET    /policies/{id}          one policy, with what uses it
  POST   /policies               save a custom policy (from ticks, or cloned)
  PATCH  /policies/{id}          edit a custom policy
  DELETE /policies/{id}          delete one nothing uses

Built-in policies are computed from the catalog and cannot be edited or deleted:
clone one instead. Policies are organisation-wide, like the built-ins beside them:
any operator may create and edit them (writes are operator by default), every
change is audit-logged, and a policy a saved target or schedule still runs cannot be
deleted. See api/policies.py.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from detection.catalog import entries

from . import policies as scan_policies
from .schemas import CheckOut, PolicyIn, PolicyOut, PolicyPatchIn, PolicyUsageOut

router = APIRouter()


def _m():  # type: ignore[no-untyped-def]
    # api.main owns `state` (tests swap it per test), so look it up per request.
    from . import main

    return main


def _out(policy: scan_policies.Policy, *, usage: bool = False) -> PolicyOut:
    used_by = None
    if usage and not policy.builtin:
        used_by = PolicyUsageOut(**_m().state.repo.policy_usage(policy.id))
    return PolicyOut(**policy.to_dict(), used_by=used_by)


def require_policy(policy_id: str | None) -> scan_policies.Policy:
    """The policy a scan, target or schedule names, or a 422 that says which ids
    exist. Shared by every route that accepts ``profile``."""
    policy = _m().state.resolve_policy(policy_id)
    if policy is None:
        raise HTTPException(
            status_code=422,
            detail=f"unknown scan policy {policy_id!r}; GET /policies lists them",
        )
    return policy


def _custom(policy_id: str) -> scan_policies.Policy:
    policy = _m().state.resolve_policy(policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="scan policy not found")
    if policy.builtin:
        raise HTTPException(
            status_code=409,
            detail="built-in policies cannot be changed; clone it into a custom policy",
        )
    return policy


def _checked(checks: list[str]) -> list[str]:
    unknown = scan_policies.unknown_checks(checks)
    if unknown:
        raise HTTPException(
            status_code=422, detail=f"unknown check id(s): {', '.join(unknown)}"
        )
    return checks


def _name_free(name: str, except_id: str | None = None) -> str:
    if _m().state._policy_name_taken(name, except_id):
        raise HTTPException(status_code=409, detail=f"a policy named {name.strip()!r} exists")
    return name


@router.get("/checks", response_model=list[CheckOut])
async def list_checks() -> list[CheckOut]:
    """Every check a scan can run, in the order a scan runs them."""
    return [CheckOut(**e.to_dict()) for e in entries()]


@router.get("/policies", response_model=list[PolicyOut])
async def list_policies() -> list[PolicyOut]:
    return [_out(p) for p in _m().state.list_policies()]


@router.get("/policies/{policy_id}", response_model=PolicyOut)
async def get_policy(policy_id: str) -> PolicyOut:
    policy = _m().state.resolve_policy(policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="scan policy not found")
    return _out(policy, usage=True)


@router.post("/policies", response_model=PolicyOut, status_code=201)
async def create_policy(payload: PolicyIn, request: Request) -> PolicyOut:
    caller = _m()._caller(request)
    base = require_policy(payload.base) if payload.base else None
    if payload.checks is None and base is None:
        raise HTTPException(status_code=422, detail="give the checks to enable, or a "
                                                    "base policy to clone")
    checks = _checked(payload.checks) if payload.checks is not None else sorted(base.enabled())
    attack = (payload.attack.stored() if payload.attack is not None
              else (base.attack.to_dict() if base is not None and base.attack else None))
    policy = _m().state.create_policy(
        name=_name_free(payload.name), description=payload.description, checks=checks,
        include_new=payload.include_new, base=base.id if base else None,
        actor=caller["id"], attack=attack,
    )
    return _out(policy, usage=True)


@router.patch("/policies/{policy_id}", response_model=PolicyOut)
async def update_policy(policy_id: str, payload: PolicyPatchIn, request: Request) -> PolicyOut:
    caller = _m()._caller(request)
    _custom(policy_id)
    policy = _m().state.update_policy(
        policy_id, actor=caller["id"],
        name=_name_free(payload.name, policy_id) if payload.name is not None else None,
        description=payload.description,
        checks=_checked(payload.checks) if payload.checks is not None else None,
        include_new=payload.include_new,
        attack=payload.attack.stored() if payload.attack is not None else None,
        set_attack="attack" in payload.model_fields_set,
    )
    if policy is None:
        raise HTTPException(status_code=404, detail="scan policy not found")
    return _out(policy, usage=True)


@router.delete("/policies/{policy_id}", status_code=204)
async def delete_policy(policy_id: str, request: Request) -> None:
    caller = _m()._caller(request)
    _custom(policy_id)
    usage = _m().state.repo.policy_usage(policy_id)
    if usage["targets"] or usage["schedules"]:
        names = [t["name"] for t in usage["targets"]]
        parts = []
        if names:
            parts.append(f"saved target(s) {', '.join(names[:5])}")
        if usage["schedules"]:
            parts.append(f"{len(usage['schedules'])} schedule(s)")
        raise HTTPException(
            status_code=409,
            detail=f"the policy is used by {' and '.join(parts)}; move them to another "
                   "policy first",
        )
    if not _m().state.delete_policy(policy_id, caller["id"]):
        raise HTTPException(status_code=404, detail="scan policy not found")
