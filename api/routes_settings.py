"""Organisation settings edited from the dashboard: report branding, and whether
scans look up the target domain's other hosts in public certificate logs.

Roles (``_required_role``): ``GET /settings/*`` is any signed-in user (the report
preview shows the branding); ``PUT`` is admin.

Precedence per field: a non-empty stored value, else the ``DAST_REPORT_*``
environment variable, else empty. ``source`` in the response says which one won, so
the dashboard can show "set by the deployment" next to an env-provided value.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from . import library_cdn_setting, related_hosts
from .schemas import (
    BrandingIn,
    BrandingOut,
    LibraryCdnSettingIn,
    LibraryCdnSettingOut,
    RelatedHostsSettingIn,
    RelatedHostsSettingOut,
)

router = APIRouter()

BRANDING_KEY = "branding"
BRANDING_FIELDS = ("org_name", "logo_url", "report_title", "prepared_for")
_ENV = {
    "org_name": "DAST_REPORT_ORG_NAME",
    "logo_url": "DAST_REPORT_LOGO_URL",
    "report_title": "DAST_REPORT_TITLE",
    "prepared_for": "DAST_REPORT_PREPARED_FOR",
}
_MAX_LEN = {"org_name": 200, "report_title": 200, "prepared_for": 200}
MAX_LOGO_BYTES = 200 * 1024
_MAX_LOGO_URL = 2048
_DATA_URI = re.compile(
    r"^data:image/(png|jpeg|svg\+xml);base64,([A-Za-z0-9+/=\s]+)$", re.IGNORECASE
)


def _m():  # type: ignore[no-untyped-def]
    from . import main

    return main


def _stored(st: Any) -> dict:
    try:
        row = st.repo.get_setting(BRANDING_KEY)
    except Exception:  # noqa: BLE001 — no settings table yet: env-only branding
        return {}
    return dict((row or {}).get("value") or {})


def effective_branding(st: Any) -> dict[str, Any]:
    """``{org_name, logo_url, report_title, prepared_for, source: {field: ...}}``."""
    stored = _stored(st)
    out: dict[str, Any] = {}
    source: dict[str, str] = {}
    for field in BRANDING_FIELDS:
        value = str(stored.get(field) or "").strip()
        if value:
            out[field], source[field] = value, "settings"
            continue
        env = os.environ.get(_ENV[field], "").strip()
        if env:
            out[field], source[field] = env, "env"
        else:
            out[field], source[field] = "", "default"
    out["source"] = source
    return out


def _validate_logo(value: str) -> str:
    if not value:
        return ""
    if value.lower().startswith("https://"):
        if len(value) > _MAX_LOGO_URL or any(c.isspace() for c in value):
            raise HTTPException(
                status_code=422,
                detail=f"logo_url must be a single https:// URL of at most {_MAX_LOGO_URL} "
                "characters",
            )
        return value
    match = _DATA_URI.match(value)
    if match is None:
        raise HTTPException(
            status_code=422,
            detail="logo_url must be an https:// URL or a data:image/png, image/jpeg or "
            "image/svg+xml base64 URI",
        )
    if len(value) > MAX_LOGO_BYTES:
        raise HTTPException(status_code=422, detail="logo data URI must be under 200 KB")
    try:
        base64.b64decode("".join(match.group(2).split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=422, detail="logo data URI is not valid base64") from exc
    return value


def _clean(payload: BrandingIn) -> dict[str, str]:
    out: dict[str, str] = {}
    for field in ("org_name", "report_title", "prepared_for"):
        value = " ".join(str(getattr(payload, field) or "").split())
        if len(value) > _MAX_LEN[field]:
            raise HTTPException(
                status_code=422,
                detail=f"{field} must be at most {_MAX_LEN[field]} characters",
            )
        out[field] = value
    out["logo_url"] = _validate_logo(str(payload.logo_url or "").strip())
    return out


@router.get("/settings/branding", response_model=BrandingOut)
async def get_branding() -> BrandingOut:
    return BrandingOut(**effective_branding(_m().state))


@router.put("/settings/branding", response_model=BrandingOut)
async def put_branding(payload: BrandingIn, request: Request) -> BrandingOut:
    m = _m()
    value = _clean(payload)
    actor = m._caller(request)["id"]
    m.state.repo.set_setting(BRANDING_KEY, value, updated_by=actor)
    m.state.audit.record(
        "settings.branding_updated", actor=actor,
        fields=sorted(k for k, v in value.items() if v),
    )
    return BrandingOut(**effective_branding(m.state))


def _related_hosts_out(st: Any) -> RelatedHostsSettingOut:
    setting = related_hosts.lookup_setting(st)
    return RelatedHostsSettingOut(lookup_enabled=setting["enabled"], source=setting["source"])


@router.get("/settings/related-hosts", response_model=RelatedHostsSettingOut)
async def get_related_hosts_setting() -> RelatedHostsSettingOut:
    return _related_hosts_out(_m().state)


@router.put("/settings/related-hosts", response_model=RelatedHostsSettingOut)
async def put_related_hosts_setting(
    payload: RelatedHostsSettingIn, request: Request
) -> RelatedHostsSettingOut:
    m = _m()
    actor = m._caller(request)["id"]
    m.state.repo.set_setting(related_hosts.SETTING_KEY,
                             {"lookup_enabled": payload.lookup_enabled}, updated_by=actor)
    # Audited: switching it on starts sending client domains to third-party logs.
    m.state.audit.record("settings.related_hosts_updated", actor=actor,
                         lookup_enabled=payload.lookup_enabled)
    return _related_hosts_out(m.state)


@router.get("/settings/browser-library-cdns", response_model=LibraryCdnSettingOut)
async def get_library_cdn_setting() -> LibraryCdnSettingOut:
    return LibraryCdnSettingOut(**library_cdn_setting.effective(_m().state))


@router.put("/settings/browser-library-cdns", response_model=LibraryCdnSettingOut)
async def put_library_cdn_setting(
    payload: LibraryCdnSettingIn, request: Request
) -> LibraryCdnSettingOut:
    m = _m()
    actor = m._caller(request)["id"]
    m.state.repo.set_setting(library_cdn_setting.SETTING_KEY,
                             {"enabled": payload.enabled}, updated_by=actor)
    # Audited: it decides whether scans contact hosts outside the target's scope.
    m.state.audit.record("settings.browser_library_cdns_updated", actor=actor,
                         enabled=payload.enabled)
    return LibraryCdnSettingOut(**library_cdn_setting.effective(m.state))
