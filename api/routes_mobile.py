"""Mobile application scanning (Android APK / iOS IPA static analysis).

``POST /mobile/scan`` (operator) accepts an uploaded ``.apk`` / ``.ipa``, runs the
static analyzer off the event loop, and persists the findings as a completed scan of
kind ``mobile`` (seed ``apk://<name>`` / ``ipa://<name>``) so they show up in the UI,
the issue list and the reports (with a MASVS section). The upload is size-capped
(``DAST_MOBILE_MAX_UPLOAD_MB``, default 200), written to a temp file that is always
deleted, and never trusted.

A mobile static analysis of an uploaded file needs the same ``authorized_by`` /
``confirm`` attestation as any scan. When the app exposes first-party backend
endpoints and the caller passes ``scan_backend=true``, a real DAST scan is
auto-launched from the app's discovered endpoints — and that scan goes through the
normal scope / authorization / egress / verification gates for each discovered host
(``DAST_REQUIRE_TARGET_VERIFICATION`` is respected).

``GET /mobile/scan/{id}`` (viewer) returns the mobile result view.

The package is uploaded as the raw request body (``application/octet-stream``); the
attestation and options ride in query parameters. This deliberately avoids a
``multipart/form-data`` dependency (python-multipart is not a runtime requirement)
while still streaming the body to disk under a hard size cap.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
from datetime import UTC, datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Query, Request

router = APIRouter()

_CHUNK = 1024 * 1024
# Only these basename characters survive; the package name is attacker-influenced and
# is used to build a path and the apk://ipa:// reference.
_SAFE_NAME = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._- "


def _m():  # type: ignore[no-untyped-def]
    from . import main

    return main


def _max_upload_bytes() -> int:
    try:
        mb = int(os.environ.get("DAST_MOBILE_MAX_UPLOAD_MB", "") or 200)
    except ValueError:
        mb = 200
    return max(1, mb) * 1024 * 1024


def _safe_basename(filename: str | None) -> str:
    """A safe basename for the uploaded package (used in a path and the apk:// ref)."""
    base = os.path.basename((filename or "").strip()) or "app"
    cleaned = "".join(c for c in base if c in _SAFE_NAME).strip() or "app"
    ext = os.path.splitext(cleaned)[1].lower()
    return cleaned if ext in {".apk", ".ipa"} else cleaned + ".apk"


async def _spool(request: Request, filename: str) -> tuple[str, str]:
    """Stream the raw request body to a temp file named ``filename``, enforcing the
    size cap. Returns (temp_dir, path); the caller always removes temp_dir.

    Raises 413 once the cap is exceeded (before Content-Length is trusted), so a huge
    upload can neither fill the disk nor be believed on its header alone."""
    cap = _max_upload_bytes()
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > cap:
        raise HTTPException(
            status_code=413,
            detail=f"upload exceeds DAST_MOBILE_MAX_UPLOAD_MB ({cap // (1024 * 1024)} MB)",
        )
    tmp_dir = tempfile.mkdtemp(prefix="dast-mobile-")
    path = os.path.join(tmp_dir, filename)
    written = 0
    try:
        with open(path, "wb") as fh:
            async for chunk in request.stream():
                written += len(chunk)
                if written > cap:
                    raise HTTPException(
                        status_code=413,
                        detail=f"upload exceeds DAST_MOBILE_MAX_UPLOAD_MB "
                        f"({cap // (1024 * 1024)} MB)",
                    )
                fh.write(chunk)
    except BaseException:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise
    if written == 0:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail="empty upload — send the package as the body")
    return tmp_dir, path


def _launch_backend_scan(
    m, result, caller: dict, authorized_by: str, override_verification: bool,
    workspace_id: str | None,
):  # type: ignore[no-untyped-def]
    """Scope + authorize every first-party host the app talks to, then create a DAST
    scan seeded from the app's discovered endpoints/inputs. Returns the scan record.

    Each host goes through the normal gate (``_scope_and_authorize``): egress policy,
    scope, authorization attestation and target verification — so the mobile bridge
    can never scan a host the operator has not attested to."""
    seeds = result.scan_seeds
    endpoints = list(seeds.endpoints)
    if not endpoints:
        return None
    # One representative URL per distinct host — authorize each before any traffic.
    by_host: dict[str, str] = {}
    for url in endpoints:
        host = (urlsplit(url).hostname or "").lower()
        if host:
            by_host.setdefault(host, url)
    for url in by_host.values():
        m._scope_and_authorize(
            url, authorized_by, True, "mobile-backend", caller, override_verification,
        )
    record = m.state.create_scan(
        endpoints[0],
        active=True,
        imported_endpoints=endpoints,
        imported_inputs=list(seeds.inputs),
        owner=caller["id"],
        workspace_id=workspace_id,
    )
    return record


def _mobile_view(record) -> dict:  # type: ignore[no-untyped-def]
    """The mobile result view assembled from a persisted mobile scan record."""
    m = _m()
    result = record.result or {}
    triage = m.state.triage_for([f.fingerprint for f in record.findings])
    return {
        "id": record.id,
        "platform": result.get("platform"),
        "package_ref": result.get("package_ref") or record.seed_url,
        "status": record.status,
        "has_backend_endpoints": bool(result.get("has_backend_endpoints")),
        "backend_endpoint_count": int(result.get("backend_endpoint_count") or 0),
        "backend_scan_id": result.get("backend_scan_id"),
        "authorized_by": result.get("authorized_by") or "",
        "masvs": result.get("masvs") or {},
        "created_at": record.created_at,
        "findings": [
            m._finding_out(f, triage=triage.get(f.fingerprint)) for f in record.findings
        ],
    }


@router.post("/mobile/scan")
async def mobile_scan(
    request: Request,
    authorized_by: str = Query(..., description="Identity attesting authorization to test."),
    confirm: bool = Query(..., description="Must be true — the authorization attestation."),
    filename: str = Query("app.apk", description="Original package filename (.apk / .ipa)."),
    scan_backend: bool = Query(
        False, description="Auto-launch a backend DAST scan from the app's endpoints."
    ),
    override_verification: bool = Query(False),
    workspace_id: str | None = Query(None),
) -> dict:
    """Upload and statically analyse a mobile app; optionally auto-launch a backend
    DAST scan from its discovered endpoints. Operator role.

    The package is the raw request body (``application/octet-stream``)."""
    from mobile import ApkError, IpaError, scan_mobile

    m = _m()
    caller = m._caller(request)
    if not confirm or not authorized_by.strip():
        raise HTTPException(status_code=400, detail="authorization attestation required")
    workspace_id = m._resolve_workspace(caller, workspace_id)

    tmp_dir, path = await _spool(request, _safe_basename(filename))
    try:
        started_at = datetime.now(UTC)
        try:
            result = await asyncio.to_thread(scan_mobile, path)
        except (ApkError, IpaError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        backend_scan_id: str | None = None
        if scan_backend and result.has_backend_endpoints:
            backend = _launch_backend_scan(
                m, result, caller, authorized_by, override_verification, workspace_id
            )
            if backend is not None:
                backend_scan_id = backend.id
                await m._dispatch(backend, None)

        record = m.state.create_mobile_scan(
            result, owner=caller["id"], workspace_id=workspace_id,
            authorized_by=authorized_by, backend_scan_id=backend_scan_id,
            started_at=started_at, finished_at=datetime.now(UTC),
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return _mobile_view(record)


@router.get("/mobile/scan/{scan_id}")
async def get_mobile_scan(scan_id: str, request: Request) -> dict:
    """The mobile result view for a stored mobile scan. Viewer role, visible scans."""
    m = _m()
    record = m._require_scan(scan_id, request)  # 404 if unknown / not visible
    if (record.result or {}).get("kind") != "mobile":
        raise HTTPException(status_code=404, detail="not a mobile scan")
    return _mobile_view(record)
