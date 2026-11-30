"""Read-only share links for a scan's report.

Routes:
  POST   /scans/{scan_id}/shares   operator; scan must be visible. Mints a link.
  GET    /scans/{scan_id}/shares   viewer; scan must be visible. Never returns tokens.
  DELETE /shares/{share_id}        the share's creator or an admin. Revokes it.
  GET    /share/{token}            PUBLIC (see ``_AUTH_EXEMPT_PREFIXES`` in main).

Security contract (see reports/share.py): only the SHA-256 of a token is stored;
the token appears once, in the create response's ``url``. Lookup hashes the
presented token and compares digests in constant time. Unknown, expired and revoked
tokens — and every token while ``DAST_SHARE_LINKS_ENABLED`` is off — get the same
404 body. The public route is rate-limited per client IP (in memory) to slow
guessing, and served with the strict ``share_response_headers``.
"""

from __future__ import annotations

import os
import time
import uuid
from collections import deque
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from reports.share import (
    clamp_expiry,
    constant_time_matches,
    hash_share_token,
    new_share_token,
    share_response_headers,
)

from .schemas import ShareCreatedOut, ShareCreateIn, ShareOut

router = APIRouter()

_NOT_FOUND = {"detail": "share link not found or expired"}
_RATE_WINDOW_S = 60.0


def _m():  # type: ignore[no-untyped-def]
    from . import main

    return main


def _utcnow() -> datetime:
    return datetime.now(UTC)


def share_links_enabled() -> bool:
    """DAST_SHARE_LINKS_ENABLED, default on; 0/false/no/off turns sharing off."""
    value = os.environ.get("DAST_SHARE_LINKS_ENABLED", "").strip().lower()
    return value not in {"0", "false", "no", "off"}


def _rate_limit() -> int:
    try:
        return max(1, int(os.environ.get("DAST_SHARE_RATE_LIMIT_PER_MINUTE", "") or 30))
    except ValueError:
        return 30


def share_base_url() -> str:
    """Public origin share links are built on: DAST_API_PUBLIC_URL, else
    DAST_PUBLIC_URL; empty when neither is set (the URL is then relative)."""
    for name in ("DAST_API_PUBLIC_URL", "DAST_PUBLIC_URL"):
        value = (os.environ.get(name) or "").strip().rstrip("/")
        if value:
            return value
    return ""


def share_url(token: str) -> str:
    return f"{share_base_url()}/share/{token}"


def _as_aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def share_active(share: dict, now: datetime | None = None) -> bool:
    now = now or _utcnow()
    expires = _as_aware(share.get("expires_at"))
    return share.get("revoked_at") is None and expires is not None and expires > now


def create_share(
    st: Any,
    scan_id: str,
    fmt: str,
    *,
    expires_in_hours: float | None,
    created_by: str | None,
    note: str = "",
) -> tuple[dict, str]:
    """Mint and persist a share. Returns ``(share row, url)``; the url holds the
    token, which is not recoverable afterwards. Audits share.created."""
    try:
        lifetime = clamp_expiry(expires_in_hours)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    token, token_hash = new_share_token()
    now = _utcnow()
    row = st.repo.create_share(
        uuid.uuid4().hex, scan_id, token_hash, fmt, expires_at=now + lifetime,
        created_by=created_by, note=note, created_at=now,
    )
    st.audit.record(
        "share.created", scan_id=scan_id, share_id=row["id"], format=fmt,
        expires_at=row["expires_at"].isoformat(), actor=created_by,
    )
    return row, share_url(token)


def _share_out(row: dict) -> ShareOut:
    return ShareOut(
        **{k: v for k, v in row.items() if k != "token_hash"}, active=share_active(row)
    )


# ------------------------------------------------------------------ rate limiting
class _RateLimiter:
    """Sliding one-minute window per key. In memory, so per process: with several
    replicas the effective limit is N x the configured one, which still slows
    guessing a 256-bit token to irrelevance."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str, limit: int, now: float | None = None) -> tuple[bool, int]:
        now = time.monotonic() if now is None else now
        hits = self._hits.setdefault(key, deque())
        while hits and now - hits[0] >= _RATE_WINDOW_S:
            hits.popleft()
        if len(hits) >= limit:
            return False, max(1, int(_RATE_WINDOW_S - (now - hits[0])) + 1)
        hits.append(now)
        if len(self._hits) > 10_000:  # bound memory under a spray of source IPs
            for k in [k for k, v in self._hits.items() if not v or now - v[-1] >= 60]:
                self._hits.pop(k, None)
        return True, 0


def _limiter(st: Any) -> _RateLimiter:
    limiter = getattr(st, "_share_rate_limiter", None)
    if limiter is None:
        limiter = _RateLimiter()
        st._share_rate_limiter = limiter
    return limiter


# ------------------------------------------------------------------ routes
@router.post("/scans/{scan_id}/shares", response_model=ShareCreatedOut, status_code=201)
async def create_scan_share(
    scan_id: str, payload: ShareCreateIn, request: Request
) -> ShareCreatedOut:
    m = _m()
    record = m._require_scan(scan_id, request)
    if not share_links_enabled():
        raise HTTPException(
            status_code=403, detail="share links are disabled (DAST_SHARE_LINKS_ENABLED)"
        )
    row, url = create_share(
        m.state, record.id, payload.format, expires_in_hours=payload.expires_in_hours,
        created_by=m._caller(request)["id"], note=payload.note.strip(),
    )
    return ShareCreatedOut(id=row["id"], url=url, format=row["format"],
                           expires_at=row["expires_at"])


@router.get("/scans/{scan_id}/shares", response_model=list[ShareOut])
async def list_scan_shares(scan_id: str, request: Request) -> list[ShareOut]:
    m = _m()
    m._require_scan(scan_id, request)
    return [_share_out(r) for r in m.state.repo.list_shares(scan_id)]


@router.delete("/shares/{share_id}", status_code=204)
async def revoke_share(share_id: str, request: Request) -> Response:
    m = _m()
    caller = m._caller(request)
    share = m.state.repo.get_share(share_id)
    scan = m.state.load_scan(share["scan_id"]) if share else None
    if share is None or scan is None or not m._visible(caller, scan.owner, scan.workspace_id):
        raise HTTPException(status_code=404, detail="share not found")
    if not m._is_admin(caller) and share.get("created_by") != caller["id"]:
        raise HTTPException(
            status_code=403, detail="only the share's creator or an admin can revoke it"
        )
    m.state.repo.revoke_share(share_id)
    m.state.audit.record(
        "share.revoked", scan_id=share["scan_id"], share_id=share_id, actor=caller["id"]
    )
    return Response(status_code=204)


def _not_found() -> JSONResponse:
    return JSONResponse(status_code=404, content=_NOT_FOUND, headers={"Cache-Control": "no-store"})


@router.get("/share/{token}", include_in_schema=True)
async def open_share(token: str, request: Request) -> Response:
    """Public. The shared report in the format it was shared in."""
    m = _m()
    st = m.state
    client = request.client.host if request.client else "unknown"
    allowed, retry_after = _limiter(st).allow(client, _rate_limit())
    if not allowed:
        return JSONResponse(
            status_code=429, content={"detail": "too many requests"},
            headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
        )
    if not share_links_enabled() or not token or len(token) > 256:
        return _not_found()
    share = st.repo.get_share_by_hash(hash_share_token(token))
    if (
        share is None
        or not constant_time_matches(token, share["token_hash"])
        or not share_active(share)
    ):
        return _not_found()
    record = st.load_scan(share["scan_id"])
    if record is None:
        return _not_found()

    fmt = share["format"]
    report = m._build_report(record)
    # Named for the scanned target and when (reports/filenames.py); the share
    # helper adds the extension.
    from reports.filenames import export_filename

    headers = share_response_headers(
        fmt, filename=export_filename(report, "report", fmt).rsplit(".", 1)[0])
    if fmt == "pdf":
        from reports import pdf_report

        if not pdf_report.available():
            return JSONResponse(
                status_code=503,
                content={"detail": "PDF rendering is not available on this server; ask "
                                   "the sender for an HTML link instead."},
                headers={"Cache-Control": "no-store"},
            )
        body: Response = Response(
            content=await pdf_report.render_pdf(report), media_type="application/pdf",
            headers=headers,
        )
    elif fmt == "json":
        from reports import to_json

        body = JSONResponse(to_json(report), headers=headers)
    else:
        from reports import render_html

        body = HTMLResponse(render_html(report), headers=headers)

    st.repo.record_share_access(share["id"])
    st.audit.record(
        "share.accessed", scan_id=record.id, share_id=share["id"], format=fmt, client=client,
    )
    return body
