"""Vulnerability-intelligence feed administration (admin only).

``POST /intel/refresh`` pulls fresh component→CVE data from OSV.dev and NVD into the
persisted feed table (via :func:`detection.intel.update.refresh_feed`, run off the
event loop), then clears the feed cache so every later scan correlates against the
new data. ``GET /intel/status`` reports per-source freshness so an operator can see
whether the feed is current and whether the last pull hit an error.

The refresh degrades gracefully offline: a source that cannot be reached is recorded
in ``last_error`` and its existing coverage is preserved — the call still succeeds.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

router = APIRouter()


class IntelRefreshIn(BaseModel):
    only: list[str] | None = Field(
        default=None,
        description="Restrict the refresh to these product names (e.g. ['jQuery', "
        "'nginx']); omitted, every registered product is refreshed.",
    )


class IntelSourceStatusOut(BaseModel):
    source: str
    last_fetched_at: object | None = None
    last_success_at: object | None = None
    record_count: int = 0
    content_hash: str | None = None
    last_error: str | None = None


class IntelRefreshOut(BaseModel):
    changed: bool
    records: int
    products: int
    errors: dict[str, str] = Field(default_factory=dict)
    content_hash: str | None = None
    sources: list[IntelSourceStatusOut] = Field(default_factory=list)


class IntelStatusOut(BaseModel):
    sources: list[IntelSourceStatusOut] = Field(default_factory=list)


def _m():  # type: ignore[no-untyped-def]
    from . import main

    return main


# Injectable for tests (patch ``routes_intel.refresh_feed``); the default is the real,
# network-backed refresh that degrades gracefully when a source is unreachable.
from detection.intel.update import refresh_feed  # noqa: E402


def _sources(m) -> list[IntelSourceStatusOut]:  # type: ignore[no-untyped-def]
    rows = m.state.repo.get_intel_metadata() or []
    return [IntelSourceStatusOut(**row) for row in rows]


@router.post("/intel/refresh", response_model=IntelRefreshOut)
async def intel_refresh(payload: IntelRefreshIn, request: Request) -> IntelRefreshOut:
    """Refresh the persisted CVE feed, then clear the feed cache. Admin only."""
    from detection.intel.feed import default_feed

    m = _m()
    only = set(payload.only) if payload.only else None
    summary = await asyncio.to_thread(refresh_feed, m.state.repo, only=only)
    default_feed.cache_clear()
    m.state.audit.record(
        "intel.refreshed", actor=m._caller(request)["id"], changed=summary.get("changed"),
        records=summary.get("records"), source="api",
    )
    return IntelRefreshOut(
        changed=bool(summary.get("changed")),
        records=int(summary.get("records", 0)),
        products=int(summary.get("products", 0)),
        errors=dict(summary.get("errors") or {}),
        content_hash=summary.get("content_hash"),
        sources=_sources(m),
    )


@router.get("/intel/status", response_model=IntelStatusOut)
async def intel_status() -> IntelStatusOut:
    """Per-source feed freshness: last_fetched_at, last_success_at, record_count,
    content_hash and last_error. Admin only."""
    return IntelStatusOut(sources=_sources(_m()))
