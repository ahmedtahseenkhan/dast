"""Repository-backed feed accessor — the bridge from the persisted table to the pure
matcher in :mod:`detection.intel.feed`.

``load_feed_from_repository`` reads the ``intel_cve_records`` table through a repository
(duck-typed, so this module never imports :mod:`storage` and there is no import cycle),
builds an :class:`~detection.intel.feed.IntelFeed` with ``parse_feed``, and falls back
to the bundled seed feed when the table is empty. The application registers it with
:func:`~detection.intel.feed.set_feed_provider` so ``default_feed()`` — and therefore
every check — reads the DB first with no signature change.

Read-only and offline: fetching lives entirely in :mod:`detection.intel.update`.
"""

from __future__ import annotations

from typing import Any, Protocol

from .feed import IntelFeed, parse_feed, seed_feed


class _FeedRepository(Protocol):
    def get_intel_records(self, component: str | None = None) -> list[dict]: ...
    def get_intel_metadata(self, source: str | None = None) -> Any: ...


def _feed_version(meta: dict | None) -> str:
    """A human-readable feed version derived from the aggregate metadata row."""
    if meta:
        ts = meta.get("last_success_at") or meta.get("last_fetched_at")
        if ts is not None:
            return f"db.{ts:%Y.%m.%d}"
    return "db"


def load_feed_from_repository(
    repo: _FeedRepository, *, seed_when_empty: bool = True
) -> IntelFeed:
    """Build an :class:`IntelFeed` from the persisted feed table.

    Falls back to the bundled seed feed when the table is empty (a fresh or air-gapped
    install that has not run the refresh job yet), unless ``seed_when_empty`` is False.
    """
    records = repo.get_intel_records()
    if not records:
        return seed_feed() if seed_when_empty else parse_feed({"version": "db", "records": []})
    meta = repo.get_intel_metadata("feed")
    ts = (meta or {}).get("last_success_at")
    return parse_feed({
        "version": _feed_version(meta),
        "updated_at": ts.isoformat() if ts is not None else "",
        "records": records,
    })
