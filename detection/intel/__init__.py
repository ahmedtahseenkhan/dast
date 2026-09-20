"""Vulnerability intelligence — the component→CVE feed the scanner correlates against.

Replaces the old hard-coded CVE table with a loadable, versioned feed that does proper
**version-range** matching. A bundled seed feed ships in ``data/components.json``; a
periodic job can drop an updated feed there (or point ``DAST_INTEL_FEED`` at one) to
refresh coverage without a code change. :func:`ingest_osv` converts OSV records into
the feed format so the update job can pull from OSV/NVD.
"""

from __future__ import annotations

from .feed import (
    CveRecord,
    IntelFeed,
    VersionRange,
    default_feed,
    ingest_osv,
    load_feed,
    parse_feed,
    parse_version,
    seed_feed,
    set_feed_provider,
)
from .store import load_feed_from_repository

__all__ = [
    "CveRecord",
    "IntelFeed",
    "VersionRange",
    "default_feed",
    "ingest_osv",
    "load_feed",
    "load_feed_from_repository",
    "parse_feed",
    "parse_version",
    "seed_feed",
    "set_feed_provider",
]
