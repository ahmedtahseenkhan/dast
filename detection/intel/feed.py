"""Component→CVE intelligence feed with version-range matching.

Feed format (``data/components.json``)::

    {
      "version": "2026.07.1",
      "updated_at": "2026-07-15T00:00:00Z",
      "records": [
        {"product": "jQuery", "cve": "CVE-2020-11022", "severity": "medium",
         "summary": "…", "references": ["…"],
         "ranges": [{"introduced": "1.2.0", "fixed": "3.5.0"}]}
      ]
    }

A range is OSV-style: ``introduced`` (inclusive lower, default 0), and one of ``fixed``
(exclusive upper) or ``last_affected`` (inclusive upper). A record affects a version if
*any* of its ranges contains it.

Integrity: :func:`parse_feed` computes a SHA-256 ``checksum`` over the canonical records
so a tampered/edited feed is detectable. (Cryptographic signing with an external key is
a later step; this is tamper-evidence, not tamper-proofing.)
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

_DATA_PATH = Path(__file__).parent / "data" / "components.json"

# A callable the application registers to serve the *live* (DB-backed) feed. When
# set, :func:`default_feed` prefers it and falls back to the bundled seed only if it
# returns None or raises. Left unset in unit tests, a CLI scan, or an air-gapped
# install, so those transparently use the seed. Never does network I/O.
_FEED_PROVIDER: Callable[[], IntelFeed | None] | None = None


_LETTER_SUFFIX = re.compile(r"^\s*(\d[\d.]*)([a-z])\b", re.I)


def parse_version(v: str) -> tuple[int, ...]:
    """Parse a version string into a comparable integer tuple (first 4 components).

    OpenSSL-style letter releases ("1.0.1f") are encoded with the letter as a trailing
    numeric component (1, 0, 1, 6) so ``1.0.1f < 1.0.1g``. Without this, every
    1.0.1x release collapses to (1, 0, 1) and letter-scoped CVEs — Heartbleed among
    them — can never match. A plain "1.0.1" stays (1, 0, 1) and so sorts *before*
    any of its letter releases, which is the correct ordering.
    """
    letter = _LETTER_SUFFIX.match(v or "")
    if letter:
        numbers = [int(x) for x in re.findall(r"\d+", letter.group(1))[:3]]
        return (*numbers, ord(letter.group(2).lower()) - ord("a") + 1)
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


@dataclass(frozen=True)
class VersionRange:
    introduced: tuple[int, ...] | None = None  # inclusive lower bound
    fixed: tuple[int, ...] | None = None  # exclusive upper bound
    last_affected: tuple[int, ...] | None = None  # inclusive upper bound

    def contains(self, version: tuple[int, ...]) -> bool:
        if not version:
            return False
        if self.introduced is not None and version < self.introduced:
            return False
        if self.fixed is not None and version >= self.fixed:
            return False
        if self.last_affected is not None and version > self.last_affected:
            return False
        return True

    @classmethod
    def from_dict(cls, d: dict) -> VersionRange:
        def _v(key: str) -> tuple[int, ...] | None:
            raw = d.get(key)
            return parse_version(raw) if raw else None

        return cls(
            introduced=_v("introduced"), fixed=_v("fixed"), last_affected=_v("last_affected")
        )


@dataclass(frozen=True)
class CveRecord:
    product: str
    cve: str
    severity: str
    summary: str
    ranges: tuple[VersionRange, ...]
    references: tuple[str, ...] = ()

    def affects(self, version: tuple[int, ...]) -> bool:
        return any(r.contains(version) for r in self.ranges)

    @classmethod
    def from_dict(cls, d: dict) -> CveRecord:
        return cls(
            product=d["product"],
            cve=d["cve"],
            severity=str(d.get("severity", "medium")).lower(),
            summary=d.get("summary", ""),
            ranges=tuple(VersionRange.from_dict(r) for r in d.get("ranges", [])),
            references=tuple(d.get("references", [])),
        )


@dataclass(frozen=True)
class IntelFeed:
    version: str
    updated_at: str
    records: tuple[CveRecord, ...]
    checksum: str = ""
    by_product: dict[str, tuple[CveRecord, ...]] = field(default_factory=dict)

    def matches(self, product: str, version: tuple[int, ...]) -> list[CveRecord]:
        return [r for r in self.by_product.get(product, ()) if r.affects(version)]

    @property
    def product_count(self) -> int:
        return len(self.by_product)


def _checksum(records: list[dict]) -> str:
    canonical = json.dumps(records, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def parse_feed(doc: dict) -> IntelFeed:
    raw_records = doc.get("records", [])
    records = tuple(CveRecord.from_dict(r) for r in raw_records)
    by_product: dict[str, list[CveRecord]] = {}
    for rec in records:
        by_product.setdefault(rec.product, []).append(rec)
    return IntelFeed(
        version=str(doc.get("version", "unknown")),
        updated_at=str(doc.get("updated_at", "")),
        records=records,
        checksum=_checksum(raw_records),
        by_product={k: tuple(v) for k, v in by_product.items()},
    )


def load_feed(path: str | Path) -> IntelFeed:
    with open(path, encoding="utf-8") as fh:
        return parse_feed(json.load(fh))


def seed_feed() -> IntelFeed:
    """The bundled offline seed feed: ``DAST_INTEL_FEED`` if set, else the shipped
    ``data/components.json``. Never consults the provider, so it is the guaranteed
    fallback for the DB-backed accessor and for air-gapped installs."""
    override = os.environ.get("DAST_INTEL_FEED")
    return load_feed(override or _DATA_PATH)


def set_feed_provider(provider: Callable[[], IntelFeed | None] | None) -> None:
    """Register (or clear, with ``None``) the live feed provider and drop the cache.

    The application wires this at startup to a repository-backed accessor (see
    :func:`detection.intel.store.load_feed_from_repository`); nothing else has to
    change because :func:`default_feed` — which every check calls — then reads the
    DB table first and falls back to the seed on its own."""
    global _FEED_PROVIDER
    _FEED_PROVIDER = provider
    default_feed.cache_clear()


@lru_cache(maxsize=1)
def default_feed() -> IntelFeed:
    """The active feed the scanner correlates against.

    Prefers the registered live (DB-backed) provider and falls back to the bundled
    seed when no provider is set or the provider fails. Cached — call
    :func:`default_feed.cache_clear` after a refresh, or use :func:`set_feed_provider`
    which clears it for you.
    """
    if _FEED_PROVIDER is not None:
        try:
            feed = _FEED_PROVIDER()
        except Exception:  # noqa: BLE001 — a broken provider must never fail a scan
            feed = None
        if feed is not None:
            return feed
    return seed_feed()


def ingest_osv(osv_records: list[dict]) -> list[dict]:
    """Convert OSV vulnerability records into feed-record dicts.

    Pure transform (the network fetch that produces ``osv_records`` lives in the update
    job). One feed record per affected package; ranges come from OSV ``events``.
    """
    out: list[dict] = []
    for vuln in osv_records:
        cve = vuln.get("id", "")
        summary = vuln.get("summary") or vuln.get("details", "")[:200]
        severity = _osv_severity(vuln)
        references = [r.get("url", "") for r in vuln.get("references", []) if r.get("url")]
        for affected in vuln.get("affected", []):
            name = (affected.get("package") or {}).get("name")
            if not name:
                continue
            ranges = _osv_ranges(affected.get("ranges", []))
            if not ranges:
                continue
            out.append({
                "product": name,
                "cve": cve,
                "severity": severity,
                "summary": summary,
                "references": references,
                "ranges": ranges,
            })
    return out


def _osv_ranges(osv_ranges: list[dict]) -> list[dict]:
    ranges: list[dict] = []
    for rng in osv_ranges:
        current: dict[str, str] = {}
        for event in rng.get("events", []):
            if "introduced" in event:
                if current:  # a new range starts
                    ranges.append(current)
                    current = {}
                intro = event["introduced"]
                if intro not in ("0", 0):
                    current["introduced"] = str(intro)
            elif "fixed" in event:
                current["fixed"] = str(event["fixed"])
            elif "last_affected" in event:
                current["last_affected"] = str(event["last_affected"])
        if current:
            ranges.append(current)
    return ranges


def _osv_severity(vuln: dict) -> str:
    # Prefer an explicit database_specific severity; else map a CVSS score.
    db = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(db, str) and db.lower() in ("critical", "high", "medium", "low"):
        return db.lower()
    for sev in vuln.get("severity", []):
        score = sev.get("score", "")
        m = re.search(r"(\d+\.\d+)$", str(score))
        if m:
            n = float(m.group(1))
            if n >= 9.0:
                return "critical"
            if n >= 7.0:
                return "high"
            if n >= 4.0:
                return "medium"
            return "low"
    return "medium"
