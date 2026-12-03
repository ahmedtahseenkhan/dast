"""Advisories for registry packages: OSV.dev when allowed, the bundled feed otherwise.

The bundled feed carries the two dozen products the header and filename checks can
name. A lockfile or a bundle names hundreds of packages, so for those the dependency
check asks OSV.dev, which covers npm, Packagist, PyPI and RubyGems advisories (GitHub
Security Advisories among them).

What is sent: package names and versions, in one batch per scan host. Never the
target's address. It is on by default and ``DAST_ADVISORY_LOOKUP=0`` turns it off for
deployments whose policy forbids third-party lookups; the check then matches against
the bundled feed only and the finding says so.

Network I/O is confined to :class:`OsvAdvisories`; the conversion from an OSV record
is pure (:func:`records_for`) so it is testable without the network.
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field

from .feed import CveRecord, VersionRange, _osv_ranges, default_feed, parse_version
from .packages import feed_product, product_for

ENV = "DAST_ADVISORY_LOOKUP"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
#: One host's lookup never holds the scan longer than this.
TIMEOUT_SECONDS = 40.0
#: OSV answers repeat queries from cache for this long within one process.
_CACHE_TTL = 12 * 3600
_MAX_QUERIES = 1000  # OSV's querybatch limit
_MAX_DETAILS = 400  # advisory records fetched per lookup
_CONCURRENCY = 8

#: A package query: (OSV ecosystem, package name, version).
Query = tuple[str, str, str]


@dataclass
class AdvisoryResult:
    """Advisories per query, and where they came from."""

    matches: dict[Query, list[CveRecord]] = field(default_factory=dict)
    #: "OSV.dev" or "bundled feed <version>".
    source: str = ""
    #: Set when the live lookup was wanted but failed, so the report can say that
    #: packages outside the bundled feed were not checked.
    note: str = ""
    #: Per query, the lowest version that fixes every advisory found, when known.
    fixed_in: dict[Query, str] = field(default_factory=dict)


#: An advisory source the dependency check calls: queries in, advisories out.
AdvisoryLookup = Callable[[Sequence[Query]], Awaitable[AdvisoryResult]]


def lookup_enabled() -> bool:
    return os.environ.get(ENV, "1").strip().lower() not in {"0", "false", "no", "off"}


# ----------------------------------------------------------------- bundled


def bundled_advisories(queries: Sequence[Query], note: str = "") -> AdvisoryResult:
    """Matches from the bundled feed, for the packages it carries."""
    feed = default_feed()
    result = AdvisoryResult(source=f"bundled feed {feed.version}", note=note)
    for q in queries:
        product = feed_product(q[0], q[1])
        if product is None:
            continue
        hits = feed.matches(product, parse_version(q[2]))
        if hits:
            result.matches[q] = hits
            fix = _fixed_in(q[2], [r.ranges for r in hits])
            if fix:
                result.fixed_in[q] = fix
    return result


async def bundled_lookup(queries: Sequence[Query]) -> AdvisoryResult:
    return bundled_advisories(queries)


# --------------------------------------------------------------------- OSV

_GHSA_SEVERITY = {"critical": "critical", "high": "high", "moderate": "medium",
                  "medium": "medium", "low": "low"}


def _severity(vuln: dict) -> str:
    label = str((vuln.get("database_specific") or {}).get("severity") or "").lower()
    if label in _GHSA_SEVERITY:
        return _GHSA_SEVERITY[label]
    from detection.cvss import from_vector

    for sev in vuln.get("severity") or []:
        metrics = from_vector(str(sev.get("score", "")))
        if metrics is not None:
            score = metrics.score
            return ("critical" if score >= 9 else "high" if score >= 7
                    else "medium" if score >= 4 else "low")
    return "medium"


def _display_id(vuln: dict) -> str:
    """The CVE id when the advisory has one (reports and NVD links key on it), else
    the advisory's own id (GHSA-…, PYSEC-…)."""
    for alias in vuln.get("aliases") or []:
        if isinstance(alias, str) and alias.upper().startswith("CVE-"):
            return alias.upper()
    return str(vuln.get("id", ""))


def advisory_url(advisory_id: str) -> str:
    if advisory_id.upper().startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{advisory_id.upper()}"
    return f"https://osv.dev/vulnerability/{advisory_id}"


def records_for(vuln: dict, query: Query) -> CveRecord | None:
    """``vuln`` as a feed record for the package ``query`` names, or None when the
    advisory does not list that package."""
    ecosystem, name, _ = query
    for affected in vuln.get("affected") or []:
        pkg = affected.get("package") or {}
        if (str(pkg.get("ecosystem", "")).lower() != ecosystem.lower()
                or _norm(pkg.get("name", ""), ecosystem) != _norm(name, ecosystem)):
            continue
        ranges = tuple(VersionRange.from_dict(r) for r in _osv_ranges(affected.get("ranges") or []))
        refs = [r.get("url", "") for r in vuln.get("references") or [] if r.get("url")]
        osv_link = f"https://osv.dev/vulnerability/{vuln.get('id', '')}"
        return CveRecord(
            product=product_for(ecosystem, name),
            cve=_display_id(vuln),
            severity=_severity(vuln),
            summary=(vuln.get("summary") or (vuln.get("details") or "")[:200]).strip(),
            ranges=ranges,
            references=tuple(dict.fromkeys([osv_link, *refs[:4]])),
        )
    return None


def _norm(name: str, ecosystem: str) -> str:
    name = str(name).lower()
    return re.sub(r"[-_.]+", "-", name) if ecosystem == "PyPI" else name


def _fixed_in(version: str, ranges_per_advisory: list[tuple[VersionRange, ...]]) -> str | None:
    """The lowest release that is past every advisory's range containing ``version``,
    or None when an advisory has no fix for it."""
    current = parse_version(version)
    needed: tuple[int, ...] = ()
    for ranges in ranges_per_advisory:
        fixes = [r.fixed for r in ranges if r.contains(current) and r.fixed]
        if not fixes:
            if any(r.contains(current) for r in ranges):
                return None  # affected with no fixed release
            continue
        needed = max(needed, min(fixes))
    return ".".join(str(n) for n in needed) if needed else None


class OsvAdvisories:
    """OSV.dev lookups with a process-wide cache. Callable as an
    :data:`AdvisoryLookup`; any failure falls back to the bundled feed."""

    def __init__(self, client_factory: Callable[[], object] | None = None) -> None:
        self._client_factory = client_factory
        self._ids: dict[Query, tuple[float, list[str]]] = {}
        self._vulns: dict[str, tuple[float, dict]] = {}

    def _client(self):  # type: ignore[no-untyped-def]
        if self._client_factory is not None:
            return self._client_factory()
        import httpx

        return httpx.AsyncClient(timeout=20.0, headers={"User-Agent": "dast-scanner"})

    async def __call__(self, queries: Sequence[Query]) -> AdvisoryResult:
        queries = list(dict.fromkeys(queries))[:_MAX_QUERIES]
        if not queries:
            return AdvisoryResult(source="OSV.dev")
        try:
            return await asyncio.wait_for(self._lookup(queries), TIMEOUT_SECONDS)
        except Exception as exc:  # noqa: BLE001 — a lookup failure never fails a scan
            reason = "timed out" if isinstance(exc, TimeoutError) else type(exc).__name__
            return bundled_advisories(queries, note=(
                f"The OSV.dev advisory lookup failed ({reason}); only packages in the "
                "bundled feed were checked."))

    async def _lookup(self, queries: list[Query]) -> AdvisoryResult:
        now = time.monotonic()
        todo = [q for q in queries if not self._fresh(self._ids.get(q), now)]
        async with self._client() as client:  # type: ignore[attr-defined]
            if todo:
                resp = await client.post(OSV_BATCH_URL, json={"queries": [
                    {"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in todo]})
                resp.raise_for_status()
                for q, row in zip(todo, resp.json().get("results") or [], strict=False):
                    ids = [v["id"] for v in (row or {}).get("vulns") or [] if v.get("id")]
                    self._ids[q] = (now, ids)
            wanted = list(dict.fromkeys(
                i for q in queries for i in self._ids.get(q, (0, []))[1]))[:_MAX_DETAILS]
            missing = [i for i in wanted if not self._fresh(self._vulns.get(i), now)]
            sem = asyncio.Semaphore(_CONCURRENCY)

            async def fetch(vid: str) -> None:
                async with sem:
                    r = await client.get(OSV_VULN_URL.format(id=vid))
                    if r.status_code == 200:
                        self._vulns[vid] = (now, r.json())

            await asyncio.gather(*(fetch(i) for i in missing))
        result = AdvisoryResult(source="OSV.dev")
        for q in queries:
            records: dict[str, CveRecord] = {}
            for vid in self._ids.get(q, (0, []))[1]:
                vuln = self._vulns.get(vid, (0, None))[1]
                rec = records_for(vuln, q) if vuln else None
                if rec is not None:
                    records.setdefault(rec.cve, rec)
            if records:
                result.matches[q] = list(records.values())
                fix = _fixed_in(q[2], [r.ranges for r in records.values()])
                if fix:
                    result.fixed_in[q] = fix
        return result

    @staticmethod
    def _fresh(entry: tuple[float, object] | None, now: float) -> bool:
        return entry is not None and now - entry[0] < _CACHE_TTL


#: The process's shared lookup, so the cache spans scans.
_SHARED: OsvAdvisories | None = None


def default_lookup() -> AdvisoryLookup:
    """OSV.dev when the lookup is enabled, else the bundled feed."""
    global _SHARED
    if not lookup_enabled():
        return bundled_lookup
    if _SHARED is None:
        _SHARED = OsvAdvisories()
    return _SHARED
