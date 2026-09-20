"""Intelligence feed updater — pulls live CVE data from OSV.dev and NVD.

The bundled seed feed is small on purpose; this module is what makes component
detection genuinely useful. It refreshes ``data/components.json`` from two upstream
sources, chosen per product because neither covers everything:

* **OSV.dev** — excellent for package ecosystems (npm, PyPI, …). Queried by package
  name; ranges come straight from OSV ``events``.
* **NVD 2.0** — the authority for server/infrastructure software (Apache, nginx, PHP,
  OpenSSL, Tomcat, IIS, WordPress) which has no clean package ecosystem. Queried by
  CPE; ranges come from ``cpeMatch`` entries.

Network I/O is confined to the ``fetch_*`` functions. The parsing/normalisation is
pure (``ingest_nvd`` here, ``ingest_osv`` in :mod:`detection.intel.feed`) so the
conversion logic is unit-testable without hitting the network.

Usage::

    python -m detection.intel.update            # refresh the bundled feed
    python -m detection.intel.update --out /tmp/feed.json --only jQuery,nginx

NVD rate-limits anonymous callers (5 requests / 30s). Set ``NVD_API_KEY`` to raise it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from .feed import ingest_osv

_DATA_PATH = Path(__file__).parent / "data" / "components.json"
_OSV_URL = "https://api.osv.dev/v1/query"
_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Product registry: the fingerprint name the checks emit → where to pull its CVEs.
# 'osv' products use (ecosystem, package); 'nvd' products use a CPE product prefix.
OSV_PRODUCTS: dict[str, tuple[str, str]] = {
    "jQuery": ("npm", "jquery"),
    "jQuery UI": ("npm", "jquery-ui"),
    "Bootstrap": ("npm", "bootstrap"),
    "AngularJS": ("npm", "angular"),
    "Angular": ("npm", "@angular/core"),
    "React": ("npm", "react"),
    "React DOM": ("npm", "react-dom"),
    "Vue": ("npm", "vue"),
    "lodash": ("npm", "lodash"),
    "Moment.js": ("npm", "moment"),
    "Axios": ("npm", "axios"),
    "Express": ("npm", "express"),
    "Handlebars": ("npm", "handlebars"),
    "Underscore": ("npm", "underscore"),
    "DOMPurify": ("npm", "dompurify"),
    "Next.js": ("npm", "next"),
    "Django": ("PyPI", "django"),
    "Flask": ("PyPI", "flask"),
}

NVD_PRODUCTS: dict[str, str] = {
    "Apache httpd": "cpe:2.3:a:apache:http_server",
    "nginx": "cpe:2.3:a:f5:nginx",
    "PHP": "cpe:2.3:a:php:php",
    "OpenSSL": "cpe:2.3:a:openssl:openssl",
    "Apache Tomcat": "cpe:2.3:a:apache:tomcat",
    "IIS": "cpe:2.3:a:microsoft:internet_information_services",
    "WordPress": "cpe:2.3:a:wordpress:wordpress",
}


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _nvd_metric(cve: dict) -> tuple[str, float | None]:
    """Best available CVSS severity for an NVD record (v3.1 → v3.0 → v2)."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData") or {}
            score = data.get("baseScore")
            if score is not None:
                sev = str(data.get("baseSeverity") or _severity_from_score(float(score))).lower()
                return sev, float(score)
    entries = metrics.get("cvssMetricV2") or []
    if entries:
        data = entries[0].get("cvssData") or {}
        score = data.get("baseScore")
        if score is not None:
            return _severity_from_score(float(score)), float(score)
    return "medium", None


def _cpe_version(criteria: str) -> str:
    """The version field of a CPE 2.3 string (index 5), or '' when wildcarded."""
    parts = criteria.split(":")
    if len(parts) > 5 and parts[5] not in ("*", "-"):
        return parts[5]
    return ""


def ingest_nvd(vulnerabilities: list[dict], product: str, cpe_prefix: str) -> list[dict]:
    """Convert NVD 2.0 ``vulnerabilities`` into feed-record dicts. Pure transform.

    Handles both shapes NVD uses: explicit version ranges
    (``versionStartIncluding``/``versionEndExcluding``) and enumerated exact versions
    (one ``cpeMatch`` per affected release), which become single-version ranges.
    Only ``cpeMatch`` entries for *this* product are considered, so a CVE that merely
    mentions the product alongside another vendor's software is not misattributed.
    """
    # "cpe:2.3:a:apache:http_server" → match "cpe:2.3:a:apache:http_server:"
    needle = cpe_prefix if cpe_prefix.endswith(":") else cpe_prefix + ":"
    out: list[dict] = []
    for item in vulnerabilities:
        cve = item.get("cve") or {}
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        descriptions = cve.get("descriptions") or []
        summary = next(
            (d.get("value", "") for d in descriptions if d.get("lang") == "en"), ""
        )[:300]
        severity, score = _nvd_metric(cve)
        references = [
            r.get("url", "") for r in (cve.get("references") or []) if r.get("url")
        ][:5]

        ranges: list[dict] = []
        exact: list[str] = []
        for config in cve.get("configurations") or []:
            for node in config.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    if not match.get("vulnerable", True):
                        continue
                    criteria = match.get("criteria", "")
                    if needle not in criteria:
                        continue
                    start_i = match.get("versionStartIncluding")
                    start_e = match.get("versionStartExcluding")
                    end_i = match.get("versionEndIncluding")
                    end_e = match.get("versionEndExcluding")
                    if start_i or start_e or end_i or end_e:
                        rng: dict[str, str] = {}
                        if start_i:
                            rng["introduced"] = str(start_i)
                        elif start_e:
                            rng["introduced"] = str(start_e)  # approximation: exclusive→incl
                        if end_e:
                            rng["fixed"] = str(end_e)
                        elif end_i:
                            rng["last_affected"] = str(end_i)
                        if rng:
                            ranges.append(rng)
                    else:
                        version = _cpe_version(criteria)
                        if version:
                            exact.append(version)
        # Enumerated exact versions → one inclusive single-version range each.
        for version in sorted(set(exact)):
            ranges.append({"introduced": version, "last_affected": version})
        if not ranges:
            continue  # no version information we can act on → skip (avoids false positives)

        record: dict[str, Any] = {
            "product": product,
            "cve": cve_id,
            "severity": severity,
            "summary": summary,
            "references": references,
            "ranges": ranges,
        }
        if score is not None:
            record["cvss"] = score
        out.append(record)
    return out


# --------------------------------------------------------------------- network
def fetch_osv(ecosystem: str, package: str, *, timeout: float = 20.0) -> list[dict]:
    """Query OSV.dev for a package's vulnerabilities."""
    resp = httpx.post(
        _OSV_URL,
        json={"package": {"name": package, "ecosystem": ecosystem}},
        timeout=timeout,
    )
    resp.raise_for_status()
    return list((resp.json() or {}).get("vulns", []))


def fetch_nvd(
    cpe_prefix: str, *, timeout: float = 45.0, page_size: int = 500, max_pages: int = 6
) -> list[dict]:
    """Query NVD 2.0 for every CVE matching a product CPE, following pagination."""
    api_key = os.environ.get("NVD_API_KEY", "")
    headers = {"apiKey": api_key} if api_key else {}
    collected: list[dict] = []
    start = 0
    for _ in range(max_pages):
        params = {
            "virtualMatchString": cpe_prefix,
            "resultsPerPage": page_size,
            "startIndex": start,
        }
        resp = httpx.get(_NVD_URL, params=params, headers=headers, timeout=timeout)
        resp.raise_for_status()
        doc = resp.json() or {}
        page = doc.get("vulnerabilities", [])
        collected.extend(page)
        total = int(doc.get("totalResults", 0))
        start += len(page)
        if not page or start >= total:
            break
        # NVD asks anonymous callers to stay under ~5 requests / 30s.
        time.sleep(1.0 if api_key else 6.5)
    return collected


def build_feed(
    *, only: set[str] | None = None, keep_seed: bool = True, verbose: bool = True
) -> dict:
    """Fetch every registered product and assemble a feed document.

    Existing seed records for products that fail to refresh are preserved, so a
    transient upstream outage can never *shrink* coverage.
    """
    def log(msg: str) -> None:
        if verbose:
            print(msg, flush=True)

    records: list[dict] = []
    refreshed: set[str] = set()

    for product, (ecosystem, package) in OSV_PRODUCTS.items():
        if only and product not in only:
            continue
        try:
            vulns = fetch_osv(ecosystem, package)
            # ingest_osv emits one record per *affected package*; a vuln can list
            # several, so keep only the package we asked about before relabelling it
            # to the fingerprint name the checks emit.
            new = [
                r | {"product": product}
                for r in ingest_osv(vulns)
                if r.get("product", "").lower() == package.lower() and r.get("ranges")
            ]
            records.extend(new)
            refreshed.add(product)
            log(f"  OSV  {product:<14} {len(new):>4} records")
        except Exception as exc:  # noqa: BLE001 — one product must not fail the run
            log(f"  OSV  {product:<14} FAILED ({type(exc).__name__}) — keeping seed data")

    for product, cpe in NVD_PRODUCTS.items():
        if only and product not in only:
            continue
        try:
            vulns = fetch_nvd(cpe)
            new = ingest_nvd(vulns, product, cpe)
            records.extend(new)
            refreshed.add(product)
            log(f"  NVD  {product:<14} {len(new):>4} records")
        except Exception as exc:  # noqa: BLE001
            log(f"  NVD  {product:<14} FAILED ({type(exc).__name__}) — keeping seed data")

    if keep_seed and _DATA_PATH.exists():
        with open(_DATA_PATH, encoding="utf-8") as fh:
            for rec in (json.load(fh) or {}).get("records", []):
                if rec.get("product") not in refreshed:
                    records.append(rec)

    # De-duplicate on (product, cve) — upstreams overlap.
    seen: set[tuple[str, str]] = set()
    deduped: list[dict] = []
    for rec in records:
        key = (rec.get("product", ""), rec.get("cve", ""))
        if key in seen:
            continue
        seen.add(key)
        # Keep the feed a reasonable size: the report needs a usable summary and a
        # few links, not every upstream advisory mirror.
        rec["summary"] = str(rec.get("summary", ""))[:300]
        rec["references"] = list(rec.get("references", []))[:4]
        deduped.append(rec)
    deduped.sort(key=lambda r: (r.get("product", ""), r.get("cve", "")))

    now = datetime.now(UTC)
    return {
        "version": f"{now:%Y.%m.%d}",
        "updated_at": now.isoformat(),
        "source": "OSV.dev (package ecosystems) + NVD 2.0 (server software)",
        "records": deduped,
    }


# --------------------------------------------------------------- DB refresh job
def _load_seed_records() -> list[dict]:
    """The bundled seed records, used to populate an empty table on first run."""
    if not _DATA_PATH.exists():
        return []
    with open(_DATA_PATH, encoding="utf-8") as fh:
        return list((json.load(fh) or {}).get("records", []))


def _content_hash(records: list[dict]) -> str:
    """A hash over the *detection-relevant* content of a record set (product, cve,
    severity, ranges), stable across runs regardless of provenance/date noise. This
    is what makes a refresh idempotent: an unchanged upstream yields an equal hash."""
    canonical = sorted(
        json.dumps(
            [r.get("product", ""), r.get("cve", ""), str(r.get("severity", "")),
             r.get("ranges") or []],
            sort_keys=True, separators=(",", ":"),
        )
        for r in records
    )
    return hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()


def _fetch_all(
    only: set[str] | None,
    fetch_osv: Any,
    fetch_nvd: Any,
    log: Any,
) -> tuple[list[dict], set[str], dict[str, str]]:
    """Fetch and normalise every registered product. Returns (records, refreshed
    product names, per-source error message). One product failing never aborts the
    run — its coverage is preserved from the existing table by the caller."""
    records: list[dict] = []
    refreshed: set[str] = set()
    errors: dict[str, str] = {}

    for product, (ecosystem, package) in OSV_PRODUCTS.items():
        if only and product not in only:
            continue
        try:
            vulns = fetch_osv(ecosystem, package)
            new = [
                r | {"product": product, "source": "osv", "ecosystem": ecosystem}
                for r in ingest_osv(vulns)
                if r.get("product", "").lower() == package.lower() and r.get("ranges")
            ]
            records.extend(new)
            refreshed.add(product)
            log(f"  OSV  {product:<14} {len(new):>4} records")
        except Exception as exc:  # noqa: BLE001 — one product must not fail the run
            errors["osv"] = f"{product}: {type(exc).__name__}"
            log(f"  OSV  {product:<14} FAILED ({type(exc).__name__}) — keeping stored data")

    for product, cpe in NVD_PRODUCTS.items():
        if only and product not in only:
            continue
        try:
            vulns = fetch_nvd(cpe)
            new = ingest_nvd(vulns, product, cpe)
            for r in new:
                r["source"] = "nvd"
            records.extend(new)
            refreshed.add(product)
            log(f"  NVD  {product:<14} {len(new):>4} records")
        except Exception as exc:  # noqa: BLE001
            errors["nvd"] = f"{product}: {type(exc).__name__}"
            log(f"  NVD  {product:<14} FAILED ({type(exc).__name__}) — keeping stored data")

    return records, refreshed, errors


def refresh_feed(
    repo: Any,
    *,
    only: set[str] | None = None,
    keep_existing: bool = True,
    fetch_osv: Any = fetch_osv,
    fetch_nvd: Any = fetch_nvd,
    seed_records: list[dict] | None = None,
    now: datetime | None = None,
    verbose: bool = False,
) -> dict:
    """Refresh the persisted component-CVE feed from OSV.dev and NVD.

    * Seeds an empty table from the bundled JSON first, so an air-gapped install has
      working data even before it ever reaches the network.
    * Fetches (via the injected ``fetch_*`` callables — the seam tests drive with
      respx), normalises, and preserves stored records for any product that failed to
      refresh, so a transient outage can never *shrink* coverage.
    * Idempotent: computes a content hash and skips the record write when the upstream
      is unchanged. Records per-source and aggregate metadata either way.
    * Never raises: a fetch/parse failure is recorded in ``last_error`` and the stored
      feed is left intact.

    Returns a summary dict: ``changed``, ``records``, ``products``, ``errors``,
    ``content_hash``.
    """
    now = now or datetime.now(UTC)

    def log(msg: str) -> None:
        if verbose:
            print(msg, flush=True)

    try:
        repo.seed_intel_if_empty(_load_seed_records() if seed_records is None else seed_records)
    except Exception as exc:  # noqa: BLE001 — seeding must never crash the job
        log(f"  seed failed ({type(exc).__name__})")

    records, refreshed, errors = _fetch_all(only, fetch_osv, fetch_nvd, log)

    # Keep stored records for products we did not (or could not) refresh: coverage
    # never regresses on a partial or offline run.
    if keep_existing:
        for rec in repo.get_intel_records():
            if rec.get("product") not in refreshed:
                records.append(rec)

    # De-duplicate on (product, cve); a fetched record wins over a stored one.
    seen: set[tuple[str, str]] = set()
    deduped: list[dict] = []
    for rec in records:
        key = (rec.get("product", ""), rec.get("cve", ""))
        if key in seen:
            continue
        seen.add(key)
        rec["summary"] = str(rec.get("summary", ""))[:300]
        rec["references"] = list(rec.get("references") or rec.get("reference_urls") or [])[:4]
        deduped.append(rec)

    content_hash = _content_hash(deduped)
    meta = repo.get_intel_metadata("feed") or {}
    changed = content_hash != meta.get("content_hash")

    if changed:
        repo.replace_intel_records(deduped)

    # Aggregate metadata is always refreshed (a run happened); last_success_at only
    # advances on a clean run, so a stuck feed is visible as a stale success time.
    last_success = now if not errors else meta.get("last_success_at") or now
    repo.update_intel_metadata(
        "feed",
        last_fetched_at=now,
        last_success_at=last_success,
        record_count=len(deduped),
        content_hash=content_hash,
        last_error="; ".join(f"{k}: {v}" for k, v in errors.items()) if errors else None,
    )
    for source in ("osv", "nvd"):
        count = sum(1 for r in deduped if r.get("source") == source)
        repo.update_intel_metadata(
            source,
            last_fetched_at=now,
            last_success_at=None if source in errors else now,
            record_count=count,
            last_error=errors.get(source),
        )

    products = len({r.get("product", "") for r in deduped})
    log(
        f"\n{'changed' if changed else 'unchanged'}: {len(deduped)} records across "
        f"{products} products" + (f" ({len(errors)} source error(s))" if errors else "")
    )
    return {
        "changed": changed,
        "records": len(deduped),
        "products": products,
        "errors": errors,
        "content_hash": content_hash,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Refresh the component CVE feed.")
    parser.add_argument("--only", default="", help="comma-separated product subset")
    parser.add_argument(
        "--no-seed", action="store_true", help="do not retain existing/stored records"
    )
    parser.add_argument(
        "--out", default="", help="legacy: write a feed JSON file instead of the DB "
        "(used to regenerate the bundled seed)",
    )
    parser.add_argument("--db-url", default="", help="override DAST_DATABASE_URL")
    args = parser.parse_args(argv)

    only = {p.strip() for p in args.only.split(",") if p.strip()} or None

    # Legacy JSON mode: regenerate a bundled seed file. Kept so the seed can still be
    # rebuilt; the default (no --out) is the DB-persisted refresh.
    if args.out:
        print("Refreshing component CVE intelligence → JSON…", flush=True)
        doc = build_feed(only=only, keep_seed=not args.no_seed)
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1, ensure_ascii=False)
        products = len({r["product"] for r in doc["records"]})
        print(f"\nWrote {len(doc['records'])} records across {products} products → {out}")
        return 0

    # DB mode (default): persist into the intelligence-feed table and record metadata.
    from storage import Database, Repository

    db = Database(args.db_url or None)
    repo = Repository(db)
    print("Refreshing component CVE intelligence → database…", flush=True)
    summary = refresh_feed(repo, only=only, keep_existing=not args.no_seed, verbose=True)
    if summary["errors"]:
        print(f"warning: some sources failed: {summary['errors']}", flush=True)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
