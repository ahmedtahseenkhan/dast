"""Cloud storage bucket exposure — the "cloud storage buckets" misconfiguration item.

Object stores (S3 / GCS / Azure Blob) named after the target are a classic data-leak
vector when left publicly listable. Buckets live on the provider's hosts, not the
target's, so — like certificate-transparency discovery and DNS — this is a recon-layer
capability that reaches provider infrastructure directly, not through the web
scope-guard. It is deliberately conservative:

* Candidates are the buckets the target's own pages and scripts refer to (found by the
  crawl, scanner/storage_refs.py) plus names derived from the target's own domain
  label — never the whole namespace.
* Bucket names are one global namespace, so a name derived from the label proves
  nothing about who owns the bucket: anyone can create ``acme-backup``. Only a bucket
  the target refers to is ``referenced``; the scan reports a guessed one as a note to
  confirm, never as the target's exposure.
* Requests are read-only GETs, bounded in number, with a short timeout.
* Only a *publicly listable* bucket is a confident finding; a private-but-present
  bucket is reported at INFO for the tester to confirm ownership.

The pure classifier :func:`classify_bucket` is unit-testable without a network.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from dataclasses import dataclass, replace

import httpx

from .psl import organisation_label


@dataclass(frozen=True)
class BucketFinding:
    provider: str
    bucket: str
    url: str
    status: str  # "public" | "present"
    detail: str
    #: The target's own pages or scripts refer to this bucket — the ownership link.
    referenced: bool = False


_SUFFIXES = (
    "", "-backup", "-backups", "-assets", "-static", "-media", "-dev", "-prod",
    "-data", "-uploads", "-files", "-public",
)


def _candidate_names(host: str) -> list[str]:
    """Bucket-name candidates from the organisation's own label.

    Resolved via the Public Suffix List: ``www.easypaisa.com.pk`` yields
    ``easypaisa``, not ``com`` — a ``com-*`` bucket belongs to someone else, and a
    "public bucket" finding against it would be a HIGH aimed at the wrong
    organisation. IP targets and bare hosts yield no candidates at all.
    """
    label = organisation_label(host)
    if not label:
        return []
    names = [f"{label}{sfx}" for sfx in _SUFFIXES]
    # De-dupe while preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _endpoints(bucket: str) -> list[tuple[str, str]]:
    """(provider, url) read-only listing endpoints for a candidate bucket name."""
    return [
        ("s3", f"https://{bucket}.s3.amazonaws.com/"),
        ("gcs", f"https://storage.googleapis.com/{bucket}/"),
        ("azure", f"https://{bucket}.blob.core.windows.net/{bucket}?restype=container&comp=list"),
    ]


def classify_bucket(
    provider: str, bucket: str, url: str, status: int, body: str
) -> BucketFinding | None:
    """Judge a bucket-listing response. None when the bucket is absent/irrelevant."""
    b = body or ""
    listable = (
        "<ListBucketResult" in b
        or "<EnumerationResults" in b
        or ("<?xml" in b[:64] and "<Contents" in b)
    )
    if status == 200 and listable:
        return BucketFinding(provider, bucket, url, "public",
                             "Bucket is publicly listable — its object inventory is exposed.")
    # Present but access-controlled: the provider says the bucket exists.
    if status in (401, 403) and ("AccessDenied" in b or "AuthenticationFailed" in b
                                 or "PublicAccessNotPermitted" in b):
        return BucketFinding(provider, bucket, url, "present",
                             "Bucket exists but denied listing — confirm ownership and policy.")
    return None


async def _probe_one(
    client: httpx.AsyncClient, provider: str, bucket: str, url: str
) -> BucketFinding | None:
    try:
        resp = await client.get(url)
    except Exception:  # noqa: BLE001 — any network error means "no evidence"
        return None
    return classify_bucket(provider, bucket, url, resp.status_code, resp.text)


#: At most this many referenced buckets are probed per scan.
MAX_REFERENCED = 10


async def probe_cloud_storage(
    host: str, *, referenced: Iterable[str] = (), timeout: float = 5.0, concurrency: int = 8
) -> list[BucketFinding]:
    """Probe the buckets the target refers to (``provider:bucket``, from the crawl) and
    the names derived from ``host``. Never raises."""
    refs = sorted({r.lower() for r in referenced if ":" in r})[:MAX_REFERENCED]
    targets = [(p, name, url) for name in _candidate_names(host) for (p, url) in _endpoints(name)]
    for ref in refs:
        provider, name = ref.split(":", 1)
        targets += [(p, name, url) for (p, url) in _endpoints(name) if p == provider]
    targets = list(dict.fromkeys(targets))
    if not targets:
        return []
    sem = asyncio.Semaphore(concurrency)
    findings: list[BucketFinding] = []
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        async def _guarded(provider: str, bucket: str, url: str) -> None:
            async with sem:
                hit = await _probe_one(client, provider, bucket, url)
            if hit is not None:
                findings.append(hit)

        await asyncio.gather(*(_guarded(p, n, u) for (p, n, u) in targets))
    findings = [replace(f, referenced=f"{f.provider}:{f.bucket}" in refs) for f in findings]
    # Public first, then present; stable by bucket name.
    return sorted(findings, key=lambda f: (f.status != "public", f.bucket, f.provider))


__all__ = ["BucketFinding", "classify_bucket", "probe_cloud_storage"]
