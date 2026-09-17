"""Cloud storage bucket exposure — the "cloud storage buckets" misconfiguration item.

Object stores (S3 / GCS / Azure Blob) named after the target are a classic data-leak
vector when left publicly listable. Buckets live on the provider's hosts, not the
target's, so — like certificate-transparency discovery and DNS — this is a recon-layer
capability that reaches provider infrastructure directly, not through the web
scope-guard. It is deliberately conservative:

* Candidate names are derived **only** from the target's own domain label, so we probe
  the client's likely-owned buckets, not the whole namespace.
* Requests are read-only GETs, bounded in number, with a short timeout.
* Only a *publicly listable* bucket is a confident finding; a private-but-present
  bucket is reported at INFO for the tester to confirm ownership.

The pure classifier :func:`classify_bucket` is unit-testable without a network.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import httpx

from .psl import organisation_label


@dataclass(frozen=True)
class BucketFinding:
    provider: str
    bucket: str
    url: str
    status: str  # "public" | "present"
    detail: str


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


async def probe_cloud_storage(
    host: str, *, timeout: float = 5.0, concurrency: int = 8
) -> list[BucketFinding]:
    """Enumerate likely-owned buckets for ``host``. Never raises."""
    candidates = _candidate_names(host)
    if not candidates:
        return []
    targets = [(p, name, url) for name in candidates for (p, url) in _endpoints(name)]
    sem = asyncio.Semaphore(concurrency)
    findings: list[BucketFinding] = []
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        async def _guarded(provider: str, bucket: str, url: str) -> None:
            async with sem:
                hit = await _probe_one(client, provider, bucket, url)
            if hit is not None:
                findings.append(hit)

        await asyncio.gather(*(_guarded(p, n, u) for (p, n, u) in targets))
    # Public first, then present; stable by bucket name.
    return sorted(findings, key=lambda f: (f.status != "public", f.bucket, f.provider))


__all__ = ["BucketFinding", "classify_bucket", "probe_cloud_storage"]
