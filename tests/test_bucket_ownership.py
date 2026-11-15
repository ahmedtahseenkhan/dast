"""A public bucket is the target's only when the target refers to it (audit RC8).

Bucket names are one global namespace. The bucket step guessed names from the
organisation's label and reported a publicly listable hit as HIGH 7.5 against the
target, though anyone can create ``acme-backup`` (checks-config-passive-recon.md).
The crawl now records the buckets the target's pages and scripts refer to; only those
are reported as the target's exposure.
"""

from __future__ import annotations

import httpx
import respx

import api.state as apistate
import recon.cloud_storage as cloud
from api.state import AppState
from scanner.crawler import CrawlConfig, Crawler
from scanner.http_engine import GuardedHttpEngine
from scanner.storage_refs import bucket_refs

LISTING = ('<?xml version="1.0"?><ListBucketResult><Contents><Key>a</Key></Contents>'
           "</ListBucketResult>")


def test_bucket_references_are_read_in_every_form() -> None:
    text = ('<img src="https://acme-assets.s3.amazonaws.com/logo.png">'
            ' https://s3.eu-west-1.amazonaws.com/acme-media/x.jpg'
            ' https://storage.googleapis.com/acme-static/a.js'
            ' https://firebasestorage.googleapis.com/v0/b/acme-app.appspot.com/o/x'
            ' https://acmeprod.blob.core.windows.net/c/d')
    assert bucket_refs(text) == {"s3:acme-assets", "s3:acme-media", "gcs:acme-static",
                                 "gcs:acme-app.appspot.com", "azure:acmeprod"}
    # An object key is not a second bucket, and a regional endpoint is not one at all.
    assert bucket_refs("https://s3.eu-west-1.amazonaws.com/ s3.amazonaws.com") == set()


@respx.mock
async def test_the_crawl_records_the_buckets_a_page_loads_from(manager) -> None:  # type: ignore[no-untyped-def]
    respx.get("https://app.example.com/").mock(return_value=httpx.Response(
        200, headers={"content-type": "text/html"},
        text='<html><img src="https://acme-assets.s3.amazonaws.com/logo.png"></html>'))
    manager.authorize("app.example.com", authorized_by="tester@corp")
    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=0, max_pages=1)).crawl(
            "https://app.example.com/")
    assert result.storage_refs == ["s3:acme-assets"]


async def test_a_referenced_bucket_is_probed_and_marked_as_the_targets() -> None:
    with respx.mock(assert_all_called=False) as mock:
        for url in ("https://prod-images-7731.s3.amazonaws.com/", "https://acme.s3.amazonaws.com/"):
            mock.get(url).mock(return_value=httpx.Response(200, text=LISTING))
        mock.get(url__regex=r".*").mock(return_value=httpx.Response(404))  # every other name
        found = {b.bucket: b.referenced for b in await cloud.probe_cloud_storage(
            "www.acme.com", referenced=["s3:prod-images-7731"])}
    # No label-derived guess yields "prod-images-7731": it was probed because the page
    # loads from it. "acme" was guessed, and nothing ties it to the target.
    assert found == {"prod-images-7731": True, "acme": False}


async def test_only_a_referenced_public_bucket_is_a_high(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def probe(host, *, referenced=()):  # type: ignore[no-untyped-def]
        assert "s3:acme-assets" in set(referenced)
        return [cloud.BucketFinding("s3", "acme-assets", "https://acme-assets.s3.amazonaws.com/",
                                    "public", "listable", referenced=True),
                cloud.BucketFinding("s3", "acme", "https://acme.s3.amazonaws.com/", "public",
                                    "listable", referenced=False)]

    monkeypatch.setattr(apistate, "probe_cloud_storage", probe)
    st = AppState(audit_path=None)
    record = apistate.ScanRecord(id="s1", target="www.acme.com", seed_url="https://www.acme.com/")
    record.storage_refs = ["s3:acme-assets"]
    out = {f.evidence["bucket"]: f for f in await st._cloud_storage_findings(record)}
    assert (out["acme-assets"].severity, out["acme-assets"].kind) == ("high", "vulnerability")
    guessed = out["acme"]
    assert (guessed.severity, guessed.kind, guessed.cvss_score) == ("info", "note", 0.0)
    assert "ownership not established" in guessed.title
    assert "may belong to anyone" in guessed.evidence["verification"]
