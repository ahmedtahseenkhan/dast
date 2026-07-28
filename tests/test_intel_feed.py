"""Vulnerability intelligence feed — version-range matching, parse, OSV ingest, override."""

from __future__ import annotations

import json

from detection.checks import KnownComponentsCheck
from detection.intel import (
    VersionRange,
    default_feed,
    ingest_osv,
    parse_feed,
    parse_version,
)
from detection.intel.feed import default_feed as _default_feed
from scanner.transport import HttpTransaction


def _tx(headers=None, text=""):  # type: ignore[no-untyped-def]
    return HttpTransaction("GET", "https://app/", 200,
                           {k.lower(): v for k, v in (headers or {}).items()}, text, 1.0)


# --------------------------------------------------------- version ranges
def test_range_introduced_and_fixed() -> None:
    r = VersionRange(introduced=parse_version("3.0.0"), fixed=parse_version("3.0.7"))
    assert r.contains(parse_version("3.0.0"))   # inclusive lower
    assert r.contains(parse_version("3.0.6"))
    assert not r.contains(parse_version("3.0.7"))  # exclusive upper
    assert not r.contains(parse_version("2.9.9"))


def test_range_fixed_only_means_everything_below() -> None:
    r = VersionRange(fixed=parse_version("3.5.0"))
    assert r.contains(parse_version("1.8.3")) and not r.contains(parse_version("3.5.0"))


def test_range_last_affected_inclusive() -> None:
    r = VersionRange(introduced=parse_version("2.4.49"), last_affected=parse_version("2.4.49"))
    assert r.contains(parse_version("2.4.49"))
    assert not r.contains(parse_version("2.4.50"))


# --------------------------------------------------------- feed parse + checksum
_FEED_DOC = {
    "version": "test.1", "updated_at": "2026-07-15",
    "records": [
        {"product": "jQuery", "cve": "CVE-X", "severity": "high", "summary": "x",
         "ranges": [{"fixed": "3.5.0"}]},
    ],
}


def test_parse_feed_indexes_and_matches() -> None:
    feed = parse_feed(_FEED_DOC)
    assert feed.version == "test.1" and feed.product_count == 1
    hits = feed.matches("jQuery", parse_version("1.8.3"))
    assert len(hits) == 1 and hits[0].cve == "CVE-X"
    assert feed.matches("jQuery", parse_version("3.6.0")) == []


def test_checksum_changes_with_content() -> None:
    a = parse_feed(_FEED_DOC).checksum
    doc2 = json.loads(json.dumps(_FEED_DOC))
    doc2["records"][0]["cve"] = "CVE-Y"
    b = parse_feed(doc2).checksum
    assert a and b and a != b  # tamper-evident


# --------------------------------------------------------- OSV ingest
def test_ingest_osv_maps_ranges_and_severity() -> None:
    osv = [{
        "id": "CVE-2019-10744",
        "summary": "Prototype pollution in lodash",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/.../7.3"}],
        "references": [{"url": "https://example/adv"}],
        "affected": [{
            "package": {"name": "lodash", "ecosystem": "npm"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.12"}]}],
        }],
    }]
    records = ingest_osv(osv)
    assert len(records) == 1
    rec = records[0]
    assert rec["product"] == "lodash" and rec["cve"] == "CVE-2019-10744"
    assert rec["severity"] == "high"  # score 7.3 → high
    assert rec["ranges"] == [{"fixed": "4.17.12"}]  # introduced "0" dropped

    # And the ingested records parse straight back into a usable feed.
    feed = parse_feed({"version": "osv", "records": records})
    assert feed.matches("lodash", parse_version("4.17.10"))


# --------------------------------------------------------- default feed + check
def test_default_feed_loads_bundled_seed() -> None:
    feed = default_feed()
    assert feed.records and feed.product_count >= 5
    assert feed.matches("Apache httpd", parse_version("2.4.49"))


def test_check_still_flags_apache_and_jquery() -> None:
    # Behaviour preserved after migrating the check onto the feed.
    apache = KnownComponentsCheck().inspect(_tx(headers={"Server": "Apache/2.4.49 (Debian)"}))
    assert apache and apache[0].severity == "critical"
    assert "CVE-2021-41773" in apache[0].evidence["critical_and_high"]

    jq = KnownComponentsCheck().inspect(_tx(text='<script src="/js/jquery-1.8.3.min.js"></script>'))
    assert jq and jq[0].evidence["product"] == "jQuery"

    # A fully-patched library reports nothing. (Server software is not asserted here:
    # new CVEs land continuously, so no httpd release stays permanently "clean".)
    clean = KnownComponentsCheck().inspect(
        _tx(text='<script src="/js/jquery-3.7.1.min.js"></script>')
    )
    assert clean == []


def test_check_flags_new_feed_products() -> None:
    # nginx + lodash were added to the feed/fingerprints in Phase E.
    ngx = KnownComponentsCheck().inspect(_tx(headers={"Server": "nginx/1.17.6"}))
    assert ngx and ngx[0].evidence["product"] == "nginx"


def test_env_override_swaps_feed(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    feed_file = tmp_path / "feed.json"
    feed_file.write_text(json.dumps({
        "version": "custom.1", "records": [
            {"product": "jQuery", "cve": "CVE-CUSTOM", "severity": "critical",
             "summary": "s", "ranges": [{"fixed": "99.0.0"}]},
        ],
    }))
    monkeypatch.setenv("DAST_INTEL_FEED", str(feed_file))
    _default_feed.cache_clear()
    try:
        feed = default_feed()
        assert feed.version == "custom.1"
        hits = feed.matches("jQuery", parse_version("3.7.1"))
        assert hits and hits[0].cve == "CVE-CUSTOM"
    finally:
        monkeypatch.delenv("DAST_INTEL_FEED", raising=False)
        _default_feed.cache_clear()  # restore the bundled feed for other tests
