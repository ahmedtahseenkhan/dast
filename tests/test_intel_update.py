"""NVD ingest transform + version parsing for the component intelligence feed.

Pure-transform tests only: no network. The ``fetch_*`` helpers own the I/O.
"""

from __future__ import annotations

from detection.intel import parse_version
from detection.intel.feed import VersionRange
from detection.intel.update import ingest_nvd

_APACHE_CPE = "cpe:2.3:a:apache:http_server"


def _nvd_item(cve_id: str, cpe_matches: list[dict], *, score: float = 9.8) -> dict:
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": f"Description for {cve_id}."}],
            "metrics": {
                "cvssMetricV31": [
                    {"cvssData": {"baseScore": score, "baseSeverity": "CRITICAL"}}
                ]
            },
            "references": [{"url": "https://example.test/advisory"}],
            "configurations": [{"nodes": [{"cpeMatch": cpe_matches}]}],
        }
    }


def test_ingest_nvd_parses_explicit_version_ranges() -> None:
    item = _nvd_item(
        "CVE-2017-3167",
        [
            {
                "vulnerable": True,
                "criteria": f"{_APACHE_CPE}:*:*:*:*:*:*:*",
                "versionStartIncluding": "2.4.0",
                "versionEndExcluding": "2.4.26",
            }
        ],
    )
    records = ingest_nvd([item], "Apache httpd", _APACHE_CPE)
    assert len(records) == 1
    rec = records[0]
    assert rec["product"] == "Apache httpd"
    assert rec["severity"] == "critical"
    assert rec["ranges"] == [{"introduced": "2.4.0", "fixed": "2.4.26"}]


def test_ingest_nvd_expands_enumerated_exact_versions() -> None:
    # NVD often lists each affected release as its own cpeMatch with no range.
    item = _nvd_item(
        "CVE-2017-3169",
        [
            {"vulnerable": True, "criteria": f"{_APACHE_CPE}:2.4.10:*:*:*:*:*:*"},
            {"vulnerable": True, "criteria": f"{_APACHE_CPE}:2.4.12:*:*:*:*:*:*"},
        ],
    )
    records = ingest_nvd([item], "Apache httpd", _APACHE_CPE)
    assert records[0]["ranges"] == [
        {"introduced": "2.4.10", "last_affected": "2.4.10"},
        {"introduced": "2.4.12", "last_affected": "2.4.12"},
    ]


def test_ingest_nvd_ignores_other_vendors_cpes() -> None:
    """A CVE in someone else's product that merely *also* lists Apache must not be
    attributed to Apache with that other product's version."""
    item = _nvd_item(
        "CVE-2007-4723",
        [
            {
                "vulnerable": True,
                "criteria": "cpe:2.3:a:someone_else:control_panel:4.3.4a:*:*:*:*:*:*:*",
            },
            # Apache listed with a wildcard version → no actionable version info.
            {"vulnerable": True, "criteria": f"{_APACHE_CPE}:*:*:*:*:*:*:*"},
        ],
    )
    assert ingest_nvd([item], "Apache httpd", _APACHE_CPE) == []


def test_ingest_nvd_skips_non_vulnerable_matches() -> None:
    item = _nvd_item(
        "CVE-2099-0001",
        [{"vulnerable": False, "criteria": f"{_APACHE_CPE}:2.4.99:*:*:*:*:*:*"}],
    )
    assert ingest_nvd([item], "Apache httpd", _APACHE_CPE) == []


def test_ingest_nvd_maps_score_to_severity() -> None:
    matches = [{"vulnerable": True, "criteria": f"{_APACHE_CPE}:2.4.1:*:*:*:*:*:*"}]
    for score, expected in ((9.8, "critical"), (7.5, "high"), (5.3, "medium"), (2.1, "low")):
        item = _nvd_item("CVE-2099-0002", matches, score=score)
        # baseSeverity in the fixture always says CRITICAL, so drop it to test the
        # score-derived path used when NVD omits the label.
        del item["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]["baseSeverity"]
        assert ingest_nvd([item], "Apache httpd", _APACHE_CPE)[0]["severity"] == expected


def test_openssl_letter_releases_are_ordered() -> None:
    """OpenSSL ships 1.0.1a…1.0.1u; collapsing them to (1,0,1) makes letter-scoped
    CVEs (Heartbleed) unmatchable."""
    assert parse_version("1.0.1f") < parse_version("1.0.1g")
    assert parse_version("1.0.1") < parse_version("1.0.1a")

    heartbleed = VersionRange(introduced=parse_version("1.0.1"), fixed=parse_version("1.0.1g"))
    assert heartbleed.contains(parse_version("1.0.1f"))  # vulnerable
    assert heartbleed.contains(parse_version("1.0.1"))
    assert not heartbleed.contains(parse_version("1.0.1g"))  # patched
    assert not heartbleed.contains(parse_version("1.0.2"))


def test_plain_semver_parsing_is_unchanged() -> None:
    assert parse_version("2.4.49") == (2, 4, 49)
    assert parse_version("3.4.1") == (3, 4, 1)
    assert parse_version("") == ()
