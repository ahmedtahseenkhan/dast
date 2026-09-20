"""The scheduled refresh job: persists fetched CVEs, is idempotent via the content
hash, degrades gracefully offline, and drives its fetch layer through an injectable
seam (proven both with fake fetchers and with respx over the real ``fetch_osv``).
"""

from __future__ import annotations

import httpx
import respx

from detection.intel import update as U
from storage import Database, Repository

# An OSV vuln for jQuery: affected < 3.5.0 (CVSS 6.1 → medium).
_OSV_JQUERY = {
    "id": "CVE-2020-11022",
    "summary": "jQuery cross-site scripting",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/6.1"}],
    "references": [{"url": "https://example.test/advisory"}],
    "affected": [{
        "package": {"name": "jquery", "ecosystem": "npm"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.2.0"}, {"fixed": "3.5.0"}]}],
    }],
}


def _repo() -> Repository:
    return Repository(Database("sqlite://"))


def _osv_ok(_ecosystem: str, package: str, **_kw) -> list[dict]:  # type: ignore[no-untyped-def]
    return [_OSV_JQUERY] if package == "jquery" else []


def _no_nvd(_cpe: str, **_kw) -> list[dict]:  # type: ignore[no-untyped-def]
    return []


def test_refresh_persists_records_and_metadata() -> None:
    repo = _repo()
    summary = U.refresh_feed(
        repo, only={"jQuery"}, fetch_osv=_osv_ok, fetch_nvd=_no_nvd, seed_records=[]
    )
    assert summary["changed"] and summary["records"] >= 1

    hits = repo.match_component_cves("jQuery", "1.8.3")
    assert hits and hits[0]["cve"] == "CVE-2020-11022"
    assert hits[0]["source"] == "osv" and hits[0]["severity"] == "medium"

    meta = repo.get_intel_metadata("feed")
    assert meta["content_hash"] and meta["record_count"] >= 1
    assert meta["last_error"] is None and meta["last_success_at"] is not None
    assert repo.get_intel_metadata("osv")["record_count"] >= 1


def test_refresh_is_idempotent_when_source_unchanged() -> None:
    repo = _repo()
    first = U.refresh_feed(
        repo, only={"jQuery"}, fetch_osv=_osv_ok, fetch_nvd=_no_nvd, seed_records=[]
    )
    count_after_first = repo.count_intel_records()
    second = U.refresh_feed(
        repo, only={"jQuery"}, fetch_osv=_osv_ok, fetch_nvd=_no_nvd, seed_records=[]
    )
    assert first["changed"] is True
    assert second["changed"] is False  # same content hash → no rewrite
    assert second["content_hash"] == first["content_hash"]
    assert repo.count_intel_records() == count_after_first


def test_refresh_degrades_gracefully_with_no_network() -> None:
    repo = _repo()
    seed = [{"product": "jQuery", "cve": "CVE-SEED", "severity": "high",
             "summary": "s", "ranges": [{"fixed": "3.5.0"}], "source": "seed"}]

    def boom(*_a, **_kw):  # type: ignore[no-untyped-def]
        raise httpx.ConnectError("no network")

    summary = U.refresh_feed(
        repo, only={"jQuery"}, fetch_osv=boom, fetch_nvd=_no_nvd, seed_records=seed
    )
    # Did not crash; the error is recorded and the seeded coverage is preserved.
    assert "osv" in summary["errors"]
    assert repo.match_component_cves("jQuery", "1.8.3")[0]["cve"] == "CVE-SEED"
    assert repo.get_intel_metadata("feed")["last_error"]


def test_refresh_keeps_existing_coverage_for_unrefreshed_products() -> None:
    repo = _repo()
    repo.upsert_intel_records([{
        "product": "nginx", "cve": "CVE-NGINX", "severity": "high", "summary": "n",
        "ranges": [{"fixed": "1.20.0"}], "source": "nvd",
    }])
    # Refresh only jQuery; nginx must survive untouched.
    U.refresh_feed(repo, only={"jQuery"}, fetch_osv=_osv_ok, fetch_nvd=_no_nvd, seed_records=[])
    assert repo.match_component_cves("nginx", "1.19.0")[0]["cve"] == "CVE-NGINX"
    assert repo.match_component_cves("jQuery", "1.8.3")


@respx.mock
def test_refresh_over_respx_uses_the_real_fetch_layer() -> None:
    repo = _repo()
    respx.post(U._OSV_URL).mock(
        return_value=httpx.Response(200, json={"vulns": [_OSV_JQUERY]})
    )
    # fetch_osv is the real httpx-backed function (intercepted by respx); NVD is
    # injected out so the test needs no NVD mock.
    summary = U.refresh_feed(repo, only={"jQuery"}, fetch_nvd=_no_nvd, seed_records=[])
    assert summary["changed"]
    assert repo.match_component_cves("jQuery", "1.8.3")[0]["cve"] == "CVE-2020-11022"
