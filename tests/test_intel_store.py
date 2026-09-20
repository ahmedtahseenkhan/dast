"""Persisted intelligence feed: repository CRUD, the repo-backed feed accessor, and
the provider seam that makes ``default_feed`` read the DB first.

No network anywhere here — persistence and matching only.
"""

from __future__ import annotations

from datetime import UTC, datetime

from detection.intel import (
    default_feed,
    load_feed_from_repository,
    parse_version,
    set_feed_provider,
)
from storage import Database, Repository

_REC = {
    "product": "jQuery", "cve": "CVE-TEST", "severity": "high", "summary": "x",
    "ranges": [{"fixed": "3.5.0"}], "references": ["https://e/x"],
    "ecosystem": "npm", "source": "seed",
}
_REC2 = {
    "product": "Apache httpd", "cve": "CVE-OTHER", "severity": "critical", "summary": "y",
    "ranges": [{"introduced": "2.4.49", "last_affected": "2.4.49"}], "source": "nvd",
}


def _repo() -> Repository:
    return Repository(Database("sqlite://"))


def test_upsert_and_match_uses_feed_range_logic() -> None:
    repo = _repo()
    assert repo.upsert_intel_records([_REC, _REC2]) == 2

    recs = repo.get_intel_records("jQuery")
    assert len(recs) == 1 and recs[0]["product"] == "jQuery"

    hits = repo.match_component_cves("jQuery", "1.8.3")
    assert hits and hits[0]["cve"] == "CVE-TEST"
    # Fixed at 3.5.0 → a patched version matches nothing (same as feed.py).
    assert repo.match_component_cves("jQuery", "3.6.0") == []
    # last_affected is inclusive.
    assert repo.match_component_cves("Apache httpd", "2.4.49")
    assert repo.match_component_cves("Apache httpd", "2.4.50") == []


def test_upsert_is_keyed_and_idempotent() -> None:
    repo = _repo()
    repo.upsert_intel_records([_REC])
    # Same (component, cve, source) → update in place, not a duplicate row.
    repo.upsert_intel_records([_REC | {"severity": "critical"}])
    recs = repo.get_intel_records("jQuery")
    assert len(recs) == 1 and recs[0]["severity"] == "critical"
    assert repo.count_intel_records() == 1


def test_metadata_partial_update_roundtrip() -> None:
    repo = _repo()
    assert repo.get_intel_metadata("feed") is None
    now = datetime.now(UTC)
    repo.update_intel_metadata("feed", record_count=5, content_hash="abc", last_fetched_at=now)
    m = repo.get_intel_metadata("feed")
    assert m["record_count"] == 5 and m["content_hash"] == "abc"
    # A later partial update touches only what it passes.
    repo.update_intel_metadata("feed", last_error="boom")
    m = repo.get_intel_metadata("feed")
    assert m["last_error"] == "boom" and m["content_hash"] == "abc"
    assert isinstance(repo.get_intel_metadata(), list)


def test_seed_if_empty_then_noop() -> None:
    repo = _repo()
    assert repo.seed_intel_if_empty([_REC]) == 1
    assert repo.count_intel_records() == 1
    # Already populated → does nothing (never re-seeds over refreshed data).
    assert repo.seed_intel_if_empty([_REC, _REC2]) == 0
    assert repo.count_intel_records() == 1


def test_replace_records_swaps_the_table() -> None:
    repo = _repo()
    repo.upsert_intel_records([_REC])
    repo.replace_intel_records([_REC2])
    assert repo.count_intel_records() == 1
    assert repo.get_intel_records("jQuery") == []
    assert repo.get_intel_records("Apache httpd")


def test_load_feed_from_repo_falls_back_to_seed_then_uses_db() -> None:
    repo = _repo()
    # Empty table → the bundled seed feed (air-gapped installs keep working).
    seeded = load_feed_from_repository(repo)
    assert seeded.records and seeded.matches("Apache httpd", parse_version("2.4.49"))

    repo.upsert_intel_records([_REC])
    feed = load_feed_from_repository(repo)
    assert feed.version.startswith("db")
    hits = feed.matches("jQuery", parse_version("1.8.3"))
    assert hits and hits[0].cve == "CVE-TEST"


def test_provider_makes_default_feed_read_the_db_first() -> None:
    repo = _repo()
    repo.upsert_intel_records([_REC])
    set_feed_provider(lambda: load_feed_from_repository(repo))
    try:
        hits = default_feed().matches("jQuery", parse_version("1.8.3"))
        assert any(h.cve == "CVE-TEST" for h in hits)
    finally:
        set_feed_provider(None)  # restore the seed for other tests
    # Cleared → back to the bundled seed feed.
    assert default_feed().matches("Apache httpd", parse_version("2.4.49"))
