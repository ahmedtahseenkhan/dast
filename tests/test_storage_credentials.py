"""Encrypted-at-rest scan credentials and integration configs; target
ownership verification tokens."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from storage import Database, Repository
from storage.models import IntegrationSettingRow, ScanCredentialsRow


@pytest.fixture
def repo(tmp_path) -> Repository:  # type: ignore[no-untyped-def]
    r = Repository(Database(f"sqlite:///{tmp_path}/c.db"))
    r.create_scan({"id": "s1", "seed_url": "https://x/", "target": "x",
                   "status": "queued", "created_at": datetime.now(UTC)})
    return r


# ---------------------------------------------------------- scan credentials
def test_scan_credentials_encrypted_roundtrip(repo: Repository) -> None:
    assert repo.get_scan_credentials("s1") is None
    repo.save_scan_credentials("s1", "auth_headers",
                               {"headers": {"Authorization": "Bearer supersecrettoken"}})
    got = repo.get_scan_credentials("s1")
    assert got == {"kind": "auth_headers",
                   "payload": {"headers": {"Authorization": "Bearer supersecrettoken"}}}
    with repo._db.Session() as s:  # noqa: SLF001 — test peeks at storage
        row = s.get(ScanCredentialsRow, "s1")
        assert row is not None and "supersecrettoken" not in row.ciphertext

    # A second save replaces the first (one row per scan).
    repo.save_scan_credentials("s1", "oauth", {"client_id": "abc", "client_secret": "shh"})
    got = repo.get_scan_credentials("s1")
    assert got["kind"] == "oauth" and got["payload"]["client_secret"] == "shh"
    with pytest.raises(ValueError):
        repo.save_scan_credentials("s1", "basic", {})


def test_scan_credentials_removed_with_scan(repo: Repository) -> None:
    repo.save_scan_credentials("s1", "auth_headers", {"headers": {}})
    assert repo.delete_scan("s1") is True
    assert repo.get_scan_credentials("s1") is None
    assert repo.delete_scan_credentials("s1") is False


def test_scan_credentials_bulk_delete(repo: Repository) -> None:
    repo.save_scan_credentials("s1", "auth_headers", {"headers": {}})
    assert repo.delete_scans_by_status(["queued"]) == 1
    with repo._db.Session() as s:  # noqa: SLF001
        assert s.get(ScanCredentialsRow, "s1") is None


# ------------------------------------------------------------- integrations
def test_integration_crud_and_encryption(repo: Repository) -> None:
    t0 = datetime(2026, 5, 1, tzinfo=UTC)
    created = repo.create_integration(
        "i1", "slack", "sec-alerts", {"webhook_url": "https://hooks.slack.com/T/secretpath"},
        rules={"events": ["scan.finished"], "min_severity": "high", "workspace_id": None},
        created_at=t0,
    )
    assert created["config"]["webhook_url"].endswith("secretpath")
    assert created["created_at"] == t0 and created["updated_at"] == t0
    with repo._db.Session() as s:  # noqa: SLF001
        row = s.get(IntegrationSettingRow, "i1")
        assert "secretpath" not in row.config_ciphertext
        assert row.rules["min_severity"] == "high"  # rules are plain JSON

    got = repo.get_integration("i1")
    assert got["kind"] == "slack" and got["enabled"] is True
    assert got["config"] == {"webhook_url": "https://hooks.slack.com/T/secretpath"}
    assert got["rules"]["events"] == ["scan.finished"]
    assert repo.get_integration("nope") is None

    repo.create_integration("i2", "jira", "tickets", {"token": "t"}, enabled=False)
    assert [i["id"] for i in repo.list_integrations()] == ["i1", "i2"]
    assert [i["id"] for i in repo.list_integrations(kind="jira")] == ["i2"]
    assert [i["id"] for i in repo.list_integrations(enabled=True)] == ["i1"]
    assert repo.list_integrations(kind="jira")[0]["config"] == {"token": "t"}

    t1 = datetime(2026, 5, 2, tzinfo=UTC)
    assert repo.update_integration("i1", name="alerts", rules={"events": []}, enabled=False,
                                   updated_at=t1) is True
    got = repo.get_integration("i1")
    assert got["name"] == "alerts" and got["rules"] == {"events": []}
    assert got["enabled"] is False and got["updated_at"] == t1
    assert got["config"]["webhook_url"].endswith("secretpath"), "config untouched when None"
    assert repo.update_integration("i1", config={"webhook_url": "https://new"}) is True
    assert repo.get_integration("i1")["config"] == {"webhook_url": "https://new"}
    assert repo.update_integration("nope", name="x") is False
    assert repo.delete_integration("i1") is True
    assert repo.delete_integration("i1") is False
    with pytest.raises(ValueError):
        repo.create_integration("i3", "pagerduty", "x", {})


# -------------------------------------------------------------- verification
def test_target_verification_flow(repo: Repository) -> None:
    assert repo.get_verification("app.example.com") is None
    assert repo.is_verified("app.example.com") is False
    assert repo.mark_verified("app.example.com", "alice") is False, "no token issued"

    t0 = datetime(2026, 6, 1, tzinfo=UTC)
    issued = repo.issue_verification("app.example.com", "novascan-abc123", "dns-txt",
                                     created_at=t0)
    assert issued["token"] == "novascan-abc123" and issued["verified"] is False
    assert issued["verified_at"] is None and issued["created_at"] == t0
    assert repo.is_verified("app.example.com") is False

    assert repo.mark_verified("app.example.com", "dns-check", at=t0) is True
    got = repo.get_verification("app.example.com")
    assert got["verified"] is True and got["verified_by"] == "dns-check"
    assert got["verified_at"] == t0 and got["method"] == "dns-txt"
    assert repo.is_verified("app.example.com") is True
    assert [v["host"] for v in repo.list_verifications()] == ["app.example.com"]

    # Re-issuing a token invalidates the earlier proof.
    repo.issue_verification("app.example.com", "novascan-def456", "http-file")
    got = repo.get_verification("app.example.com")
    assert got["token"] == "novascan-def456" and got["method"] == "http-file"
    assert got["verified"] is False and got["verified_by"] is None
    assert repo.is_verified("app.example.com") is False

    with pytest.raises(ValueError):
        repo.issue_verification("x", "t", "email")
    assert repo.delete_verification("app.example.com") is True
    assert repo.delete_verification("app.example.com") is False
