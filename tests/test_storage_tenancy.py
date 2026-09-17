"""Workspaces, membership, assets, and the owner/workspace columns on scans and
campaigns — the storage half of multi-tenancy."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from storage import Database, Repository


@pytest.fixture
def repo(tmp_path) -> Repository:  # type: ignore[no-untyped-def]
    return Repository(Database(f"sqlite:///{tmp_path}/t.db"))


def _scan(scan_id: str, **extra) -> dict:  # type: ignore[no-untyped-def]
    return {
        "id": scan_id,
        "seed_url": "https://x/",
        "target": "x",
        "status": "queued",
        "created_at": datetime.now(UTC),
        **extra,
    }


# ---------------------------------------------------------------- workspaces
def test_workspace_crud(repo: Repository) -> None:
    created = repo.create_workspace("ws1", "Acme")
    assert created["id"] == "ws1" and created["name"] == "Acme"
    assert created["created_at"].tzinfo is not None
    assert repo.get_workspace("ws1")["name"] == "Acme"
    assert repo.get_workspace("nope") is None
    repo.create_workspace("ws2", "Beta")
    assert [w["id"] for w in repo.list_workspaces()] == ["ws1", "ws2"]
    assert repo.update_workspace("ws1", "Acme Corp") is True
    assert repo.get_workspace("ws1")["name"] == "Acme Corp"
    assert repo.update_workspace("nope", "x") is False
    assert repo.delete_workspace("ws1") is True
    assert repo.delete_workspace("ws1") is False
    assert [w["id"] for w in repo.list_workspaces()] == ["ws2"]


def test_workspace_members(repo: Repository) -> None:
    repo.create_workspace("ws1", "Acme")
    repo.set_workspace_member("ws1", "u1", "viewer")
    repo.set_workspace_member("ws1", "u2", "admin")
    assert repo.list_workspace_members("ws1") == [
        {"workspace_id": "ws1", "user_id": "u1", "role": "viewer"},
        {"workspace_id": "ws1", "user_id": "u2", "role": "admin"},
    ]
    # upsert: same pk, new role
    repo.set_workspace_member("ws1", "u1", "operator")
    assert repo.list_workspace_members("ws1")[0]["role"] == "operator"
    assert repo.workspaces_for_user("u1") == [
        {"workspace_id": "ws1", "user_id": "u1", "role": "operator"}
    ]
    assert repo.remove_workspace_member("ws1", "u1") is True
    assert repo.remove_workspace_member("ws1", "u1") is False
    assert repo.workspaces_for_user("u1") == []
    with pytest.raises(ValueError):
        repo.set_workspace_member("ws1", "u3", "owner")


def test_delete_workspace_removes_members_and_detaches_assets(repo: Repository) -> None:
    repo.create_workspace("ws1", "Acme")
    repo.set_workspace_member("ws1", "u1", "admin")
    repo.create_asset("a1", "app.example.com", workspace_id="ws1")
    repo.create_scan(_scan("s1", workspace_id="ws1"))
    assert repo.delete_workspace("ws1") is True
    assert repo.workspaces_for_user("u1") == []
    assert repo.get_asset("a1")["workspace_id"] is None
    # The scan is not deleted with its tenant; it keeps the (now dangling) id.
    assert repo.get_scan("s1")["workspace_id"] == "ws1"


# -------------------------------------------------------------------- assets
def test_asset_crud(repo: Repository) -> None:
    repo.create_workspace("ws1", "Acme")
    a = repo.create_asset(
        "a1", "app.example.com", workspace_id="ws1", environment="prod",
        owner="team-web", criticality="high", tags=["pci", "public"],
    )
    assert a["tags"] == ["pci", "public"] and a["criticality"] == "high"
    assert repo.get_asset("a1")["environment"] == "prod"
    assert repo.find_asset("app.example.com", "ws1")["id"] == "a1"
    assert repo.find_asset("app.example.com") is None  # workspace-less lookup
    repo.create_asset("a2", "dev.example.com", environment="dev")  # no workspace
    assert [x["id"] for x in repo.list_assets()] == ["a1", "a2"]
    assert [x["id"] for x in repo.list_assets(workspace_id="ws1")] == ["a1"]
    assert repo.update_asset("a1", criticality="critical", tags=("pci",)) is True
    got = repo.get_asset("a1")
    assert got["criticality"] == "critical" and got["tags"] == ["pci"]
    assert repo.update_asset("nope", owner="x") is False
    with pytest.raises(ValueError):
        repo.update_asset("a1", id="other")
    with pytest.raises(ValueError):
        repo.update_asset("a1", environment="production")
    assert repo.delete_asset("a1") is True
    assert repo.delete_asset("a1") is False


def test_asset_unique_per_workspace_including_no_workspace(repo: Repository) -> None:
    repo.create_workspace("ws1", "Acme")
    repo.create_workspace("ws2", "Beta")
    repo.create_asset("a1", "app.example.com", workspace_id="ws1")
    with pytest.raises(ValueError):
        repo.create_asset("a1b", "app.example.com", workspace_id="ws1")
    # Same host in another workspace is a different asset.
    repo.create_asset("a2", "app.example.com", workspace_id="ws2")
    # SQL UNIQUE cannot police NULL workspace_id (NULLs never compare equal), so the
    # repository does — twice without a workspace must still be rejected.
    repo.create_asset("a3", "app.example.com")
    with pytest.raises(ValueError):
        repo.create_asset("a4", "app.example.com")
    with pytest.raises(ValueError):
        repo.create_asset("a5", "x", environment="qa")
    with pytest.raises(ValueError):
        repo.create_asset("a6", "y", criticality="urgent")


# --------------------------------------------------------------------- scans
def test_scan_ownership_columns_roundtrip_and_filter(repo: Repository) -> None:
    repo.create_scan(_scan("s1", owner="u1", workspace_id="ws1", asset_id="a1",
                           rate_limit_rps=2.5))
    repo.create_scan(_scan("s2", owner="u2", workspace_id="ws1"))
    repo.create_scan(_scan("s3"))  # pre-tenancy shape still accepted
    got = repo.get_scan("s1")
    assert got["owner"] == "u1" and got["workspace_id"] == "ws1"
    assert got["asset_id"] == "a1" and got["rate_limit_rps"] == 2.5
    legacy = repo.get_scan("s3")
    assert legacy["owner"] is None and legacy["workspace_id"] is None
    assert legacy["asset_id"] is None and legacy["rate_limit_rps"] is None

    assert [s["id"] for s in repo.list_scans()] == ["s1", "s2", "s3"]
    assert [s["id"] for s in repo.list_scans(workspace_id="ws1")] == ["s1", "s2"]
    assert [s["id"] for s in repo.list_scans(owner="u2")] == ["s2"]
    assert [s["id"] for s in repo.list_scans(workspace_id="ws1", owner="u1")] == ["s1"]
    assert repo.list_scans(workspace_id="other") == []


def test_campaign_ownership_columns(repo: Repository) -> None:
    now = datetime.now(UTC)
    repo.create_campaign("c1", "Q3", "Acme", "alice", ["s1"], now)  # legacy call
    repo.create_campaign("c2", "Q4", "Acme", "bob", [], now, owner="u1", workspace_id="ws1")
    assert repo.get_campaign("c1")["owner"] is None
    assert repo.get_campaign("c2")["owner"] == "u1"
    assert repo.get_campaign("c2")["workspace_id"] == "ws1"
    assert [c["id"] for c in repo.list_campaigns(workspace_id="ws1")] == ["c2"]
    assert [c["id"] for c in repo.list_campaigns(owner="u1")] == ["c2"]
    assert len(repo.list_campaigns()) == 2
