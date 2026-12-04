"""Alembic history matches the models, is reversible, and the create_all
reconciler adds the new nullable columns to a pre-tenancy database."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from storage import Database
from storage.models import Base

ROOT = Path(__file__).resolve().parents[1]


def _alembic(monkeypatch, db_path: Path) -> Config:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_DATABASE_URL", f"sqlite:///{db_path}")
    return Config(str(ROOT / "alembic.ini"))


def test_upgrade_head_matches_models_and_downgrade_is_clean(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    db_path = tmp_path / "m.db"
    cfg = _alembic(monkeypatch, db_path)
    command.upgrade(cfg, "head")

    engine = sa.create_engine(f"sqlite:///{db_path}")
    insp = sa.inspect(engine)
    live_tables = set(insp.get_table_names()) - {"alembic_version"}
    model_tables = set(Base.metadata.tables)
    assert live_tables == model_tables, (
        f"migrations and models drifted: only in migrations={live_tables - model_tables}, "
        f"only in models={model_tables - live_tables}"
    )
    for name, table in Base.metadata.tables.items():
        live_cols = {c["name"] for c in insp.get_columns(name)}
        model_cols = {c.name for c in table.columns}
        assert live_cols == model_cols, f"{name}: {live_cols ^ model_cols}"
    engine.dispose()

    command.downgrade(cfg, "base")
    engine = sa.create_engine(f"sqlite:///{db_path}")
    assert set(sa.inspect(engine).get_table_names()) <= {"alembic_version"}
    engine.dispose()

    command.upgrade(cfg, "head")  # and back up again: every step is re-runnable


def test_reconciler_adds_tenancy_and_lifecycle_columns_to_legacy_db(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """A database from before this change has scans/campaigns/finding_triage
    without the new columns. Opening it must add them (they are all nullable) and
    keep the rows."""
    from storage.models import (
        ApiTokenRow,
        CampaignRow,
        FindingTriageRow,
        ScanRow,
        ScheduleRow,
        UserRow,
    )

    added = {
        "scans": (ScanRow, ["owner", "workspace_id", "asset_id", "rate_limit_rps",
                            "dynamic", "allow_destructive", "profile", "exclude_paths"]),
        "campaigns": (CampaignRow, ["owner", "workspace_id"]),
        "finding_triage": (FindingTriageRow, ["assignee", "due_at", "first_seen", "last_seen",
                                              "sla_notified_at", "ticket_url", "ticket_key",
                                              "ticket_integration_id"]),
        "schedules": (ScheduleRow, ["allow_destructive", "rate_limit_rps", "exclude_paths"]),
        "api_tokens": (ApiTokenRow, ["kind", "expires_at", "last_used_at", "user_id", "scope"]),
        "users": (UserRow, ["auth_source", "external_id", "email", "profile",
                            "mfa_secret_ciphertext", "mfa_enabled", "mfa_last_step",
                            "failed_logins", "locked_until", "break_glass",
                            "password_changed_at"]),
    }
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    for table, (model, missing) in added.items():
        cols = [c.name for c in model.__table__.columns if c.name not in missing]
        conn.execute(f"CREATE TABLE {table} ({', '.join(f'{c} TEXT' for c in cols)})")
        conn.execute(
            f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join(['?'] * len(cols))})",
            ["legacy" for _ in cols],
        )
    conn.commit()
    conn.close()

    Database(f"sqlite:///{db_path}")

    conn = sqlite3.connect(db_path)
    for table, (_, missing) in added.items():
        live = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        assert set(missing) <= live, f"{table} missing {set(missing) - live}"
        assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 1
    # New tables were created alongside.
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"workspaces", "assets", "scheduler_leases", "scan_credentials",
            "integration_settings", "target_verifications", "finding_triage_history",
            "retest_outcomes", "login_attempts", "mfa_recovery_codes", "sso_configs",
            "sso_requests", "sso_exchange_codes", "report_shares",
            "report_schedules", "settings",
            "intel_cve_records", "intel_feed_meta",
            "scan_targets", "scan_api_definitions"} <= tables
    conn.close()


def test_head_is_the_discovered_host_answer_migration(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from alembic.script import ScriptDirectory

    cfg = _alembic(monkeypatch, tmp_path / "h.db")
    heads = ScriptDirectory.from_config(cfg).get_heads()
    assert heads == ["5d1e0c7f3a92"]


def test_scan_config_columns_fall_back_to_legacy_json_when_null() -> None:
    """Rows written before the scan-config columns existed (the reconciler adds them
    as NULL) keep their settings via ``result["scan_config"]``; rows with columns
    use the columns, and new scans no longer write the JSON key."""
    from datetime import UTC, datetime

    from api.state import SCAN_CONFIG_KEY, AppState

    state = AppState(audit_path=None)
    state.repo.create_scan({
        "id": "old", "seed_url": "https://a.example/", "target": "a.example",
        "status": "completed", "created_at": datetime.now(UTC),
        "result": {SCAN_CONFIG_KEY: {"dynamic": True, "allow_destructive": True,
                                     "profile": "light"}},
    })
    # As the reconciler leaves a pre-column row: the new columns are NULL.
    with state.repo._db.engine.begin() as conn:  # noqa: SLF001
        conn.exec_driver_sql(
            "UPDATE scans SET dynamic = NULL, allow_destructive = NULL, profile = NULL "
            "WHERE id = 'old'"
        )
    old = state.load_scan("old")
    assert (old.dynamic, old.allow_destructive, old.profile) == (True, True, "light")

    new = state.create_scan("https://a.example/", dynamic=True, profile="light")
    row = state.repo.get_scan(new.id)
    assert (row["dynamic"], row["allow_destructive"], row["profile"]) == (True, False, "light")
    assert SCAN_CONFIG_KEY not in (row["result"] or {})
    # Columns win over a stale JSON copy.
    state.repo.update_scan(new.id, result={SCAN_CONFIG_KEY: {"profile": "deep"}})
    assert state.load_scan(new.id).profile == "light"
