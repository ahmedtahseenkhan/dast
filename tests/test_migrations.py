"""Schema-creation modes: create_all by default, skipped when migrations manage it."""

from __future__ import annotations

import sqlalchemy as sa

from storage import Database


def test_create_all_builds_schema_by_default(tmp_path) -> None:  # type: ignore[no-untyped-def]
    db = Database(f"sqlite:///{tmp_path}/a.db")
    tables = sa.inspect(db.engine).get_table_names()
    assert "scans" in tables and "api_tokens" in tables


def test_skip_schema_create_leaves_db_empty(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # With DAST_SKIP_SCHEMA_CREATE set, the app defers to Alembic — no tables are
    # created on connect (the operator runs `alembic upgrade head`).
    monkeypatch.setenv("DAST_SKIP_SCHEMA_CREATE", "1")
    db = Database(f"sqlite:///{tmp_path}/b.db")
    assert sa.inspect(db.engine).get_table_names() == []
