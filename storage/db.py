"""Database engine/session setup.

One knob: ``DAST_DATABASE_URL``. Defaults to a local SQLite file; point it at a
Postgres URL in production and nothing else changes. For tests, an in-memory
SQLite URL uses a StaticPool so the schema and data persist across sessions within
a single process.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from .models import Base

DEFAULT_URL = "sqlite:///./data/dast.db"


def _is_memory(url: str) -> bool:
    return url in ("sqlite://", "sqlite:///:memory:")


class Database:
    def __init__(self, url: str | None = None) -> None:
        self.url = url or DEFAULT_URL
        connect_args: dict = {}
        kwargs: dict = {}
        if self.url.startswith("sqlite"):
            connect_args["check_same_thread"] = False
            if _is_memory(self.url):
                kwargs["poolclass"] = StaticPool
            else:
                # Ensure the parent directory exists for a file-backed SQLite DB.
                path = self.url.replace("sqlite:///", "", 1)
                Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(self.url, connect_args=connect_args, **kwargs)
        is_sqlite_file = self.url.startswith("sqlite") and not _is_memory(self.url)
        if is_sqlite_file:
            # A busy timeout (per connection) makes concurrent writers WAIT for the
            # lock instead of erroring — essential when the API and a worker process
            # share one SQLite file.
            @event.listens_for(self.engine, "connect")
            def _busy_timeout(dbapi_conn, _record):  # type: ignore[no-untyped-def]
                cur = dbapi_conn.cursor()
                cur.execute("PRAGMA busy_timeout=5000")
                cur.close()

        self.Session: sessionmaker[Session] = sessionmaker(
            bind=self.engine, expire_on_commit=False
        )
        if is_sqlite_file:
            # WAL is a persistent, DB-level setting — enable it once, not per
            # connection (setting it per connection races two processes into a lock).
            try:
                with self.engine.connect() as conn:
                    conn.exec_driver_sql("PRAGMA journal_mode=WAL")
            except Exception:  # noqa: BLE001 — best-effort; busy_timeout still applies
                pass
        # In production with Alembic managing the schema, set DAST_SKIP_SCHEMA_CREATE
        # and run `alembic upgrade head` instead. Dev/tests use create_all (no
        # migrations needed for a fresh DB).
        if not os.environ.get("DAST_SKIP_SCHEMA_CREATE"):
            self._create_all_resilient()
            self._add_missing_columns()

    def _add_missing_columns(self) -> None:
        """Add columns the models declare but an existing table lacks.

        ``create_all`` creates missing *tables*; it never touches a table that
        already exists, so a column added to a model is simply absent from any
        database provisioned before that change. That was harmless while the schema
        only ever grew by whole tables, and stopped being harmless the moment
        ``findings`` gained a column: an existing deployment upgrades the code, keeps
        its database, and every read fails with ``no such column: findings.transaction``
        — at request time, not at startup, which is the worst place to find out.

        Production is expected to run ``alembic upgrade head``; this is the safety net
        for the dev/compose path that provisions with ``create_all`` and therefore has
        no Alembic history to upgrade from.

        Deliberately **additive only**. It adds columns; it never drops, renames,
        retypes, or backfills. Anything beyond an additive change is a real migration
        and belongs in Alembic where it can be reviewed and rolled back. A column that
        is NOT NULL without a server default is skipped rather than guessed at — see
        the warning below.
        """
        from sqlalchemy import inspect
        from sqlalchemy.schema import CreateColumn

        inspector = inspect(self.engine)
        try:
            existing_tables = set(inspector.get_table_names())
        except OperationalError:  # pragma: no cover — unreachable DB reports itself
            return

        for table in Base.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue  # create_all just made it, with every column present
            live = {c["name"] for c in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in live:
                    continue
                if not column.nullable and column.server_default is None:
                    # ALTER TABLE ADD COLUMN ... NOT NULL with no server default fails
                    # on any table containing rows. Say so instead of emitting DDL that
                    # will error, and let Alembic handle it deliberately.
                    print(
                        f"warning: {table.name}.{column.name} is missing and cannot be "
                        f"added automatically (NOT NULL with no server default). "
                        f"Run 'alembic upgrade head'.",
                        file=sys.stderr,
                    )
                    continue
                ddl = CreateColumn(column).compile(self.engine).string
                with self.engine.begin() as conn:
                    conn.exec_driver_sql(f"ALTER TABLE {table.name} ADD COLUMN {ddl}")

    def _create_all_resilient(self) -> None:
        # Two processes (API + worker) may run create_all on a fresh SQLite file at
        # once; SQLITE_LOCKED isn't covered by busy_timeout, so retry. create_all is
        # idempotent (checkfirst), so the loser just finds the tables already made.
        for attempt in range(10):
            try:
                Base.metadata.create_all(self.engine)
                return
            except OperationalError:
                if attempt == 9:
                    raise
                time.sleep(0.3)
