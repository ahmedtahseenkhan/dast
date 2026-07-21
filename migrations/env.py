"""Alembic environment — wired to the app's models and DAST_DATABASE_URL.

Run migrations with:  alembic upgrade head   (set DAST_DATABASE_URL first)
"""

from __future__ import annotations

import os

from alembic import context
from sqlalchemy import engine_from_config, pool

from storage.models import Base

config = context.config

# The DB URL comes from the app's env var, not alembic.ini, so migrations always
# target the same database the app uses.
_db_url = os.environ.get("DAST_DATABASE_URL", "sqlite:///./data/dast.db")
config.set_main_option("sqlalchemy.url", _db_url)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=_db_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=_db_url.startswith("sqlite"),  # ALTER support on SQLite
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=_db_url.startswith("sqlite"),
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
