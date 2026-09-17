"""add scan_credentials, integration_settings and target_verifications

Three small tables, one migration, because they ship together:

* ``scan_credentials`` — non-form credentials (auth headers, OAuth client) for a
  queued scan, encrypted at rest exactly like ``scan_logins``.
* ``integration_settings`` — outbound notification targets; the config (URLs,
  tokens) is encrypted, the routing rules are plain JSON.
* ``target_verifications`` — proof-of-control tokens for a host (DNS TXT / HTTP
  file / manual), complementing the written authorization record.

Revision ID: a7d1e4b8c2f6
Revises: f3b9a6c1d7e5
Create Date: 2026-09-17

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a7d1e4b8c2f6"
down_revision: str | Sequence[str] | None = "f3b9a6c1d7e5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "scan_credentials",
        sa.Column("scan_id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("ciphertext", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"]),
        sa.PrimaryKeyConstraint("scan_id"),
    )
    op.create_table(
        "integration_settings",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("config_ciphertext", sa.Text(), nullable=False),
        sa.Column("rules", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("integration_settings", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_integration_settings_kind"), ["kind"], unique=False
        )
    op.create_table(
        "target_verifications",
        sa.Column("host", sa.String(length=255), nullable=False),
        sa.Column("token", sa.String(length=128), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_by", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("host"),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("target_verifications")
    with op.batch_alter_table("integration_settings", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_integration_settings_kind"))
    op.drop_table("integration_settings")
    op.drop_table("scan_credentials")
