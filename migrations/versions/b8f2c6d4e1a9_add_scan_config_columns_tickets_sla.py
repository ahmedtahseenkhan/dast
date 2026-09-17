"""scan config columns, schedule destructive/rate/exclusions, triage SLA + tickets

* ``scans``: ``dynamic``, ``allow_destructive``, ``profile`` (previously carried in
  ``result["scan_config"]``) and ``exclude_paths``.
* ``schedules``: ``allow_destructive``, ``rate_limit_rps``, ``exclude_paths`` so a
  fired scan carries the same settings.
* ``finding_triage``: ``sla_notified_at`` (SLA-breach notification sent once) and
  the tracker ticket (``ticket_url``, ``ticket_key``, ``ticket_integration_id``).

All nullable: existing rows have no value, and readers fall back (scan config to
the legacy JSON, a null flag to False).

Revision ID: b8f2c6d4e1a9
Revises: a7d1e4b8c2f6
Create Date: 2026-09-17

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b8f2c6d4e1a9"
down_revision: str | Sequence[str] | None = "a7d1e4b8c2f6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.add_column(sa.Column("dynamic", sa.Boolean(), nullable=True))
        batch_op.add_column(sa.Column("allow_destructive", sa.Boolean(), nullable=True))
        batch_op.add_column(sa.Column("profile", sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column("exclude_paths", sa.JSON(), nullable=True))
    with op.batch_alter_table("schedules", schema=None) as batch_op:
        batch_op.add_column(sa.Column("allow_destructive", sa.Boolean(), nullable=True))
        batch_op.add_column(sa.Column("rate_limit_rps", sa.Float(), nullable=True))
        batch_op.add_column(sa.Column("exclude_paths", sa.JSON(), nullable=True))
    with op.batch_alter_table("finding_triage", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("sla_notified_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(sa.Column("ticket_url", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("ticket_key", sa.String(length=255), nullable=True))
        batch_op.add_column(
            sa.Column("ticket_integration_id", sa.String(length=64), nullable=True)
        )


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("finding_triage", schema=None) as batch_op:
        batch_op.drop_column("ticket_integration_id")
        batch_op.drop_column("ticket_key")
        batch_op.drop_column("ticket_url")
        batch_op.drop_column("sla_notified_at")
    with op.batch_alter_table("schedules", schema=None) as batch_op:
        batch_op.drop_column("exclude_paths")
        batch_op.drop_column("rate_limit_rps")
        batch_op.drop_column("allow_destructive")
    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.drop_column("exclude_paths")
        batch_op.drop_column("profile")
        batch_op.drop_column("allow_destructive")
        batch_op.drop_column("dynamic")
