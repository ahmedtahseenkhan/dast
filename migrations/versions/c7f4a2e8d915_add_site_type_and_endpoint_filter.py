"""Add site_type and endpoint_filter to scans and scan_targets.

An API scan is configured differently from a web scan — the definition is the attack
surface, there is nothing to crawl — so the scan records which kind it is, and which
of the definition's operations the operator chose to test. Both are nullable/defaulted
so every existing row reads as a web scan testing every operation, exactly as before.

Revision ID: c7f4a2e8d915
Revises: e9a2c4f6b1d3
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c7f4a2e8d915"
down_revision = "e9a2c4f6b1d3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("site_type", sa.String(16), nullable=True))
    op.add_column("scans", sa.Column("endpoint_filter", sa.JSON(), nullable=True))
    op.add_column(
        "scan_targets",
        sa.Column("site_type", sa.String(16), nullable=False, server_default="web"),
    )
    op.add_column("scan_targets", sa.Column("endpoint_filter", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("scan_targets", "endpoint_filter")
    op.drop_column("scan_targets", "site_type")
    op.drop_column("scans", "endpoint_filter")
    op.drop_column("scans", "site_type")
