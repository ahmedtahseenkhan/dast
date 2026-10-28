"""Add suppression_rules.

A false-positive or accepted-risk verdict generalised from one finding to every
finding of the same shape (check, host, templated path, parameter), applied to new
findings as scans complete. A new table only; nothing existing changes.

Revision ID: a3e8c5d1f7b2
Revises: c7f4a2e8d915
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "a3e8c5d1f7b2"
down_revision = "c7f4a2e8d915"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "suppression_rules",
        sa.Column("id", sa.String(64), nullable=False),
        sa.Column("check_id", sa.String(128), nullable=False),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("path_pattern", sa.Text(), nullable=False),
        sa.Column("param", sa.String(255), nullable=True),
        sa.Column("location", sa.String(32), nullable=True),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("source_fingerprint", sa.String(32), nullable=False),
        sa.Column("owner", sa.String(64), nullable=True),
        sa.Column("workspace_id", sa.String(64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("hits", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_matched_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_suppression_rules_check_id", "suppression_rules", ["check_id"]
    )
    op.create_index(
        "ix_suppression_rules_workspace_id", "suppression_rules", ["workspace_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_suppression_rules_workspace_id", table_name="suppression_rules")
    op.drop_index("ix_suppression_rules_check_id", table_name="suppression_rules")
    op.drop_table("suppression_rules")
