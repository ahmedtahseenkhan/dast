"""add finding lifecycle: triage assignee/dates, triage history, retest outcomes

``finding_triage`` holds the *current* verdict; it gains an assignee, a due date,
and first/last-seen stamps (maintained by ``save_findings``, not by triage
actions). ``finding_triage_history`` records every triage write so "who marked
this accepted-risk, and when" is answerable later. ``retest_outcomes`` records
each re-probe of a finding. Both are keyed by the cross-scan fingerprint, and
``retest_outcomes.scan_id`` is deliberately not a foreign key, so the trail
outlives the scan that produced the original finding.

Revision ID: e8c2d5f7a1b4
Revises: d4a7f1e3b9c2
Create Date: 2026-09-17

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e8c2d5f7a1b4"
down_revision: str | Sequence[str] | None = "d4a7f1e3b9c2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table("finding_triage", schema=None) as batch_op:
        batch_op.add_column(sa.Column("assignee", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("due_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        "finding_triage_history",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("fingerprint", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("assignee", sa.String(length=255), nullable=True),
        sa.Column("actor", sa.String(length=255), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("finding_triage_history", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_finding_triage_history_fingerprint"), ["fingerprint"], unique=False
        )

    op.create_table(
        "retest_outcomes",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("fingerprint", sa.String(length=32), nullable=False),
        sa.Column("scan_id", sa.String(length=64), nullable=True),
        sa.Column("outcome", sa.String(length=16), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("retest_outcomes", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_retest_outcomes_fingerprint"), ["fingerprint"], unique=False
        )


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("retest_outcomes", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_retest_outcomes_fingerprint"))
    op.drop_table("retest_outcomes")

    with op.batch_alter_table("finding_triage_history", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_finding_triage_history_fingerprint"))
    op.drop_table("finding_triage_history")

    with op.batch_alter_table("finding_triage", schema=None) as batch_op:
        batch_op.drop_column("last_seen")
        batch_op.drop_column("first_seen")
        batch_op.drop_column("due_at")
        batch_op.drop_column("assignee")
