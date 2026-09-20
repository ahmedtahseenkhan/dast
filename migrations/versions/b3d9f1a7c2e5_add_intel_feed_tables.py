"""persisted component-CVE intelligence feed

* ``intel_cve_records``: the component→CVE feed that used to live only in the bundled
  ``components.json`` seed. One row per (component, cve, source): the fingerprint name
  a check emits, its ecosystem, OSV-style affected version ranges, severity/CVSS,
  advisory links, published/modified dates and provenance.
* ``intel_feed_meta``: per-source refresh bookkeeping (last fetched/succeeded, record
  count, content hash for idempotency, last error).

Additive and reversible. The seed JSON stays the offline fallback, loaded into the
table when it is empty, so air-gapped installs keep working.

Revision ID: b3d9f1a7c2e5
Revises: d5f8a3c1e7b4
Create Date: 2026-09-20

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b3d9f1a7c2e5"
down_revision: str | Sequence[str] | None = "d5f8a3c1e7b4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "intel_cve_records",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("component", sa.String(length=255), nullable=False),
        sa.Column("ecosystem", sa.String(length=64), nullable=True),
        sa.Column("cve", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), server_default="medium", nullable=False),
        sa.Column("cvss", sa.Float(), nullable=True),
        sa.Column("summary", sa.Text(), server_default="", nullable=False),
        sa.Column("ranges", sa.JSON(), nullable=True),
        sa.Column("reference_urls", sa.JSON(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("modified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source", sa.String(length=16), server_default="seed", nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("component", "cve", "source", name="uq_intel_component_cve_source"),
    )
    with op.batch_alter_table("intel_cve_records", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_intel_cve_records_component"), ["component"], unique=False
        )
        batch_op.create_index(batch_op.f("ix_intel_cve_records_cve"), ["cve"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_intel_cve_records_source"), ["source"], unique=False
        )

    op.create_table(
        "intel_feed_meta",
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("last_fetched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("record_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("source"),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("intel_feed_meta")
    with op.batch_alter_table("intel_cve_records", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_intel_cve_records_source"))
        batch_op.drop_index(batch_op.f("ix_intel_cve_records_cve"))
        batch_op.drop_index(batch_op.f("ix_intel_cve_records_component"))
    op.drop_table("intel_cve_records")
