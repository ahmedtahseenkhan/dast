"""saved scan targets and per-scan API definitions

* ``scan_targets``: a registered application or API with its scan settings,
  encrypted credentials and encrypted API definition, so schedules and CI pipelines
  can start fully configured scans by target id or name.
* ``scan_api_definitions``: the (encrypted) OpenAPI / Postman / HAR document a scan
  imports, re-parsed by the worker, a re-run or a retest.
* ``scans.saved_target_id`` / ``scans.api_definition``: which target a scan came
  from and a non-secret summary of the definition it imported.
* ``schedules.target_id``: a schedule that fires scans from a saved target.

Additive and reversible.

Revision ID: e9a2c4f6b1d3
Revises: b3d9f1a7c2e5
Create Date: 2026-09-22

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "e9a2c4f6b1d3"
down_revision: str | Sequence[str] | None = "b3d9f1a7c2e5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "scan_targets",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("seed_url", sa.Text(), nullable=False),
        sa.Column("owner", sa.String(length=64), nullable=True),
        sa.Column("workspace_id", sa.String(length=64), nullable=True),
        sa.Column("authorized_by", sa.String(length=255), nullable=False),
        sa.Column("notes", sa.Text(), server_default="", nullable=False),
        sa.Column("max_depth", sa.Integer(), nullable=False),
        sa.Column("max_pages", sa.Integer(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("dynamic", sa.Boolean(), nullable=False),
        sa.Column("profile", sa.String(length=32), nullable=False),
        sa.Column("allow_destructive", sa.Boolean(), nullable=False),
        sa.Column("rate_limit_rps", sa.Float(), nullable=True),
        sa.Column("exclude_paths", sa.JSON(), nullable=True),
        sa.Column("auth_kinds", sa.JSON(), nullable=True),
        sa.Column("credentials_ciphertext", sa.Text(), nullable=True),
        sa.Column("api_definition", sa.JSON(), nullable=True),
        sa.Column("api_definition_ciphertext", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("scan_targets", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_scan_targets_name"), ["name"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_scan_targets_workspace_id"), ["workspace_id"], unique=False
        )

    op.create_table(
        "scan_api_definitions",
        sa.Column("scan_id", sa.String(length=64), nullable=False),
        sa.Column("format", sa.String(length=16), nullable=False),
        sa.Column("ciphertext", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"]),
        sa.PrimaryKeyConstraint("scan_id"),
    )

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.add_column(sa.Column("saved_target_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("api_definition", sa.JSON(), nullable=True))
        batch_op.create_index(
            batch_op.f("ix_scans_saved_target_id"), ["saved_target_id"], unique=False
        )

    with op.batch_alter_table("schedules", schema=None) as batch_op:
        batch_op.add_column(sa.Column("target_id", sa.String(length=64), nullable=True))
        batch_op.create_index(batch_op.f("ix_schedules_target_id"), ["target_id"], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("schedules", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_schedules_target_id"))
        batch_op.drop_column("target_id")

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_scans_saved_target_id"))
        batch_op.drop_column("api_definition")
        batch_op.drop_column("saved_target_id")

    op.drop_table("scan_api_definitions")
    with op.batch_alter_table("scan_targets", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_scan_targets_workspace_id"))
        batch_op.drop_index(batch_op.f("ix_scan_targets_name"))
    op.drop_table("scan_targets")
