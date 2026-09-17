"""add workspaces, assets and ownership columns

Tenancy. ``workspaces`` and ``workspace_members`` are the boundary; ``assets``
give a host the organisational context (environment, owner, criticality) that a
finding needs to become a prioritised ticket. Scans and campaigns gain ``owner``
and ``workspace_id`` so the API can filter what a caller may see, and scans also
gain ``asset_id`` and ``rate_limit_rps``.

Every added column is nullable: rows that predate tenancy have no owner, and a
single-operator deployment never sets a workspace at all. That is also what lets
the create_all reconciler in ``storage/db.py`` add them to an existing SQLite DB.

Revision ID: d4a7f1e3b9c2
Revises: c285b3ae21da
Create Date: 2026-09-17

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "d4a7f1e3b9c2"
down_revision: str | Sequence[str] | None = "c285b3ae21da"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "workspaces",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "workspace_members",
        sa.Column("workspace_id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"]),
        sa.PrimaryKeyConstraint("workspace_id", "user_id"),
    )
    op.create_table(
        "assets",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("workspace_id", sa.String(length=64), nullable=True),
        sa.Column("host", sa.String(length=255), nullable=False),
        sa.Column("environment", sa.String(length=16), nullable=False),
        sa.Column("owner", sa.String(length=255), nullable=False),
        sa.Column("criticality", sa.String(length=16), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "host", name="uq_assets_workspace_host"),
    )
    with op.batch_alter_table("assets", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_assets_workspace_id"), ["workspace_id"], unique=False)

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.add_column(sa.Column("owner", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("workspace_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("asset_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("rate_limit_rps", sa.Float(), nullable=True))
        batch_op.create_index(batch_op.f("ix_scans_owner"), ["owner"], unique=False)
        batch_op.create_index(batch_op.f("ix_scans_workspace_id"), ["workspace_id"], unique=False)

    with op.batch_alter_table("campaigns", schema=None) as batch_op:
        batch_op.add_column(sa.Column("owner", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("workspace_id", sa.String(length=64), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("campaigns", schema=None) as batch_op:
        batch_op.drop_column("workspace_id")
        batch_op.drop_column("owner")

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_scans_workspace_id"))
        batch_op.drop_index(batch_op.f("ix_scans_owner"))
        batch_op.drop_column("rate_limit_rps")
        batch_op.drop_column("asset_id")
        batch_op.drop_column("workspace_id")
        batch_op.drop_column("owner")

    with op.batch_alter_table("assets", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_assets_workspace_id"))
    op.drop_table("assets")
    op.drop_table("workspace_members")
    op.drop_table("workspaces")
