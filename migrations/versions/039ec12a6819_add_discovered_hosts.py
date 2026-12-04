"""add discovered hosts

Discovery (certificate logs and DNS under seed domains) used to be a one-off listing on
each report. The hosts it finds are now kept: first and last seen, their DNS, and the
operator's verdict (ignored or not), so the estate list grows between runs and is
ranked by exposure (reports/exposure.py).

Revision ID: 039ec12a6819
Revises: 0a0cd16bb388
Create Date: 2026-12-05

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '039ec12a6819'
down_revision: Union[str, Sequence[str], None] = '0a0cd16bb388'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'discovered_hosts',
        sa.Column('host', sa.String(length=255), nullable=False),
        sa.Column('root', sa.String(length=255), nullable=False),
        sa.Column('sources', sa.JSON(), nullable=False),
        sa.Column('addresses', sa.JSON(), nullable=False),
        sa.Column('cname', sa.JSON(), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('note', sa.Text(), nullable=False),
        sa.Column('updated_by', sa.String(length=64), nullable=True),
        sa.PrimaryKeyConstraint('host'),
    )
    op.create_index(op.f('ix_discovered_hosts_root'), 'discovered_hosts', ['root'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_discovered_hosts_root'), table_name='discovered_hosts')
    op.drop_table('discovered_hosts')
