"""add custom scan policies

A scan policy chooses which catalog checks a scan runs (api/policies.py). Built-in
policies are computed in code; this table holds the ones people save. Scans, saved
targets and schedules already carry a policy id in their 32-character profile
column, so nothing else changes shape.

Revision ID: 903fa1e5624f
Revises: e2b7c4a9d1f6
Create Date: 2026-12-04

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '903fa1e5624f'
down_revision: Union[str, Sequence[str], None] = 'e2b7c4a9d1f6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'scan_policies',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('name', sa.String(length=120), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('base', sa.String(length=32), nullable=True),
        sa.Column('checks', sa.JSON(), nullable=False),
        sa.Column('known', sa.JSON(), nullable=False),
        sa.Column('include_new', sa.Boolean(), nullable=False),
        sa.Column('attack', sa.JSON(), nullable=True),
        sa.Column('created_by', sa.String(length=64), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table('scan_policies')
