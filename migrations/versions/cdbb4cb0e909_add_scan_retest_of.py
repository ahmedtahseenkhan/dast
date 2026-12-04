"""add retest_of to scans

A retest re-runs the checks of one scan's open findings, on their pages and inputs
only, with that scan's credentials. retest_of names that scan: the retest's diff
compares with it, and views that read a host's newest scan skip retests. Nullable:
every existing scan is an ordinary one.

Revision ID: cdbb4cb0e909
Revises: 5427bb7abd2c
Create Date: 2026-12-05

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'cdbb4cb0e909'
down_revision: Union[str, Sequence[str], None] = '5427bb7abd2c'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.add_column(sa.Column('retest_of', sa.String(length=64), nullable=True))
        batch_op.create_index(batch_op.f('ix_scans_retest_of'), ['retest_of'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_scans_retest_of'))
        batch_op.drop_column('retest_of')
