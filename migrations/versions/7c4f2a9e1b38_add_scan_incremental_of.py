"""add scan incremental_of

A changed-pages-only scan crawls the whole site but attacks only the pages that are new
or whose inputs changed since an earlier scan; this column names that scan. Like a
retest, it is never a later scan's baseline.

Revision ID: 7c4f2a9e1b38
Revises: 5d1e0c7f3a92
Create Date: 2026-12-05

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '7c4f2a9e1b38'
down_revision: Union[str, Sequence[str], None] = '5d1e0c7f3a92'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.add_column(sa.Column('incremental_of', sa.String(length=64), nullable=True))
        batch_op.create_index(batch_op.f('ix_scans_incremental_of'), ['incremental_of'],
                              unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_scans_incremental_of'))
        batch_op.drop_column('incremental_of')
