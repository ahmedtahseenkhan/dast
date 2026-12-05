"""add speed and limit settings to scans, saved targets and schedules

How many tests a scan runs at once, how many pages its browser checks load at once,
its time limit and its request budget were deployment-wide environment settings. A
saved target or schedule now carries its own (api/schemas.py ScanSpeedIn), and the
scan records the ones it was started with. Nullable: null keeps the deployment's
defaults, as every existing row does.

Revision ID: 5427bb7abd2c
Revises: 903fa1e5624f
Create Date: 2026-12-05

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '5427bb7abd2c'
down_revision: Union[str, Sequence[str], None] = '903fa1e5624f'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLES = ('scans', 'scan_targets', 'schedules')


def upgrade() -> None:
    """Upgrade schema."""
    for table in _TABLES:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.add_column(sa.Column('speed', sa.JSON(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    for table in _TABLES:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.drop_column('speed')
