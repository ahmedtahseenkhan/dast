"""add scan windows, and continuation scans

A scan, saved target or schedule may carry a weekly window (scheduling/window.py): a
scan waits for it to open and stops when it closes. continues names the stopped
scan whose untested work a continuation scan carries on. Nullable: null is "any time"
and an ordinary scan.

Revision ID: 0a0cd16bb388
Revises: cdbb4cb0e909
Create Date: 2026-12-05

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '0a0cd16bb388'
down_revision: Union[str, Sequence[str], None] = 'cdbb4cb0e909'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLES = ('scans', 'scan_targets', 'schedules')


def upgrade() -> None:
    """Upgrade schema."""
    for table in _TABLES:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.add_column(sa.Column('window', sa.JSON(), nullable=True))
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.add_column(sa.Column('continues', sa.String(length=64), nullable=True))
        batch_op.create_index(batch_op.f('ix_scans_continues'), ['continues'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_scans_continues'))
        batch_op.drop_column('continues')
    for table in _TABLES:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.drop_column('window')
