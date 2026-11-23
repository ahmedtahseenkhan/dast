"""add additional origins to scans, saved targets and schedules

Each scan is now held to its own origins instead of the global scope (a token from
one app's login reached any other authorized app). An SPA whose API is on another
port or subdomain names that origin per scan, so the scan, the saved target it came
from and a schedule that fires it each keep the list. Nullable: a row from before
this column reaches only its seed's origin and its auth endpoints.

Revision ID: e2b7c4a9d1f6
Revises: 8573b11b15b9
Create Date: 2026-11-23

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'e2b7c4a9d1f6'
down_revision: Union[str, Sequence[str], None] = '8573b11b15b9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLES = ('scans', 'scan_targets', 'schedules')


def upgrade() -> None:
    """Upgrade schema."""
    for table in _TABLES:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.add_column(sa.Column('additional_origins', sa.JSON(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    for table in _TABLES:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.drop_column('additional_origins')
