"""add discovered host answer

Discovery may fetch the home page of a discovered host that someone has already
authorized for scanning, once per run, to rank it better (a sign-in form, a default
server page, a directory listing, a versioned Server header, plain HTTP only). What it
showed is kept on the host. Hosts nobody authorized are never fetched.

Revision ID: 5d1e0c7f3a92
Revises: be679d0e2803
Create Date: 2026-12-05

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '5d1e0c7f3a92'
down_revision: Union[str, Sequence[str], None] = 'be679d0e2803'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('discovered_hosts', schema=None) as batch_op:
        batch_op.add_column(sa.Column('answer', sa.JSON(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('discovered_hosts', schema=None) as batch_op:
        batch_op.drop_column('answer')
