"""add finding proving transaction

Stores the sanitised request/response pair that proved each finding, so reports can
render the real exchange instead of reconstructing a plausible-looking one. See
``detection/evidence.py`` for the redaction and truncation applied before anything
reaches this column.

Nullable by design: blind checks prove via an out-of-band collaborator callback and
have no proving transaction, and rows written before this column existed have none
either.

Revision ID: 79b2ed29cf51
Revises: b4e7a2c19d55
Create Date: 2026-07-28 17:37:28.366663

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '79b2ed29cf51'
down_revision: Union[str, Sequence[str], None] = 'b4e7a2c19d55'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.add_column(sa.Column('transaction', sa.JSON(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_column('transaction')
