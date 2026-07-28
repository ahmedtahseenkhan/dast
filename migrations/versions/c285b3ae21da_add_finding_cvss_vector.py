"""add finding cvss vector

Stores the canonical CVSS v3.1 vector for each finding. The vector rather than the
score: it is the standard's own lossless representation and the score is derived
from it, so the two can never drift apart. See ``detection/cvss.py``.

Note on ``server_default``: the model declares ``default=""``, which is a
Python-side default applied by SQLAlchemy on insert. It does nothing for rows that
already exist, so adding this column NOT NULL without a *server* default would fail
on any populated ``findings`` table — the exact situation in every deployment that
has run a scan. The server default backfills existing rows with the empty string,
which ``from_vector`` reads back as "unscored".

Revision ID: c285b3ae21da
Revises: 79b2ed29cf51
Create Date: 2026-07-28

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'c285b3ae21da'
down_revision: Union[str, Sequence[str], None] = '79b2ed29cf51'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('cvss_vector', sa.String(length=64), nullable=False, server_default='')
        )


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_column('cvss_vector')
