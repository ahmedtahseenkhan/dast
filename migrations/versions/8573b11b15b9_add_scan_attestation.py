"""add scan attestation

The scope rules and authorizations in force when a scan started, recorded then. A
report's "audit attestation" / "Proof of testing" printed whatever was on file when the
report was rendered; a re-grant overwrites the record, so the attestation could
post-date the test (report-claims R32: a 20:50 grant shown for a 17:19 scan).

Nullable: scans from before this column have no record of it, and their reports say
the attestation was not recorded at scan time.

Revision ID: 8573b11b15b9
Revises: c18062792150
Create Date: 2026-11-13

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '8573b11b15b9'
down_revision: Union[str, Sequence[str], None] = 'c18062792150'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.add_column(sa.Column('attestation', sa.JSON(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.drop_column('attestation')
