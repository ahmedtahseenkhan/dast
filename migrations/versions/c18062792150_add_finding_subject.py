"""add finding subject

What, within one check at one place, a finding is about: the component, the header,
the directive, the kind of secret. It joins the fingerprint when set, so that two
distinct things one check reports at one URL are no longer collapsed into one (see
``detection/aggregation.py``). It must round-trip, or a reloaded finding would come back
under a different fingerprint than the triage verdict recorded against it.

``server_default=''`` backfills existing rows with the empty string, which is exactly
how they were fingerprinted, so no existing fingerprint changes.

Revision ID: c18062792150
Revises: a3e8c5d1f7b2
Create Date: 2026-11-13

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'c18062792150'
down_revision: Union[str, Sequence[str], None] = 'a3e8c5d1f7b2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('subject', sa.String(length=255), nullable=False, server_default='')
        )


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_column('subject')
