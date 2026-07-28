"""add scan_logins (repairs pre-existing model/migration drift)

``ScanLoginRow`` has existed in ``storage/models.py`` since the initial commit but
was never given a migration. Dev and test never noticed: they use the zero-setup
``create_all`` path, which builds the table straight from the models. Production
does not — it sets ``DAST_SKIP_SCHEMA_CREATE=1`` and runs ``alembic upgrade head``,
so the table was simply absent and any authenticated scan (which persists its
encrypted login here so a worker can resume it) would fail against it.

This migration is a drift repair and is independent of the finding-evidence work
that follows it; it is split out so the two can be reasoned about separately.

Revision ID: b4e7a2c19d55
Revises: f7c3b1d84a92
Create Date: 2026-07-28

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'b4e7a2c19d55'
down_revision: Union[str, Sequence[str], None] = 'f7c3b1d84a92'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'scan_logins',
        sa.Column('scan_id', sa.String(length=64), nullable=False),
        sa.Column('ciphertext', sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ),
        sa.PrimaryKeyConstraint('scan_id'),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table('scan_logins')
