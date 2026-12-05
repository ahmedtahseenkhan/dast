"""add sign-in profiles

A login shared by several targets (one SSO account for many apps, or the account a
group scan signs in with), stored encrypted with the host patterns it may be used for.
A saved target may refer to one instead of holding its own credentials.

Revision ID: be679d0e2803
Revises: 039ec12a6819
Create Date: 2026-12-05

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'be679d0e2803'
down_revision: Union[str, Sequence[str], None] = '039ec12a6819'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'sign_in_profiles',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=120), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('hosts', sa.JSON(), nullable=False),
        sa.Column('credentials_ciphertext', sa.Text(), nullable=True),
        sa.Column('auth_kinds', sa.JSON(), nullable=False),
        sa.Column('summary', sa.JSON(), nullable=False),
        sa.Column('created_by', sa.String(length=64), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('scan_targets', schema=None) as batch_op:
        batch_op.add_column(sa.Column('sign_in_profile_id', sa.String(length=64), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('scan_targets', schema=None) as batch_op:
        batch_op.drop_column('sign_in_profile_id')
    op.drop_table('sign_in_profiles')
