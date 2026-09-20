"""enterprise identity: sessions, lockout, MFA, SSO (OIDC/SAML), SCIM

* ``api_tokens``: ``kind`` (api|session|scim), ``expires_at``, ``last_used_at``,
  ``user_id``, ``scope`` (a session narrowed to MFA enrollment).
* ``users``: ``auth_source``, ``external_id``, ``email``, ``profile``, the
  encrypted TOTP secret and its state, lockout mirrors, ``break_glass`` and
  ``password_changed_at``.
* New tables: ``login_attempts`` (lockout keyed by username), ``mfa_recovery_codes``
  (hashed), ``sso_configs`` (encrypted), ``sso_requests`` (state / nonce / PKCE
  verifier or SAML request id, single use) and ``sso_exchange_codes`` (hashed,
  single use: the SSO redirect code and the MFA login challenge).

Every new column is nullable or has a server default, so it also applies to a
populated database and matches what the create_all reconciler adds.

Revision ID: c3d9e7a5f1b2
Revises: b8f2c6d4e1a9
Create Date: 2026-09-17

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c3d9e7a5f1b2"
down_revision: str | Sequence[str] | None = "b8f2c6d4e1a9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table("api_tokens", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("kind", sa.String(length=16), nullable=False, server_default="api")
        )
        batch_op.add_column(sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(
            sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(sa.Column("user_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("scope", sa.String(length=32), nullable=True))
        batch_op.create_index(batch_op.f("ix_api_tokens_user_id"), ["user_id"], unique=False)

    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("auth_source", sa.String(length=16), nullable=True, server_default="local")
        )
        batch_op.add_column(sa.Column("external_id", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("email", sa.String(length=320), nullable=True))
        batch_op.add_column(sa.Column("profile", sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column("mfa_secret_ciphertext", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("mfa_enabled", sa.Boolean(), nullable=True, server_default=sa.false())
        )
        batch_op.add_column(sa.Column("mfa_last_step", sa.Integer(), nullable=True))
        batch_op.add_column(
            sa.Column("failed_logins", sa.Integer(), nullable=True, server_default="0")
        )
        batch_op.add_column(
            sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column("break_glass", sa.Boolean(), nullable=True, server_default=sa.false())
        )
        batch_op.add_column(
            sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.create_index(batch_op.f("ix_users_external_id"), ["external_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_users_email"), ["email"], unique=False)

    op.create_table(
        "login_attempts",
        sa.Column("username", sa.String(length=255), nullable=False),
        sa.Column("failures", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("username"),
    )
    op.create_table(
        "mfa_recovery_codes",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("code_hash", sa.String(length=128), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("mfa_recovery_codes", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_mfa_recovery_codes_user_id"), ["user_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_mfa_recovery_codes_code_hash"), ["code_hash"], unique=False
        )
    op.create_table(
        "sso_configs",
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("config_ciphertext", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("kind"),
    )
    op.create_table(
        "sso_requests",
        sa.Column("id", sa.String(length=128), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("nonce", sa.String(length=255), nullable=True),
        sa.Column("pkce_verifier", sa.String(length=255), nullable=True),
        sa.Column("relay_state", sa.String(length=255), nullable=True),
        sa.Column("redirect", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("sso_requests", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_sso_requests_expires_at"), ["expires_at"], unique=False
        )
    op.create_table(
        "sso_exchange_codes",
        sa.Column("id", sa.String(length=128), nullable=False),
        sa.Column("purpose", sa.String(length=16), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("auth_source", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("sso_exchange_codes", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_sso_exchange_codes_expires_at"), ["expires_at"], unique=False
        )
    # Sessions minted before expiry existed are named "login:<user>" and would
    # otherwise live on as never-expiring API tokens: sign them out once.
    op.execute("DELETE FROM api_tokens WHERE name LIKE 'login:%'")


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("sso_exchange_codes", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_sso_exchange_codes_expires_at"))
    op.drop_table("sso_exchange_codes")
    with op.batch_alter_table("sso_requests", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_sso_requests_expires_at"))
    op.drop_table("sso_requests")
    op.drop_table("sso_configs")
    with op.batch_alter_table("mfa_recovery_codes", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_mfa_recovery_codes_code_hash"))
        batch_op.drop_index(batch_op.f("ix_mfa_recovery_codes_user_id"))
    op.drop_table("mfa_recovery_codes")
    op.drop_table("login_attempts")
    # Session and SCIM tokens have no meaning without their columns; drop them so
    # they do not survive the downgrade as unrestricted, never-expiring API tokens.
    op.execute("DELETE FROM api_tokens WHERE kind <> 'api'")
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_users_email"))
        batch_op.drop_index(batch_op.f("ix_users_external_id"))
        batch_op.drop_column("password_changed_at")
        batch_op.drop_column("break_glass")
        batch_op.drop_column("locked_until")
        batch_op.drop_column("failed_logins")
        batch_op.drop_column("mfa_last_step")
        batch_op.drop_column("mfa_enabled")
        batch_op.drop_column("mfa_secret_ciphertext")
        batch_op.drop_column("profile")
        batch_op.drop_column("email")
        batch_op.drop_column("external_id")
        batch_op.drop_column("auth_source")
    with op.batch_alter_table("api_tokens", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_api_tokens_user_id"))
        batch_op.drop_column("scope")
        batch_op.drop_column("user_id")
        batch_op.drop_column("last_used_at")
        batch_op.drop_column("expires_at")
        batch_op.drop_column("kind")
