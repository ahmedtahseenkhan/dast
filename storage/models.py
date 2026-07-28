"""SQLAlchemy ORM models — the persistent schema.

Deliberately portable: only generic column types (String/Text/Integer/Float/
Boolean/DateTime/JSON) so the same models run on SQLite (dev) and Postgres (prod)
with no changes. JSON columns hold the flexible bits (scope rules, result summary,
finding evidence) that we don't want to over-normalize yet.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class ScopeConfigRow(Base):
    __tablename__ = "scope_config"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)  # singleton row id=1
    rules: Mapped[list] = mapped_column(JSON, default=list)


class AuthorizationRow(Base):
    __tablename__ = "authorizations"
    target: Mapped[str] = mapped_column(String(255), primary_key=True)
    authorized_by: Mapped[str] = mapped_column(String(255))
    authorized_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    method: Mapped[str] = mapped_column(String(64))
    note: Mapped[str] = mapped_column(Text, default="")


class ScanRow(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    seed_url: Mapped[str] = mapped_column(Text)
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(32), index=True)
    max_depth: Mapped[int] = mapped_column(Integer, default=2)
    max_pages: Mapped[int] = mapped_column(Integer, default=50)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class ScanLoginRow(Base):
    """Encrypted login config for a scan, so an authenticated scan can be re-run /
    resumed by a worker without asking for credentials again. Stored encrypted —
    the key comes from DAST_SECRET_KEY (or a per-deployment key file)."""

    __tablename__ = "scan_logins"
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("scans.id"), primary_key=True)
    ciphertext: Mapped[str] = mapped_column(Text)


class InputRow(Base):
    __tablename__ = "injectable_inputs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("scans.id"), index=True)
    url: Mapped[str] = mapped_column(Text)
    method: Mapped[str] = mapped_column(String(16))
    location: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(255))
    example_value: Mapped[str] = mapped_column(Text, default="")


class ApiTokenRow(Base):
    """A control-plane API token. Only the SHA-256 hash is stored — the plaintext
    secret is shown once at creation and never persisted."""

    __tablename__ = "api_tokens"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    prefix: Mapped[str] = mapped_column(String(16), default="")  # for display only
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # viewer|operator|admin
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CampaignRow(Base):
    """A named multi-target assessment — one client engagement covering many hosts.

    A campaign owns the scans it spawned (``scan_ids``) so findings across an entire
    estate roll up into a single client-level report, instead of one report per app.
    """

    __tablename__ = "campaigns"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    client: Mapped[str] = mapped_column(String(255), default="")
    authorized_by: Mapped[str] = mapped_column(String(255), default="")
    scan_ids: Mapped[str] = mapped_column(Text, default="[]")  # JSON list
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class UserRow(Base):
    """A human login account. The password is stored only as a salted PBKDF2 hash
    (never plaintext). Logging in mints a scoped API token — the credential the rest
    of the control plane already understands."""

    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    salt: Mapped[str] = mapped_column(String(64))
    role: Mapped[str] = mapped_column(String(16), default="operator")  # viewer|operator|admin
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    disabled: Mapped[bool] = mapped_column(default=False)


class OastInteractionRow(Base):
    """An out-of-band callback the target made to our collaborator. Persisted so a
    callback recorded by the API process is visible to a worker process polling for
    it — the fix that makes OOB detection work behind the task queue."""

    __tablename__ = "oast_interactions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token: Mapped[str] = mapped_column(String(64), index=True)
    method: Mapped[str] = mapped_column(String(16), default="GET")
    path: Mapped[str] = mapped_column(Text, default="/")
    remote_addr: Mapped[str] = mapped_column(String(64), default="")
    headers: Mapped[dict] = mapped_column(JSON, default=dict)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FindingTriageRow(Base):
    """Triage state keyed by a finding's cross-scan fingerprint, so a false-positive
    or accepted-risk verdict persists as the same vuln recurs in later scans."""

    __tablename__ = "finding_triage"
    fingerprint: Mapped[str] = mapped_column(String(32), primary_key=True)
    status: Mapped[str] = mapped_column(String(24), default="new", index=True)
    note: Mapped[str] = mapped_column(Text, default="")
    updated_by: Mapped[str] = mapped_column(String(255), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FindingRow(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("scans.id"), index=True)
    check_id: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    confidence: Mapped[float] = mapped_column(Float)
    cwe: Mapped[str] = mapped_column(String(32))
    owasp: Mapped[str] = mapped_column(String(64), default="")
    target_url: Mapped[str] = mapped_column(Text)
    param: Mapped[str | None] = mapped_column(String(255), nullable=True)
    location: Mapped[str | None] = mapped_column(String(32), nullable=True)
    method: Mapped[str] = mapped_column(String(16), default="GET")
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    remediation: Mapped[str] = mapped_column(Text, default="")
    verified: Mapped[bool] = mapped_column(Boolean, default=True)
    # The sanitised request/response pair that proved this finding (see
    # detection/evidence.py). Nullable: blind checks prove via an out-of-band
    # callback and legitimately have no proving transaction, and rows written
    # before this column existed have none either.
    transaction: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Canonical CVSS v3.1 vector. The vector rather than the score, because it is
    # the standard's own lossless form and the score is derivable from it — storing
    # both invites the two to drift apart.
    # server_default (not just default): a Python-side default does nothing for rows
    # that already exist, so without this the column cannot be added NOT NULL to a
    # populated table — by ALTER, by migration, or by the reconciler in db.py.
    cvss_vector: Mapped[str] = mapped_column(String(64), default="", server_default="")
