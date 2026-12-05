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
    UniqueConstraint,
)
from sqlalchemy import false as sa_false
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
    # Ownership. All nullable: scans created before tenancy existed have no owner,
    # and a single-operator deployment never sets a workspace at all. Nullable is
    # also what lets the create_all reconciler add these to an existing table.
    owner: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    workspace_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    asset_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Per-scan request-rate ceiling; None means "the engine's default".
    rate_limit_rps: Mapped[float | None] = mapped_column(Float, nullable=True)
    # Scan configuration that used to ride in ``result["scan_config"]``. Nullable so
    # the create_all reconciler can add them to an existing table; a null means "a
    # row written before these columns existed" and readers fall back to the JSON.
    dynamic: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=False)
    allow_destructive: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True, default=False
    )
    profile: Mapped[str | None] = mapped_column(String(32), nullable=True, default="deep")
    # Regex path exclusions requested for this scan (merged into the host's scope
    # rule), kept so a re-run reapplies them.
    exclude_paths: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # The saved target this scan was started from (dashboard, schedule or CI), if any.
    saved_target_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # Summary of the API definition the scan imported (format, filename, counts) —
    # not secret, so plain JSON; the definition itself is in ``scan_api_definitions``.
    api_definition: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # "web" (crawl the site) or "api" (test only what the definition declares).
    # Nullable: rows written before this existed are web scans.
    site_type: Mapped[str | None] = mapped_column(String(16), nullable=True, default="web")
    # The operations the operator selected, as [{"method", "path"}]. Null or empty
    # means every operation the definition declares — which is what a scan created
    # before endpoint selection existed did.
    endpoint_filter: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # Origins beyond the seed's that this scan may reach (an SPA's API on another
    # port or subdomain), as "scheme://host[:port]". The scan is held to these, its
    # seed and its own auth endpoints (api/state.py ScanScope), not the global scope.
    additional_origins: Mapped[list | None] = mapped_column(JSON, nullable=True)
    #: Speed and limit settings that were set (api/schemas.py ScanSpeedIn: concurrency,
    #: browser_concurrency, time_limit_minutes, request_budget); null = defaults.
    speed: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    #: When the target may be scanned (scheduling/window.py); null = any time.
    window: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    #: For a retest: the scan whose open findings this one re-ran (api/state.py
    #: ``_retest_plan``). Its diff compares with that scan, and views that read a host's
    #: newest scan skip it, since it tested only those findings.
    retest_of: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    #: For a continuation: the stopped scan whose untested work this one carries on
    #: (``AppState._continue_plan``). Like a retest, never a later scan's baseline.
    continues: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    #: For a changed-pages-only scan: the scan it compares pages with (``AppState.
    #: _incremental_plan``). It attacks only new or changed pages, so like a retest it is
    #: never a later scan's baseline nor a host's "newest full scan".
    incremental_of: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # The scope rules and authorizations in force when the scan started:
    # {"recorded_at", "scope_rules", "authorizations"}. Written once, at the start, so
    # a report's audit attestation shows what authorized the test, not a later grant.
    # Null for scans from before it existed; reports then say so.
    attestation: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class ScanApiDefinitionRow(Base):
    """The API definition (OpenAPI / Postman / HAR) a scan imports, encrypted at rest.

    Kept per scan rather than as parsed inputs so a worker, a re-run or a retest
    re-parses exactly what the operator supplied. Encrypted because a Postman
    environment or a HAR capture routinely carries live tokens."""

    __tablename__ = "scan_api_definitions"
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("scans.id"), primary_key=True)
    format: Mapped[str] = mapped_column(String(16))
    ciphertext: Mapped[str] = mapped_column(Text)


class ScanTargetRow(Base):
    """A registered application or API with everything needed to scan it again
    unattended: seed URL, scan settings, credentials and API definition.

    Schedules and CI pipelines start scans from a target, so the login and the API
    definition are configured once rather than re-sent on every run. Credentials and
    the definition are encrypted at rest; the plain columns hold only what the
    dashboard lists and filters on."""

    __tablename__ = "scan_targets"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    seed_url: Mapped[str] = mapped_column(Text)
    owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    workspace_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    authorized_by: Mapped[str] = mapped_column(String(255), default="")
    notes: Mapped[str] = mapped_column(Text, default="", server_default="")
    max_depth: Mapped[int] = mapped_column(Integer, default=2)
    max_pages: Mapped[int] = mapped_column(Integer, default=50)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    dynamic: Mapped[bool] = mapped_column(Boolean, default=False)
    profile: Mapped[str] = mapped_column(String(32), default="deep")
    allow_destructive: Mapped[bool] = mapped_column(Boolean, default=False)
    rate_limit_rps: Mapped[float | None] = mapped_column(Float, nullable=True)
    exclude_paths: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # Which credential kinds are stored (e.g. ["login", "oauth"]) — never the secrets.
    auth_kinds: Mapped[list | None] = mapped_column(JSON, nullable=True)
    credentials_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    # API definition summary (format, filename, endpoint/input counts, updated_at).
    api_definition: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    api_definition_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    site_type: Mapped[str] = mapped_column(String(16), default="web", server_default="web")
    endpoint_filter: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # Origins beyond the seed's that this scan may reach (an SPA's API on another
    # port or subdomain), as "scheme://host[:port]". The scan is held to these, its
    # seed and its own auth endpoints (api/state.py ScanScope), not the global scope.
    additional_origins: Mapped[list | None] = mapped_column(JSON, nullable=True)
    #: Speed and limit settings that were set (api/schemas.py ScanSpeedIn: concurrency,
    #: browser_concurrency, time_limit_minutes, request_budget); null = defaults.
    speed: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    #: When the target may be scanned (scheduling/window.py); null = any time.
    window: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    #: A sign-in profile this target signs in with instead of its own credentials,
    #: resolved at each scan so rotating the profile's password reaches every target.
    sign_in_profile_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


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
    # "api" (created via /tokens; no expiry unless asked), "session" (minted by a
    # sign-in; always expires) or "scim" (only valid on /scim/v2/*). Server default
    # so the reconciler can add it to a populated table: existing rows are api tokens.
    kind: Mapped[str] = mapped_column(String(16), default="api", server_default="api")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The user a session belongs to, so role/disabled are read live and a user's
    # sessions can be listed and revoked together. Null for API and SCIM tokens.
    user_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # A narrowed session: "mfa_enroll" may only reach /me, /me/mfa/* and /logout
    # until the user enrolls a second factor. Null means unrestricted.
    scope: Mapped[str | None] = mapped_column(String(32), nullable=True)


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
    owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    workspace_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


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
    # Identity. Accounts provisioned by SSO or SCIM have an empty password_hash and
    # can never sign in with a password. Everything below is nullable or has a
    # server default so the create_all reconciler can add it to an existing table.
    auth_source: Mapped[str | None] = mapped_column(
        String(16), nullable=True, default="local", server_default="local"
    )  # local|oidc|saml|scim
    external_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    email: Mapped[str | None] = mapped_column(String(320), nullable=True, index=True)
    # SCIM name/displayName, kept verbatim so a PUT/GET round-trips.
    profile: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # TOTP secret, Fernet-encrypted. Present with mfa_enabled false = enrollment
    # pending confirmation.
    mfa_secret_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    mfa_enabled: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True, default=False, server_default=sa_false()
    )
    # Last accepted TOTP time step: a code is never accepted twice.
    mfa_last_step: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Mirrors of login_attempts for this username, for the admin user list.
    failed_logins: Mapped[int | None] = mapped_column(
        Integer, nullable=True, default=0, server_default="0"
    )
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # May still sign in with a password when DAST_SSO_ONLY is on (the way back in
    # when the IdP is down). Hidden from SCIM so the IdP cannot disable it.
    break_glass: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True, default=False, server_default=sa_false()
    )
    password_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class LoginAttemptRow(Base):
    """Failed sign-in counter keyed by *username*, not user id, so an unknown name
    is throttled and locked exactly like a real one — otherwise the lockout itself
    (a Retry-After on the sixth try) would reveal which usernames exist."""

    __tablename__ = "login_attempts"
    username: Mapped[str] = mapped_column(String(255), primary_key=True)
    failures: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    window_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MfaRecoveryCodeRow(Base):
    """One-time MFA recovery codes. Only a SHA-256 hash is stored; the codes carry
    80 bits of entropy, so a fast hash is not brute-forceable from a DB dump."""

    __tablename__ = "mfa_recovery_codes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String(64), index=True)
    code_hash: Mapped[str] = mapped_column(String(128), index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SsoConfigRow(Base):
    """SSO provider configuration (``oidc`` or ``saml``). The whole config is
    encrypted, because it carries the OIDC client secret."""

    __tablename__ = "sso_configs"
    kind: Mapped[str] = mapped_column(String(16), primary_key=True)
    config_ciphertext: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SsoRequestRow(Base):
    """A pending SSO round trip: OIDC state/nonce/PKCE verifier or a SAML
    AuthnRequest id. ``id`` is a hash of the state / request id; single use."""

    __tablename__ = "sso_requests"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))  # oidc|saml
    nonce: Mapped[str | None] = mapped_column(String(255), nullable=True)
    pkce_verifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    relay_state: Mapped[str | None] = mapped_column(String(255), nullable=True)
    redirect: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    used: Mapped[bool] = mapped_column(Boolean, default=False, server_default=sa_false())


class SsoExchangeCodeRow(Base):
    """Short-lived single-use codes that stand in for a session: the SSO redirect
    carries one instead of a token (``purpose`` "sso"), and a password sign-in of
    an MFA user returns one as the ``mfa_token`` (``purpose`` "mfa"). Hashed."""

    __tablename__ = "sso_exchange_codes"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    purpose: Mapped[str] = mapped_column(String(16))  # sso|mfa
    user_id: Mapped[str] = mapped_column(String(64))
    auth_source: Mapped[str] = mapped_column(String(16), default="local")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    used: Mapped[bool] = mapped_column(Boolean, default=False, server_default=sa_false())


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
    # Lifecycle. ``first_seen``/``last_seen`` are maintained by ``save_findings``
    # (not by triage actions), so a row here may exist for a finding nobody has
    # triaged yet — its status is then "new". Nullable because rows written before
    # these columns existed have no history to backfill from.
    assignee: Mapped[str | None] = mapped_column(String(255), nullable=True)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # When the SLA-breach notification went out for this fingerprint (once each).
    sla_notified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # The issue-tracker ticket opened for this finding, if any.
    ticket_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    ticket_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ticket_integration_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class FindingTriageHistoryRow(Base):
    """One row per triage write, so "who set this to accepted-risk, and when" is
    answerable after the fact. Append-only by contract; ``finding_triage`` holds the
    current state and this holds how it got there."""

    __tablename__ = "finding_triage_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    fingerprint: Mapped[str] = mapped_column(String(32), index=True)
    status: Mapped[str] = mapped_column(String(24))
    note: Mapped[str] = mapped_column(Text, default="")
    assignee: Mapped[str | None] = mapped_column(String(255), nullable=True)
    actor: Mapped[str] = mapped_column(String(255), default="")
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SuppressionRuleRow(Base):
    """A triage verdict generalised from one finding to every finding of the same
    shape — same check, host, templated path and (optionally) parameter. Applied to
    *new* findings when a scan finishes; see :mod:`reports.suppression`. Scoped to
    the workspace of the finding it was made from (NULL = workspace-less scans)."""

    __tablename__ = "suppression_rules"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    check_id: Mapped[str] = mapped_column(String(128), index=True)
    host: Mapped[str] = mapped_column(String(255))
    path_pattern: Mapped[str] = mapped_column(Text)
    param: Mapped[str | None] = mapped_column(String(255), nullable=True)
    location: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(24))  # false_positive | accepted_risk
    note: Mapped[str] = mapped_column(Text, default="")
    #: The fingerprint whose verdict this rule generalises — the audit trail back to
    #: the finding a person actually looked at.
    source_fingerprint: Mapped[str] = mapped_column(String(32))
    owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    workspace_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    #: Findings this rule has triaged, and when it last did — so a rule that matches
    #: far more than expected is visible, and a dead one can be retired.
    hits: Mapped[int] = mapped_column(Integer, default=0)
    last_matched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class RetestOutcomeRow(Base):
    """The result of re-probing one finding: still there, gone, or the probe itself
    failed. Keyed by fingerprint (not finding id) so the trail survives the scan
    that produced the original finding being deleted — ``scan_id`` is informational
    and deliberately not a foreign key for that reason."""

    __tablename__ = "retest_outcomes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    fingerprint: Mapped[str] = mapped_column(String(32), index=True)
    scan_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(16))  # still_present|absent|error
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    detail: Mapped[str] = mapped_column(Text, default="")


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
    # What, within one check at one place, the finding is about (a component, a header,
    # a directive). Part of the fingerprint when set, so it must round-trip: a reloaded
    # finding without it would come back under a different fingerprint than its triage
    # verdict. Empty for every row written before it existed, which is exactly right —
    # those were fingerprinted without one. See detection/aggregation.py.
    subject: Mapped[str] = mapped_column(String(255), default="", server_default="")


class WorkspaceRow(Base):
    """A tenancy boundary. Scans, campaigns, assets and schedules can belong to a
    workspace; membership (below) decides who may see them."""

    __tablename__ = "workspaces"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class WorkspaceMemberRow(Base):
    __tablename__ = "workspace_members"
    workspace_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("workspaces.id"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # viewer|operator|admin


class AssetRow(Base):
    """A host the organisation owns, with the context (environment, owner,
    criticality) that turns a finding into a prioritised ticket. Unique per host
    within a workspace; note SQL treats NULLs as distinct, so the constraint does
    not de-duplicate workspace-less assets — the repository checks that itself."""

    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("workspace_id", "host", name="uq_assets_workspace_host"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    workspace_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("workspaces.id"), nullable=True, index=True
    )
    host: Mapped[str] = mapped_column(String(255))
    environment: Mapped[str] = mapped_column(String(16), default="other")  # prod|staging|dev|other
    owner: Mapped[str] = mapped_column(String(255), default="")
    criticality: Mapped[str] = mapped_column(String(16), default="medium")  # low..critical
    tags: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ScheduleRow(Base):
    """A recurring scan definition. ``spec`` is the cron or interval expression as
    the user typed it; the scheduler parses it and writes ``next_run_at`` back, so
    picking due work is one indexed range query rather than re-evaluating every
    spec on each tick."""

    __tablename__ = "schedules"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    seed_url: Mapped[str] = mapped_column(Text)
    spec: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(16), default="cron")  # cron|interval
    max_depth: Mapped[int] = mapped_column(Integer, default=2)
    max_pages: Mapped[int] = mapped_column(Integer, default=50)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    dynamic: Mapped[bool] = mapped_column(Boolean, default=False)
    profile: Mapped[str] = mapped_column(String(32), default="")
    authorized_by: Mapped[str] = mapped_column(String(255), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    next_run_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    workspace_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Carried into every scan the schedule fires. Nullable for the reconciler; a
    # null ``allow_destructive`` reads as False.
    allow_destructive: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True, default=False
    )
    rate_limit_rps: Mapped[float | None] = mapped_column(Float, nullable=True)
    exclude_paths: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # Origins beyond the seed's that this scan may reach (an SPA's API on another
    # port or subdomain), as "scheme://host[:port]". The scan is held to these, its
    # seed and its own auth endpoints (api/state.py ScanScope), not the global scope.
    additional_origins: Mapped[list | None] = mapped_column(JSON, nullable=True)
    #: Speed and limit settings that were set (api/schemas.py ScanSpeedIn: concurrency,
    #: browser_concurrency, time_limit_minutes, request_budget); null = defaults.
    speed: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    #: When the target may be scanned (scheduling/window.py); null = any time.
    window: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # When set, each fired scan is built from this saved target — its credentials and
    # API definition included — rather than from the columns above.
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)


class SchedulerLeaseRow(Base):
    """A time-limited mutex in the database, so with several API replicas exactly
    one runs the scheduler loop. The holder renews before ``expires_at``; if it
    dies, the lease lapses and another replica takes over — no coordinator needed."""

    __tablename__ = "scheduler_leases"
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    holder: Mapped[str] = mapped_column(String(255))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ScanCredentialsRow(Base):
    """Non-form credentials for a queued scan (static auth headers, an OAuth
    client), encrypted exactly like ``scan_logins`` so the worker that picks the
    job up can authenticate without the API re-sending secrets over the queue."""

    __tablename__ = "scan_credentials"
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("scans.id"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(32))  # auth_headers|oauth
    ciphertext: Mapped[str] = mapped_column(Text)


class IntegrationSettingRow(Base):
    """An outbound notification target. ``config`` (webhook URLs, API tokens) is
    encrypted at rest; ``rules`` (which events, minimum severity, workspace) is
    plain JSON because it is not secret and the dispatcher filters on it."""

    __tablename__ = "integration_settings"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), index=True)  # see INTEGRATION_KINDS
    name: Mapped[str] = mapped_column(String(255), default="")
    config_ciphertext: Mapped[str] = mapped_column(Text)
    rules: Mapped[dict] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class TargetVerificationRow(Base):
    """Proof that whoever is scanning a host controls it: a token we issued, which
    they publish in DNS or at a well-known path and we check. Complements (does
    not replace) the operator's written authorization in ``authorizations``."""

    __tablename__ = "target_verifications"
    host: Mapped[str] = mapped_column(String(255), primary_key=True)
    token: Mapped[str] = mapped_column(String(128))
    method: Mapped[str] = mapped_column(String(16))  # dns-txt|http-file|manual
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ReportShareRow(Base):
    """A read-only link to one scan's report for someone without an account. Only the
    SHA-256 of the link token is stored; the token itself is shown once at creation.
    Deleted with its scan (see ``Repository.delete_scan``), so a share never outlives
    the report it points at."""

    __tablename__ = "report_shares"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(64), index=True)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    format: Mapped[str] = mapped_column(String(8))  # html|pdf|json
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_accessed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    access_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    note: Mapped[str] = mapped_column(Text, default="", server_default="")


class ReportScheduleRow(Base):
    """A recurring report email: the latest finished scan of a target (or asset),
    rendered and mailed through an ``email`` integration's SMTP settings."""

    __tablename__ = "report_schedules"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    workspace_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    asset_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cron: Mapped[str | None] = mapped_column(String(255), nullable=True)
    interval_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    format: Mapped[str] = mapped_column(String(8), default="pdf")  # pdf|html
    include_compliance: Mapped[bool] = mapped_column(Boolean, default=False)
    recipients: Mapped[list] = mapped_column(JSON, default=list)
    integration_id: Mapped[str] = mapped_column(String(64))
    include_share_link: Mapped[bool] = mapped_column(Boolean, default=False)
    share_expires_in_hours: Mapped[int] = mapped_column(Integer, default=168)
    only_if_changed: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    next_run_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # sent|skipped|failed
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The scan the last successful email reported on ("only if changed" diffs against it).
    last_scan_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ScanPolicyRow(Base):
    """A custom scan policy: the catalog checks it enables (api/policies.py).

    ``known`` is the catalog it was saved against, so a check added in a later
    release can be told apart from one the author turned off: with ``include_new``
    the new one is enabled, as built-in policies do. Organisation-wide, like the
    built-in policies it sits beside; scans, saved targets and schedules refer to it
    by ``id`` in their ``profile`` column."""

    __tablename__ = "scan_policies"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    base: Mapped[str | None] = mapped_column(String(32), nullable=True)
    checks: Mapped[list] = mapped_column(JSON, default=list)
    known: Mapped[list] = mapped_column(JSON, default=list)
    include_new: Mapped[bool] = mapped_column(Boolean, default=True)
    #: Which inputs the active pass attacks (detection/attack.py); null = every one.
    attack: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SignInProfileRow(Base):
    """A login shared by several targets — one SSO account for many apps, or the
    test account a group scan signs in with (api/state.py ``profile_scan_kwargs``).
    The credentials are encrypted at rest like a saved target's; ``hosts`` are the
    host patterns it may be used for, so a credential never reaches an unrelated host.
    Applied only where someone chose it, never by matching a URL on its own."""

    __tablename__ = "sign_in_profiles"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    hosts: Mapped[list] = mapped_column(JSON, default=list)
    credentials_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    auth_kinds: Mapped[list] = mapped_column(JSON, default=list)
    #: The login's non-secret parts (URL, username, browser), for the list and editor.
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DiscoveredHostRow(Base):
    """A host discovery found under a seed domain (certificate logs, DNS), kept between
    runs so an estate's list grows, records when each host was first and last seen, and
    remembers what the operator decided (``ignored``). Organisation-wide, like the
    settings that seed it (api/discovery.py)."""

    __tablename__ = "discovered_hosts"
    host: Mapped[str] = mapped_column(String(255), primary_key=True)
    root: Mapped[str] = mapped_column(String(255), index=True)
    sources: Mapped[list] = mapped_column(JSON, default=list)
    addresses: Mapped[list] = mapped_column(JSON, default=list)
    cname: Mapped[list] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    #: "new" or "ignored" (whether a target exists is read live, not stored).
    status: Mapped[str] = mapped_column(String(16), default="new")
    note: Mapped[str] = mapped_column(Text, default="")
    updated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: What its home page showed when discovery last fetched it (reports/exposure.py
    #: ``read_answer`` plus ``answered``/``checked_at``). Only an authorized host is
    #: ever fetched; None for every other.
    answer: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class SettingRow(Base):
    """Organisation-wide settings edited from the dashboard (e.g. report branding),
    keyed by name. Stored values override the matching environment variables."""

    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IntelCveRow(Base):
    """One component→CVE record of the vulnerability-intelligence feed.

    The persisted form of what used to live only in the bundled ``components.json``:
    the fingerprint name a check emits (``component``), its ecosystem, the affected
    version ranges (OSV-style ``introduced``/``fixed``/``last_affected`` dicts, in
    ``ranges``), the CVE id, severity/CVSS, dates, provenance (``source``) and the
    advisory links. Matching against a detected version reuses the pure logic in
    :mod:`detection.intel.feed`. Rows are unique per (component, cve, source) so the
    same CVE can arrive from more than one upstream without clobbering.

    All non-key columns are nullable or carry a server default so the ``create_all``
    reconciler in :mod:`storage.db` can add the table (and later columns) to an
    existing SQLite database with no migration.
    """

    __tablename__ = "intel_cve_records"
    __table_args__ = (
        UniqueConstraint("component", "cve", "source", name="uq_intel_component_cve_source"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    component: Mapped[str] = mapped_column(String(255), index=True)
    ecosystem: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cve: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(
        String(16), default="medium", server_default="medium"
    )
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="", server_default="")
    # OSV-style range dicts and advisory URLs. JSON so the flexible bits are not
    # over-normalised; nullable because a new column added to an existing table
    # cannot be NOT NULL without a server default (see storage/db.py).
    ranges: Mapped[list | None] = mapped_column(JSON, nullable=True, default=list)
    reference_urls: Mapped[list | None] = mapped_column(JSON, nullable=True, default=list)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    source: Mapped[str] = mapped_column(
        String(16), default="seed", server_default="seed", index=True
    )


class IntelFeedMetaRow(Base):
    """Per-source bookkeeping for the intelligence feed refresh job.

    One row per source ("osv", "nvd", "seed", and an aggregate "feed" row). The
    ``content_hash`` is what makes a refresh idempotent: re-running when the upstream
    is unchanged leaves the hash equal and writes nothing. ``last_error`` records a
    degraded (e.g. offline) run without ever crashing the app."""

    __tablename__ = "intel_feed_meta"
    source: Mapped[str] = mapped_column(String(32), primary_key=True)
    last_fetched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_success_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    record_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
