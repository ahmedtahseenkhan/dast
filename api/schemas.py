"""Pydantic request/response models for the control-plane API."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, Field


def _compiles(pattern: str) -> str:
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid exclude_paths regex {pattern!r}: {exc}") from exc
    return pattern


ExcludePattern = Annotated[str, Field(min_length=1, max_length=500), AfterValidator(_compiles)]

_EXCLUDE_DESCRIPTION = (
    "Regex path exclusions (Python re.search against the URL path, max 50). Merged "
    "into the scope rule for the target's host, so they apply to that host's rule for "
    "ALL later scans too (scope is global per host). Exclusions always win."
)
# Validated at the edge so an out-of-range value is a 422, not a failed scan.
_RPS_DESCRIPTION = "Per-scan request-rate ceiling (requests/second, 0 < rps <= 100)."


class ScopeRuleIn(BaseModel):
    host: str = Field(..., examples=["app.example.com", "*.example.com"])
    schemes: list[str] = Field(default_factory=lambda: ["https"])
    ports: list[int] | None = None
    include_paths: list[str] = Field(default_factory=list)
    exclude_paths: list[str] = Field(default_factory=list)


class ScopeConfigIn(BaseModel):
    rules: list[ScopeRuleIn]


class ScopeRuleOut(BaseModel):
    host: str
    schemes: list[str]
    ports: list[int] | None
    include_paths: list[str]
    exclude_paths: list[str]


class ScopeConfigOut(BaseModel):
    rules: list[ScopeRuleOut]


class AuthorizeIn(BaseModel):
    target: str = Field(..., description="Host or URL to authorize for testing.")
    authorized_by: str = Field(..., description="Identity attesting authorization.")
    method: str = "manual-attestation"
    note: str = ""
    confirm: bool = Field(
        ...,
        description="Must be true. The explicit, visible authorization gate — "
        "the user affirms they are permitted to test this target.",
    )


class AuthorizationOut(BaseModel):
    target: str
    authorized_by: str
    authorized_at: datetime
    method: str
    note: str


class LoginIn(BaseModel):
    # All optional so "session cookie" mode can omit the form fields entirely.
    login_url: str = ""
    username_field: str = "username"
    password_field: str = "password"
    username: str = ""
    password: str = ""
    session_cookie: str | None = Field(
        default=None,
        description="Raw Cookie header from a logged-in browser (name=value; …). Reuses "
        "that session instead of form login — for OTP/2FA/SSO sites.",
    )
    extra_fields: dict[str, str] = Field(default_factory=dict)
    prefetch: bool = True
    csrf_field: str | None = Field(
        default=None, description="Hidden CSRF field name on the login form (e.g. user_token)."
    )
    cookies: dict[str, str] = Field(
        default_factory=dict, description="Cookies to set before login (e.g. security=low)."
    )
    verify_url: str | None = Field(
        default=None, description="Protected page fetched after login to judge success."
    )
    success_contains: str | None = None
    failure_contains: str | None = None


class OAuthIn(BaseModel):
    """OAuth2 machine-to-machine auth. The token endpoint's host must be in scope and
    authorized, like any request — it is usually a different host than the target."""

    token_url: str
    client_id: str
    grant: str = Field(
        default="client_credentials",
        description="One of: client_credentials, password, refresh_token.",
    )
    client_secret: str = ""
    scope: str | None = None
    username: str | None = None  # password grant
    password: str | None = None  # password grant
    refresh_token: str | None = None  # refresh_token grant
    use_basic_auth: bool = Field(
        default=False,
        description="Send client credentials as an HTTP Basic header instead of the body.",
    )


class QuickScanIn(BaseModel):
    """One-call scan: derive scope from the URL, record authorization, and start."""

    target_url: str
    authorized_by: str
    confirm: bool = Field(..., description="Must be true — the authorization attestation.")
    max_depth: int = Field(default=2, ge=0, le=10)
    # Same default as ScanStartIn and the dashboard form — one meaning of "a default
    # scan" whichever door it came through.
    max_pages: int = Field(default=50, ge=1, le=2000)
    active: bool = True
    dynamic: bool = False
    allow_destructive: bool = Field(
        default=False,
        description="Enable DESTRUCTIVE checks (default-credential login attempts, "
        "login-lockout bursting). Off by default; audit-logged when enabled.",
    )
    profile: Literal["light", "deep"] = Field(
        default="deep",
        description="Scan profile: 'light' (recon/config/passive, non-intrusive) or "
        "'deep' (full catalog, default).",
    )
    auth_headers: dict[str, str] | None = Field(
        default=None,
        description="Static auth headers sent on every request, e.g. "
        '{"Authorization": "Bearer …"} or {"X-API-Key": "…"}.',
    )
    login: LoginIn | None = None
    workspace_id: str | None = Field(
        default=None, description="Workspace the scan belongs to (caller must be a member)."
    )
    rate_limit_rps: float | None = Field(
        default=None, gt=0, le=100, description=_RPS_DESCRIPTION
    )
    exclude_paths: list[ExcludePattern] = Field(
        default_factory=list, max_length=50, description=_EXCLUDE_DESCRIPTION
    )
    override_verification: bool = Field(
        default=False,
        description="Admin only: scan an unverified host even when "
        "DAST_REQUIRE_TARGET_VERIFICATION is on. Audit-logged.",
    )


class ScanStartIn(BaseModel):
    seed_url: str
    max_depth: int = Field(default=2, ge=0, le=10)
    max_pages: int = Field(default=50, ge=1, le=2000)
    active: bool = Field(
        default=True,
        description="Run active (intrusive) checks. If false, passive checks only.",
    )
    dynamic: bool = Field(
        default=False,
        description="Use the Playwright JS-rendering crawler (needs the 'browser' extra).",
    )
    allow_destructive: bool = Field(
        default=False,
        description="Enable DESTRUCTIVE checks (default-credential login attempts, "
        "login-lockout bursting). Off by default; audit-logged when enabled.",
    )
    profile: str = Field(
        default="deep",
        description="Scan profile: 'light' (recon/config/passive, non-intrusive) or "
        "'deep' (full catalog, default).",
    )
    auth_headers: dict[str, str] | None = Field(
        default=None,
        description="Static auth headers sent on every request, e.g. "
        '{"Authorization": "Bearer …"} or {"X-API-Key": "…"}.',
    )
    login: LoginIn | None = None
    oauth: OAuthIn | None = None
    workspace_id: str | None = Field(
        default=None, description="Workspace the scan belongs to (caller must be a member)."
    )
    rate_limit_rps: float | None = Field(
        default=None, gt=0, le=100, description=_RPS_DESCRIPTION
    )
    exclude_paths: list[ExcludePattern] = Field(
        default_factory=list, max_length=50, description=_EXCLUDE_DESCRIPTION
    )
    override_verification: bool = Field(
        default=False,
        description="Admin only: scan an unverified host even when "
        "DAST_REQUIRE_TARGET_VERIFICATION is on. Audit-logged.",
    )


class ScheduleIn(BaseModel):
    target_url: str
    authorized_by: str
    confirm: bool = Field(..., description="Must be true — the authorization attestation.")
    cron: str | None = Field(default=None, description="5-field cron (UTC), e.g. '0 3 * * *'.")
    interval_seconds: int | None = Field(
        default=None, ge=60, description="Fixed interval instead of cron (>= 60s)."
    )
    max_depth: int = Field(default=2, ge=0, le=10)
    max_pages: int = Field(default=80, ge=1, le=2000)
    active: bool = True
    dynamic: bool = False
    allow_destructive: bool = Field(
        default=False,
        description="Run DESTRUCTIVE checks on every fired scan. Audit-logged.",
    )
    profile: Literal["light", "deep"] = "deep"
    rate_limit_rps: float | None = Field(
        default=None, gt=0, le=100, description=_RPS_DESCRIPTION
    )
    exclude_paths: list[ExcludePattern] = Field(
        default_factory=list, max_length=50, description=_EXCLUDE_DESCRIPTION
    )
    workspace_id: str | None = None
    override_verification: bool = False


class SchedulePatchIn(BaseModel):
    """Partial update; every field optional. Changing cron/interval recomputes
    ``next_run_at`` from now; re-enabling a schedule with a stale ``next_run_at``
    does the same so it does not fire immediately for every missed tick."""

    enabled: bool | None = None
    cron: str | None = None
    interval_seconds: int | None = Field(default=None, ge=60)
    max_depth: int | None = Field(default=None, ge=0, le=10)
    max_pages: int | None = Field(default=None, ge=1, le=2000)
    active: bool | None = None
    dynamic: bool | None = None
    profile: Literal["light", "deep"] | None = None
    allow_destructive: bool | None = None
    rate_limit_rps: float | None = Field(default=None, gt=0, le=100)
    exclude_paths: list[ExcludePattern] | None = Field(default=None, max_length=50)
    workspace_id: str | None = None


class ScheduleOut(BaseModel):
    id: str
    seed_url: str
    target: str | None
    cron: str | None
    interval_seconds: int | None
    enabled: bool
    next_run_at: datetime | None
    last_run_at: datetime | None
    max_depth: int = 2
    max_pages: int = 50
    active: bool = True
    dynamic: bool = False
    profile: str = "deep"
    allow_destructive: bool = False
    rate_limit_rps: float | None = None
    exclude_paths: list[str] = Field(default_factory=list)
    authorized_by: str = ""
    owner: str | None = None
    workspace_id: str | None = None
    created_at: datetime | None = None


class LoginSummaryOut(BaseModel):
    """The login config of a past scan, for pre-filling 'Edit & re-run'.

    SECRETS ARE DELIBERATELY EXCLUDED: no password and no session cookie is ever
    returned to the browser. They stay encrypted server-side (a plain re-run still
    uses them); the operator re-enters the secret when editing. ``mode`` tells the UI
    which field to ask for.
    """

    mode: str = "form"  # form | cookie
    login_url: str = ""
    username: str = ""
    username_field: str = "username"
    password_field: str = "password"
    csrf_field: str | None = None
    verify_url: str | None = None
    success_contains: str | None = None
    extra_fields: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)


class ScanOut(BaseModel):
    id: str
    target: str | None
    seed_url: str
    status: str
    max_depth: int = 2
    max_pages: int = 50
    active: bool = True
    dynamic: bool = False
    allow_destructive: bool = False
    profile: str = "deep"
    started_at: datetime | None = None
    finished_at: datetime | None = None
    result: dict | None = None
    error: str | None = None
    authorized_by: str = ""
    login: LoginSummaryOut | None = None
    owner: str | None = None
    workspace_id: str | None = None
    asset_id: str | None = None
    rate_limit_rps: float | None = None
    exclude_paths: list[str] = Field(default_factory=list)


class InjectableInputOut(BaseModel):
    url: str
    method: str
    location: str
    name: str
    example_value: str


TriageStatus = Literal["new", "confirmed", "false_positive", "accepted_risk", "fixed"]


class FindingOut(BaseModel):
    check_id: str
    title: str
    severity: str
    confidence: float
    cwe: str
    owasp: str
    target_url: str
    param: str | None
    location: str | None
    method: str
    evidence: dict
    remediation: str
    verified: bool
    fingerprint: str
    status: str = "new"
    # CVSS v3.1 base score/vector as declared by the check (0.0 / "" when unscored),
    # and STRIDE categories derived from the CWE — the same fields the reports carry.
    cvss_score: float = 0.0
    cvss_vector: str = ""
    stride: list[str] = Field(default_factory=list)
    # The sanitised proving request/response (None for blind / out-of-band findings),
    # a pasteable curl reproducing it, and reference links for the weakness class.
    transaction: dict | None = None
    curl: str | None = None
    references: list[str] = Field(default_factory=list)
    # Triage state for the fingerprint (from the triage map), next to ``status``.
    note: str = ""
    assignee: str | None = None
    due_at: datetime | None = None


class IssueOut(BaseModel):
    fingerprint: str
    check_id: str
    title: str
    severity: str
    cwe: str
    target_url: str
    param: str | None
    occurrences: int
    status: str
    note: str
    assignee: str | None = None
    due_at: datetime | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    age_days: int | None = None
    sla_breached: bool = False
    updated_by: str = ""
    updated_at: datetime | None = None
    scan_ids: list[str] = Field(default_factory=list)
    ticket_url: str | None = None
    ticket_key: str | None = None


class TriageIn(BaseModel):
    status: TriageStatus
    note: str = ""
    assignee: str | None = Field(
        default=None, description="Who owns remediation; \"\" clears the assignee."
    )
    due_at: datetime | None = Field(
        default=None,
        description="Remediation deadline — for accepted_risk, when the acceptance expires.",
    )


class TriageBulkIn(BaseModel):
    fingerprints: list[str] = Field(..., min_length=1, max_length=1000)
    status: TriageStatus | None = None
    note: str | None = None
    assignee: str | None = None
    due_at: datetime | None = None


class TriageBulkOut(BaseModel):
    updated: list[str]
    status: str | None = None


class TriageOut(BaseModel):
    fingerprint: str
    status: str
    note: str
    assignee: str | None = None
    due_at: datetime | None = None


class HistoryEntryOut(BaseModel):
    """One lifecycle event: a triage verdict (``kind="triage"``) or a retest
    (``kind="retest"``). Newest first."""

    kind: Literal["triage", "retest"]
    at: datetime
    status: str | None = None
    note: str = ""
    assignee: str | None = None
    actor: str = ""
    outcome: str | None = None
    detail: str = ""
    scan_id: str | None = None


class RetestOut(BaseModel):
    fingerprint: str
    retested: bool
    still_present: bool | None = None
    status: str | None = None
    reason: str | None = None
    regressed: bool = False


class AuditEventOut(BaseModel):
    event: str
    timestamp: datetime
    target: str | None
    detail: dict


Role = Literal["viewer", "operator", "admin"]


class TokenCreateIn(BaseModel):
    name: str = Field(default="", description="Human label for this token.")
    role: Role = Field(default="viewer", description="viewer | operator | admin")


class TokenOut(BaseModel):
    id: str
    name: str
    prefix: str
    role: str
    created_at: datetime


class TokenCreatedOut(BaseModel):
    id: str
    name: str
    prefix: str
    role: str
    token: str = Field(..., description="The secret — shown once, store it now.")


class DiscoverIn(BaseModel):
    """Passive asset discovery — certificate transparency + DNS. Touches no client host."""

    root: str = Field(..., description="Root domain, e.g. 'client.com'.")
    resolve: bool = Field(default=True, description="Resolve candidates over DNS.")
    max_hosts: int = Field(default=200, ge=1, le=2000)


class DiscoveredHostOut(BaseModel):
    host: str
    source: str
    addresses: list[str] = Field(default_factory=list)
    resolves: bool | None = None
    in_scope: bool = False
    authorized: bool = False


class DiscoverOut(BaseModel):
    root: str
    total: int
    live: int
    sources_used: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    hosts: list[DiscoveredHostOut] = Field(default_factory=list)


class PortScanIn(BaseModel):
    """Active network scan. Every host is scope- and authorization-checked first."""

    hosts: list[str] = Field(..., min_length=1, max_length=100)
    authorized_by: str
    confirm: bool = Field(..., description="Must be true — the authorization attestation.")
    ports: list[int] | None = Field(
        default=None, description="TCP ports; defaults to the common service set."
    )


class OpenPortOut(BaseModel):
    port: int
    protocol: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""
    sensitive: bool = False


class HostScanOut(BaseModel):
    host: str
    backend: str = ""
    error: str = ""
    open_ports: list[OpenPortOut] = Field(default_factory=list)


class PortScanOut(BaseModel):
    scanned: list[HostScanOut] = Field(default_factory=list)
    refused: list[str] = Field(default_factory=list)
    findings: list[FindingOut] = Field(default_factory=list)


class CampaignIn(BaseModel):
    """Scan a whole estate in one call — one scan per target, one rolled-up report."""

    name: str = Field(..., description="Engagement name, e.g. 'ACME Q3 external'.")
    client: str = Field(default="", description="Client/organisation name.")
    targets: list[str] = Field(..., min_length=1, max_length=200,
                               description="Target URLs — one scan each.")
    authorized_by: str
    confirm: bool = Field(..., description="Must be true — the authorization attestation.")
    max_depth: int = Field(default=2, ge=0, le=10)
    # Same default as ScanStartIn and the dashboard form — one meaning of "a default
    # scan" whichever door it came through.
    max_pages: int = Field(default=50, ge=1, le=2000)
    active: bool = True
    dynamic: bool = False
    allow_destructive: bool = False
    login: LoginIn | None = None
    workspace_id: str | None = None
    rate_limit_rps: float | None = Field(default=None, gt=0, le=100)
    override_verification: bool = False


class CampaignOut(BaseModel):
    id: str
    name: str
    client: str
    authorized_by: str
    created_at: datetime
    scan_ids: list[str]
    rollup: dict
    scans: list[ScanOut] = Field(default_factory=list)
    owner: str | None = None
    workspace_id: str | None = None


class LoginIn2(BaseModel):
    username: str
    password: str


class LoginResp(BaseModel):
    token: str = Field(..., description="API token for this session — send as Bearer.")
    role: str
    username: str


class UserIn(BaseModel):
    username: str
    password: str
    role: Role = Field(default="operator", description="viewer | operator | admin")


class UserOut(BaseModel):
    id: str
    username: str
    role: str
    disabled: bool = False
    created_at: datetime


# ------------------------------------------------------------- tenancy
WorkspaceRole = Literal["viewer", "operator", "admin"]


class WorkspaceIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)


class WorkspacePatchIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)


class WorkspaceOut(BaseModel):
    id: str
    name: str
    created_at: datetime


class WorkspaceMemberIn(BaseModel):
    role: WorkspaceRole = "viewer"


class WorkspaceMemberOut(BaseModel):
    workspace_id: str
    user_id: str
    role: str


AssetEnvironment = Literal["prod", "staging", "dev", "other"]
AssetCriticality = Literal["low", "medium", "high", "critical"]


class AssetIn(BaseModel):
    host: str = Field(..., min_length=1, max_length=255)
    environment: AssetEnvironment = "other"
    owner: str = Field(default="", description="Owning team/person (free text).")
    criticality: AssetCriticality = "medium"
    tags: list[str] = Field(default_factory=list)
    workspace_id: str | None = None


class AssetPatchIn(BaseModel):
    host: str | None = Field(default=None, min_length=1, max_length=255)
    environment: AssetEnvironment | None = None
    owner: str | None = None
    criticality: AssetCriticality | None = None
    tags: list[str] | None = None
    workspace_id: str | None = None


class AssetOut(BaseModel):
    id: str
    host: str
    environment: str
    owner: str
    criticality: str
    tags: list[str] = Field(default_factory=list)
    workspace_id: str | None = None
    created_at: datetime


# ------------------------------------------------- target ownership verification
VerificationMethod = Literal["dns-txt", "http-file"]


class VerificationIn(BaseModel):
    host: str = Field(..., description="Bare hostname (or URL; the host is extracted).")
    method: VerificationMethod = "dns-txt"


class VerificationOut(BaseModel):
    host: str
    method: str
    verified: bool
    verified_at: datetime | None = None
    verified_by: str | None = None
    created_at: datetime | None = None
    # Exactly what to publish. The token is shown so the operator can copy it.
    token: str
    dns_record: str
    http_url: str
    http_content: str
    instructions: str


class VerificationCheckOut(BaseModel):
    host: str
    method: str
    ok: bool
    detail: str
    verified: bool


# ------------------------------------------------------------- integrations
IntegrationKind = Literal[
    "slack", "webhook", "teams", "email", "jira", "github", "gitlab", "linear"
]


class IntegrationIn(BaseModel):
    """An outbound integration. Channel kinds (slack/webhook/teams/email) take
    ``rules`` = {events, min_severity, workspace_id}; tracker kinds
    (jira/github/gitlab/linear) take the tracker config (``provider`` is implied by
    ``kind``)."""

    kind: IntegrationKind
    name: str = Field(default="", max_length=255)
    config: dict[str, Any] = Field(default_factory=dict)
    rules: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class IntegrationPatchIn(BaseModel):
    """Partial update. ``config`` is merged key by key; a value sent back exactly as
    the redacted form the API returned keeps the stored secret."""

    name: str | None = Field(default=None, max_length=255)
    config: dict[str, Any] | None = None
    rules: dict[str, Any] | None = None
    enabled: bool | None = None


class IntegrationOut(BaseModel):
    id: str
    kind: str
    name: str
    config: dict[str, Any] | None = Field(
        default=None, description="Secrets redacted to their last 4 characters."
    )
    rules: dict[str, Any] = Field(default_factory=dict)
    enabled: bool
    created_at: datetime | None = None
    updated_at: datetime | None = None


class IntegrationTestOut(BaseModel):
    ok: bool
    detail: str = ""
    sent: int | None = None
    errors: list[str] = Field(default_factory=list)


class TicketIn(BaseModel):
    integration_id: str
    force: bool = Field(default=False, description="Open a new ticket even if one exists.")


class TicketOut(BaseModel):
    url: str
    key: str


class TicketSyncOut(BaseModel):
    checked: int = 0
    closed: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
