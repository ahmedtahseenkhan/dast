"""Pydantic request/response models for the control-plane API."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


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
    max_pages: int = Field(default=80, ge=1, le=2000)
    active: bool = True
    dynamic: bool = False
    allow_destructive: bool = Field(
        default=False,
        description="Enable DESTRUCTIVE checks (default-credential login attempts, "
        "login-lockout bursting). Off by default; audit-logged when enabled.",
    )
    auth_headers: dict[str, str] | None = Field(
        default=None,
        description="Static auth headers sent on every request, e.g. "
        '{"Authorization": "Bearer …"} or {"X-API-Key": "…"}.',
    )
    login: LoginIn | None = None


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
    allow_destructive: bool = False


class ScheduleOut(BaseModel):
    id: str
    seed_url: str
    target: str | None
    cron: str | None
    interval_seconds: int | None
    enabled: bool
    next_run_at: datetime | None
    last_run_at: datetime | None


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
    started_at: datetime | None = None
    finished_at: datetime | None = None
    result: dict | None = None
    error: str | None = None
    authorized_by: str = ""
    login: LoginSummaryOut | None = None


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


class TriageIn(BaseModel):
    status: TriageStatus
    note: str = ""


class TriageOut(BaseModel):
    fingerprint: str
    status: str
    note: str


class RetestOut(BaseModel):
    fingerprint: str
    retested: bool
    still_present: bool | None = None
    status: str | None = None
    reason: str | None = None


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
    max_pages: int = Field(default=80, ge=1, le=2000)
    active: bool = True
    dynamic: bool = False
    allow_destructive: bool = False
    login: LoginIn | None = None


class CampaignOut(BaseModel):
    id: str
    name: str
    client: str
    authorized_by: str
    created_at: datetime
    scan_ids: list[str]
    rollup: dict
    scans: list[ScanOut] = Field(default_factory=list)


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
