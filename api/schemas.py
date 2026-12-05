"""Pydantic request/response models for the control-plane API."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    AliasChoices,
    BaseModel,
    Field,
    computed_field,
    model_validator,
)

from .origins import parse_origin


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
_POLICY_DESCRIPTION = (
    "Scan policy id (GET /policies): which checks the scan runs. 'deep' runs every "
    "check (the default), 'light' recon, configuration and passive checks; other "
    "built-ins focus on one class or a compliance framework, and custom policies are "
    "'custom-…'. Also accepted as 'policy' or 'scan_policy'."
)
#: A policy id as a request names it; the route checks that it exists.
PolicyId = Annotated[str, Field(min_length=1, max_length=32, pattern=r"^[a-z0-9][a-z0-9-]*$")]
_POLICY_ALIAS = AliasChoices("profile", "policy", "scan_policy")


InScopeOrigin = Annotated[str, Field(min_length=1, max_length=300), AfterValidator(parse_origin)]
_ORIGINS_DESCRIPTION = (
    "Other exact origins of the same application, e.g. its API on another port or "
    "subdomain (max 10, no wildcards). Each is scoped and authorized under this "
    "attestation and is tested like the target. A scan reaches only its target, "
    "these origins and its own login and token endpoints, never another authorized "
    "target; a re-run, saved target or schedule keeps the list."
)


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
    mode: Literal["form", "cookie", "digest", "basic"] | None = Field(
        default=None,
        description="Login mechanism. Omitted/'form' is a form POST (or 'cookie' when "
        "session_cookie is set). 'digest' does an HTTP Digest handshake against "
        "``login_url`` with {username, password}. 'basic' sends HTTP Basic on every "
        "request from {username, password} — no login step. ``success_contains`` / "
        "``failure_contains`` refine the success check.",
    )
    login_url: str = ""
    # Overrides only. The login page is fetched and its form is submitted as a browser
    # would — the form's own field names, hidden token and action URL — so these are
    # used only when the form really has a field by that name (or cannot be read).
    username_field: str = "username"
    password_field: str = "password"
    username: str = ""
    password: str = ""
    session_cookie: str | None = Field(
        default=None,
        description="Raw Cookie header from a logged-in browser (name=value; …). Reuses "
        "that session instead of form login — for OTP/2FA/SSO sites.",
    )
    browser: bool = Field(
        default=False,
        description="Log in by driving the login page in a real browser: fills the "
        "username, password and ``extra_fields`` (matched by label, placeholder or name, "
        "e.g. {\"Organization\": \"acme\"}), presses the sign-in button, and keeps "
        "every cookie and the browser storage the app sets. For login pages drawn by "
        "JavaScript and multi-step logins.",
    )
    browser_state: str | None = Field(
        default=None,
        max_length=2_000_000,
        description="A browser session a person logged into, as JSON: a session file "
        "(``dast-scan record-session``, or ``npx playwright codegen --save-storage``), "
        "or localStorage copied from the browser console. Reused like "
        "``session_cookie``, for OTP/2FA/SSO sites and apps that check browser "
        "storage before they believe they are signed in.",
    )
    extra_fields: dict[str, str] = Field(default_factory=dict)
    totp_secret: str | None = Field(
        default=None, max_length=512,
        description="For a login that asks for a one-time code after the password: the "
        "test account's authenticator secret (base32, or the whole otpauth:// link). "
        "Each sign-in sends the code current at that moment. Stored encrypted, never "
        "returned.",
    )
    totp_field: str | None = Field(
        default=None, max_length=255,
        description="Name of the code field, when the page's wording does not say.")
    totp_digits: int = Field(default=6, ge=6, le=8)
    totp_period: int = Field(default=30, ge=15, le=120)
    totp_algorithm: Literal["SHA1", "SHA256", "SHA512"] = "SHA1"
    signed_out_contains: str | None = Field(
        default=None, max_length=500,
        description="Text only a signed-out page shows (or a /regex/), for an app that "
        "answers 200 when the session has ended.")
    signed_out_redirect: str | None = Field(
        default=None, max_length=500,
        description="A path or URL a signed-out request is redirected to, when it is "
        "not the login page.")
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



class PersonaIn(BaseModel):
    """Another account for the access-control checks (scanner/personas.py). The scan's
    own sign-in should be the most privileged account; each persona is compared with it."""

    label: str = Field(min_length=1, max_length=40,
                       description='What the account is, e.g. "member" or "guest".')
    level: Literal["lower", "peer"] = Field(
        default="lower",
        description="lower: less privilege than the main account (IDOR and privilege "
                    "escalation are tested); peer: another user at the same level "
                    "(IDOR only).")
    login: LoginIn | None = Field(default=None, description="A form login or session cookie.")
    auth_headers: dict[str, str] | None = Field(
        default=None, description='Fixed headers instead of a login, e.g. {"Authorization": '
                                  '"Bearer …"}.')
    shares_data: bool = Field(
        default=False,
        description="May see the main account's data (a teammate in the same workspace): "
                    "not asked for its objects. Only with level lower.")

    @model_validator(mode="after")
    def _one_way_in(self) -> PersonaIn:
        if (self.login is None) == (not self.auth_headers):
            raise ValueError("a persona needs exactly one of login or auth_headers")
        if self.shares_data and self.level == "peer":
            raise ValueError("a peer that shares the main account's data has nothing to "
                             "test: use level lower for a teammate")
        return self


def _unique_labels(personas: list[PersonaIn]) -> list[PersonaIn]:
    labels = [p.label.strip().lower() for p in personas]
    if len(set(labels)) != len(labels):
        raise ValueError("persona labels must be unique")
    return personas


Personas = Annotated[list[PersonaIn], Field(max_length=5), AfterValidator(_unique_labels)]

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


class DynamicTokenIn(BaseModel):
    """An API that mints its own short-lived tokens from a bespoke endpoint.

    The generalised form of "log in, read the token out of the response, send it on
    every request, and do it again before it expires". Without the last part a long
    scan finishes logged out and reports clean, because a logged-out API answers 401
    to everything. The token service's host must be in scope and authorized like any
    other request."""

    token_url: str = Field(..., max_length=2048)
    method: str = Field(default="POST", max_length=10)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(
        default="", max_length=64 * 1024,
        description="Request body sent verbatim; JSON or form-encoded.",
    )
    extract_kind: Literal["json", "xpath", "header", "body"] = Field(
        default="json",
        description="Where the token is in the response: a JSON dot path, an XPath, "
        "a response header, or the whole body.",
    )
    extract_expr: str = Field(
        default="", max_length=512,
        description="For json, a dot path (data.access_token); for xpath, an XPath; "
        "for header, the header name; for body, leave empty.",
    )
    apply_location: Literal["header", "query", "cookie"] = "header"
    apply_name: str = Field(default="Authorization", max_length=256)
    apply_prefix: str = Field(
        default="Bearer ", max_length=64,
        description="Prepended to the token, e.g. 'Bearer '. Empty for a raw API key.",
    )
    refresh_every_s: int = Field(
        default=3300, ge=60, le=86400,
        description="How often to mint a fresh token, in seconds.",
    )


class ApiDefinitionIn(BaseModel):
    """An API definition to import as the scan's attack surface instead of crawling.

    The seed URL is the API's base URL (it overrides the definition's own servers /
    baseUrl). Stored encrypted — a Postman environment or HAR capture routinely
    carries live tokens — and never returned by the API."""

    format: Literal[
        "auto", "openapi", "postman", "har", "graphql", "wsdl", "raml", "wadl"
    ] = Field(
        default="auto",
        description="'auto' detects OpenAPI/Swagger, Postman v2.1, HAR, GraphQL (an "
        "introspection result or SDL), SOAP WSDL, RAML and WADL.",
    )
    content: str = Field(
        default="", max_length=10 * 1024 * 1024,
        description="The document itself (JSON or YAML text). Give this or source_url.",
    )
    source_url: str = Field(
        default="", max_length=2048,
        description="Fetch the definition from here at the start of every scan, so a "
        "scheduled or CI scan always tests the API as it is now rather than as it was "
        "when someone uploaded a file. The host must be in scope and authorized.",
    )
    environment: str | None = Field(
        default=None, max_length=1024 * 1024,
        description="Postman environment export whose values override the collection's.",
    )
    filename: str | None = Field(default=None, max_length=255)

    @model_validator(mode="after")
    def _one_source(self) -> ApiDefinitionIn:
        """Exactly one of ``content`` / ``source_url``. Accepting both would leave it
        ambiguous which one a later scan re-reads — and that ambiguity is the kind
        that shows up as "the scan tested the old spec" months later."""
        if bool(self.content.strip()) == bool(self.source_url.strip()):
            raise ValueError(
                "give either the definition's content or a source_url to fetch it from, "
                "not both and not neither"
            )
        return self


class EndpointSelector(BaseModel):
    """One operation of an API definition, as the endpoint list identifies it.

    ``path`` is the path *as the document writes it* — templated (``/users/{id}``)
    for OpenAPI, concrete for a Postman collection or a HAR capture — so a selection
    survives the worker re-parsing the same document."""

    method: str = Field(..., max_length=10)
    path: str = Field(..., max_length=2048)


SiteType = Literal["web", "api"]

_SITE_TYPE_DESCRIPTION = (
    "'web' crawls the site; 'api' tests only what the API definition declares "
    "(no crawl) and drops the checks that only apply to HTML."
)
_ENDPOINT_FILTER_DESCRIPTION = (
    "Operations to test, from the API definition. Empty means every operation. "
    "Write methods are a real change to a real API, so a UI should leave them "
    "unselected until the operator opts in."
)


class ApiDefinitionPreviewIn(BaseModel):
    """Parse a definition and report what it declares, without storing anything.

    Lets an operator see the endpoints and authentication an upload produces before
    committing to a scan. Nothing is persisted and nothing is fetched — the document
    is parsed in memory and discarded."""

    definition: ApiDefinitionIn
    base_url: str = Field(
        default="", max_length=2048,
        description="The API's base URL, used when the document declares no server.",
    )


class ApiEndpointOut(BaseModel):
    key: str
    method: str
    path: str
    url: str
    content_type: str | None = None
    auth: list[str] = Field(default_factory=list)
    deprecated: bool = False
    summary: str = ""
    inputs: int = 0
    writes: bool = False


class ApiAuthSchemeOut(BaseModel):
    """An authentication scheme the definition declares. Never carries a credential —
    only what kind of credential the API expects and where it goes."""

    name: str
    type: str
    location: str | None = None
    parameter: str | None = None
    token_url: str | None = None
    scopes: list[str] = Field(default_factory=list)
    description: str = ""


class ApiDefinitionPreviewOut(BaseModel):
    format: str
    endpoints: list[ApiEndpointOut] = Field(default_factory=list)
    auth_schemes: list[ApiAuthSchemeOut] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    inputs: int = 0


class ApiInferIn(BaseModel):
    """A HAR capture to describe as an OpenAPI 3 document. Parsed in memory and
    discarded — nothing is stored and nothing is fetched."""

    content: str = Field(
        ..., min_length=1, max_length=10 * 1024 * 1024,
        description="The HAR capture (JSON text), e.g. exported from browser devtools.",
    )
    base_url: str = Field(
        default="", max_length=2048,
        description="The API's base URL. Its host narrows the capture and becomes the "
        "document's server; omitted, the host most requests went to is used.",
    )
    hosts: list[str] = Field(
        default_factory=list, max_length=20,
        description="Describe requests to these hosts only (overrides base_url's host).",
    )
    title: str = Field(default="", max_length=200)


class ApiInferOut(BaseModel):
    #: The inferred OpenAPI 3.0 document.
    openapi: dict[str, Any]
    operations: int
    #: Requests that contributed to the document.
    samples: int
    #: Entries left out, by reason: static, analytics, other_host, page, preflight, …
    skipped: dict[str, int] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


class ScanSpeedIn(BaseModel):
    """How fast a scan works and how long it may run. Every field is optional:
    left out, the deployment's default applies. A time limit or request budget cuts
    a scan short when it is reached, and the report then says what was not tested;
    the concurrency settings change only how many tests run at once, not which."""

    concurrency: int | None = Field(
        default=None, ge=1, le=8,
        description="Active-pass tests in flight at once (1 = one at a time). Timing "
        "checks still get the wire to themselves.",
    )
    browser_concurrency: int | None = Field(
        default=None, ge=1, le=8, description="Pages the browser checks load at once.")
    time_limit_minutes: int | None = Field(
        default=None, ge=5, le=10080,
        description="Probing time limit; at most the deployment's (GET /scan-limits).",
    )
    request_budget: int | None = Field(
        default=None, ge=100, le=2_000_000,
        description="Requests the scan may send; at most the deployment's maximum.",
    )

    def stored(self) -> dict | None:
        """The fields that were set, or None when none were."""
        out = {k: v for k, v in self.model_dump().items() if v is not None}
        return out or None


_HHMM = r"^([01]\d|2[0-3]):[0-5]\d$"


class ScanWindowIn(BaseModel):
    """When the target may be scanned (scheduling/window.py). A scan started outside
    it waits until it opens; one running when it closes stops, and with
    ``continue_next`` the rest is tested in the next window."""

    days: list[int] = Field(default_factory=lambda: list(range(7)), min_length=1,
                            max_length=7, description="Days the window opens, 0 = Monday.")
    start: str = Field(..., pattern=_HHMM, description="Local opening time, HH:MM.")
    end: str = Field(..., pattern=_HHMM,
                     description="Local closing time, HH:MM; at or before start = overnight.")
    timezone: str = Field(default="UTC", max_length=64, description="IANA time zone.")
    continue_next: bool = Field(
        default=True, description="Test what was left in the next window, automatically.")

    @model_validator(mode="after")
    def _check(self) -> ScanWindowIn:
        from scheduling.window import valid_timezone

        if any(d < 0 or d > 6 for d in self.days):
            raise ValueError("days are 0 (Monday) to 6 (Sunday)")
        if not valid_timezone(self.timezone):
            raise ValueError(f"unknown time zone {self.timezone!r}")
        if self.start == self.end:
            raise ValueError("a window needs a start and an end that differ")
        return self

    def stored(self) -> dict:
        return {**self.model_dump(), "days": sorted(set(self.days))}


class ScanLimitsOut(BaseModel):
    """This deployment's defaults and ceilings for :class:`ScanSpeedIn`."""

    concurrency_default: int
    browser_concurrency_default: int
    concurrency_max: int
    time_limit_minutes_default: int
    time_limit_minutes_max: int
    request_budget_default: int
    request_budget_max: int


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
    profile: PolicyId = Field(
        default="deep", validation_alias=_POLICY_ALIAS, description=_POLICY_DESCRIPTION,
    )
    auth_headers: dict[str, str] | None = Field(
        default=None,
        description="Static auth headers sent on every request, e.g. "
        '{"Authorization": "Bearer …"} or {"X-API-Key": "…"}.',
    )
    auth_query: dict[str, str] | None = Field(
        default=None,
        description="Fixed credentials sent as query parameters on every request, "
        'e.g. {"api_key": "…"}. Merged into each URL, never replacing its own query.',
    )
    auth_cookies: dict[str, str] | None = Field(
        default=None,
        description='Fixed credentials sent as cookies on every request, e.g. '
        '{"session": "…"}. Scoped to the target host.',
    )
    login: LoginIn | None = None
    oauth: OAuthIn | None = Field(
        default=None,
        description="OAuth2 machine-to-machine auth. The token endpoint is authorized "
        "under the same attestation, restricted to that one path.",
    )
    dynamic_token: DynamicTokenIn | None = Field(
        default=None,
        description="A token minted from a bespoke auth endpoint and refreshed on an "
        "interval. The endpoint is authorized under the same attestation.",
    )
    secondary_login: LoginIn | None = Field(
        default=None,
        description="A second, lower-privilege identity (form login) — enables the "
        "IDOR/BOLA and privilege-escalation checks.",
    )
    personas: Personas | None = Field(
        default=None, description="Other accounts (up to 5) the IDOR/BOLA and "
        "privilege-escalation checks compare with the main sign-in.")
    api_definition: ApiDefinitionIn | None = None
    site_type: SiteType = Field(default="web", description=_SITE_TYPE_DESCRIPTION)
    endpoint_filter: list[EndpointSelector] = Field(
        default_factory=list, max_length=5000, description=_ENDPOINT_FILTER_DESCRIPTION
    )
    workspace_id: str | None = Field(
        default=None, description="Workspace the scan belongs to (caller must be a member)."
    )
    rate_limit_rps: float | None = Field(
        default=None, gt=0, le=100, description=_RPS_DESCRIPTION
    )
    speed: ScanSpeedIn | None = None
    window: ScanWindowIn | None = None
    sign_in_profile: str | None = Field(
        default=None, max_length=64,
        description="Sign in with this sign-in profile (GET /sign-in-profiles) instead of "
        "credentials given here.")
    exclude_paths: list[ExcludePattern] = Field(
        default_factory=list, max_length=50, description=_EXCLUDE_DESCRIPTION
    )
    additional_origins: list[InScopeOrigin] = Field(
        default_factory=list, max_length=10, description=_ORIGINS_DESCRIPTION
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
    profile: PolicyId = Field(
        default="deep", validation_alias=_POLICY_ALIAS, description=_POLICY_DESCRIPTION,
    )
    auth_headers: dict[str, str] | None = Field(
        default=None,
        description="Static auth headers sent on every request, e.g. "
        '{"Authorization": "Bearer …"} or {"X-API-Key": "…"}.',
    )
    auth_query: dict[str, str] | None = Field(
        default=None,
        description="Fixed credentials sent as query parameters on every request, "
        'e.g. {"api_key": "…"}. Merged into each URL, never replacing its own query.',
    )
    auth_cookies: dict[str, str] | None = Field(
        default=None,
        description='Fixed credentials sent as cookies on every request, e.g. '
        '{"session": "…"}. Scoped to the target host.',
    )
    login: LoginIn | None = None
    oauth: OAuthIn | None = None
    dynamic_token: DynamicTokenIn | None = None
    secondary_login: LoginIn | None = None
    personas: Personas | None = None
    api_definition: ApiDefinitionIn | None = None
    site_type: SiteType = Field(default="web", description=_SITE_TYPE_DESCRIPTION)
    endpoint_filter: list[EndpointSelector] = Field(
        default_factory=list, max_length=5000, description=_ENDPOINT_FILTER_DESCRIPTION
    )
    workspace_id: str | None = Field(
        default=None, description="Workspace the scan belongs to (caller must be a member)."
    )
    rate_limit_rps: float | None = Field(
        default=None, gt=0, le=100, description=_RPS_DESCRIPTION
    )
    speed: ScanSpeedIn | None = None
    window: ScanWindowIn | None = None
    exclude_paths: list[ExcludePattern] = Field(
        default_factory=list, max_length=50, description=_EXCLUDE_DESCRIPTION
    )
    additional_origins: list[InScopeOrigin] = Field(
        default_factory=list, max_length=10,
        description="Other origins of this app the scan may reach. Each must already be "
        "in scope and authorized (POST /scope, POST /authorizations).",
    )
    override_verification: bool = Field(
        default=False,
        description="Admin only: scan an unverified host even when "
        "DAST_REQUIRE_TARGET_VERIFICATION is on. Audit-logged.",
    )


class ScheduleIn(BaseModel):
    """A recurring scan of a URL, or of a saved target (``target_id``). A target-backed
    schedule carries the target's credentials and API definition into every scan and
    was authorized when the target was saved, so URL, attestation and scan settings
    are not needed for it."""

    target_url: str | None = None
    target_id: str | None = Field(
        default=None, description="Saved target (id or name) each fired scan is built from."
    )
    authorized_by: str = ""
    confirm: bool = Field(
        default=False, description="Must be true for a URL schedule — the attestation."
    )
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
    profile: PolicyId = Field(
        default="deep", validation_alias=_POLICY_ALIAS, description=_POLICY_DESCRIPTION,
    )
    rate_limit_rps: float | None = Field(
        default=None, gt=0, le=100, description=_RPS_DESCRIPTION
    )
    speed: ScanSpeedIn | None = None
    window: ScanWindowIn | None = None
    exclude_paths: list[ExcludePattern] = Field(
        default_factory=list, max_length=50, description=_EXCLUDE_DESCRIPTION
    )
    additional_origins: list[InScopeOrigin] = Field(
        default_factory=list, max_length=10, description=_ORIGINS_DESCRIPTION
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
    profile: PolicyId | None = Field(
        default=None, validation_alias=_POLICY_ALIAS, description=_POLICY_DESCRIPTION,
    )
    allow_destructive: bool | None = None
    rate_limit_rps: float | None = Field(default=None, gt=0, le=100)
    speed: ScanSpeedIn | None = None
    window: ScanWindowIn | None = None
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
    #: The policy's display name (a deleted custom policy shows its id).
    policy_name: str | None = None
    allow_destructive: bool = False
    rate_limit_rps: float | None = None
    #: Speed and limit settings that were set (ScanSpeedIn fields).
    speed: dict | None = None
    #: When the target may be scanned (ScanWindowIn fields), or None.
    window: dict | None = None
    exclude_paths: list[str] = Field(default_factory=list)
    authorized_by: str = ""
    owner: str | None = None
    workspace_id: str | None = None
    created_at: datetime | None = None
    target_id: str | None = None
    # Origins beyond the seed's this scan/target may reach; the scan is held to
    # these, its seed and its own auth endpoints.
    additional_origins: list[str] = Field(default_factory=list)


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
    # Logs in through a real browser (not a secret, so it survives to "Edit & re-run").
    browser: bool = False
    # A saved browser session is stored; like the cookie itself, never sent back.
    has_browser_state: bool = False
    # A one-time-code secret is stored; never sent back.
    has_totp: bool = False
    totp_field: str | None = None
    signed_out_contains: str | None = None
    signed_out_redirect: str | None = None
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
    #: The policy's display name (a deleted custom policy shows its id).
    policy_name: str | None = None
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
    #: Speed and limit settings that were set (ScanSpeedIn fields).
    speed: dict | None = None
    #: When the target may be scanned (ScanWindowIn fields), or None.
    window: dict | None = None
    #: For a retest: the scan whose open findings it re-ran.
    retest_of: str | None = None
    #: For a continuation: the stopped scan whose untested work it carries on.
    continues: str | None = None
    #: For a changed-pages-only scan: the scan whose pages it compares with.
    incremental_of: str | None = None
    exclude_paths: list[str] = Field(default_factory=list)
    saved_target_id: str | None = None
    # Summary of the imported API definition: format, filename, endpoints, inputs.
    api_definition: dict | None = None
    # Origins beyond the seed's this scan/target may reach; the scan is held to
    # these, its seed and its own auth endpoints.
    additional_origins: list[str] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def completeness(self) -> dict:
        """``{complete, state, reason}``: whether an empty result from this scan means
        anything. The dashboard reads it rather than re-deriving the rule, so a failed
        or stopped scan is never shown as clean (report-claims R36)."""
        from reports.completeness import scan_completeness

        return scan_completeness(self.status, self.result).to_dict()

    @computed_field  # type: ignore[prop-decorator]
    @property
    def addable_origins(self) -> list[str]:
        """Same-site origins this scan was blocked from: what the dashboard's "Add this
        address & re-run" pre-fills. Offering one grants nothing; the operator attests."""
        from scanner.scope.blocked import origins_to_offer

        warnings = (self.result or {}).get("coverage_warnings") or []
        return origins_to_offer(self.seed_url, self.error, warnings)


class TargetIn(BaseModel):
    """Register an application or API to scan repeatedly — from the dashboard, a
    schedule or a CI pipeline — without re-entering its login or API definition.
    Saving a target records the authorization for its host, like a quick scan."""

    name: str = Field(..., min_length=1, max_length=255)
    seed_url: str
    authorized_by: str
    confirm: bool = Field(..., description="Must be true — the authorization attestation.")
    notes: str = Field(default="", max_length=4000)
    max_depth: int = Field(default=2, ge=0, le=10)
    max_pages: int = Field(default=50, ge=1, le=2000)
    active: bool = True
    dynamic: bool = False
    profile: PolicyId = Field(
        default="deep", validation_alias=_POLICY_ALIAS, description=_POLICY_DESCRIPTION,
    )
    allow_destructive: bool = False
    rate_limit_rps: float | None = Field(default=None, gt=0, le=100)
    speed: ScanSpeedIn | None = None
    window: ScanWindowIn | None = None
    sign_in_profile: str | None = Field(
        default=None, max_length=64,
        description="Sign in with this sign-in profile (GET /sign-in-profiles) instead of "
        "credentials given here.")
    exclude_paths: list[ExcludePattern] = Field(default_factory=list, max_length=50)
    auth_headers: dict[str, str] | None = None
    auth_query: dict[str, str] | None = None
    auth_cookies: dict[str, str] | None = None
    login: LoginIn | None = None
    oauth: OAuthIn | None = None
    dynamic_token: DynamicTokenIn | None = None
    secondary_login: LoginIn | None = None
    personas: Personas | None = None
    api_definition: ApiDefinitionIn | None = None
    site_type: SiteType = Field(default="web", description=_SITE_TYPE_DESCRIPTION)
    endpoint_filter: list[EndpointSelector] = Field(
        default_factory=list, max_length=5000, description=_ENDPOINT_FILTER_DESCRIPTION
    )
    workspace_id: str | None = None
    additional_origins: list[InScopeOrigin] = Field(
        default_factory=list, max_length=10, description=_ORIGINS_DESCRIPTION
    )
    override_verification: bool = False


class TargetPatchIn(BaseModel):
    """Partial update. A credential field that is present replaces that credential
    (``null`` removes it); absent fields are left as they are. Changing ``seed_url``
    to another host needs ``authorized_by`` + ``confirm`` again."""

    name: str | None = Field(default=None, min_length=1, max_length=255)
    seed_url: str | None = None
    authorized_by: str | None = None
    confirm: bool = False
    notes: str | None = Field(default=None, max_length=4000)
    max_depth: int | None = Field(default=None, ge=0, le=10)
    max_pages: int | None = Field(default=None, ge=1, le=2000)
    active: bool | None = None
    dynamic: bool | None = None
    profile: PolicyId | None = Field(
        default=None, validation_alias=_POLICY_ALIAS, description=_POLICY_DESCRIPTION,
    )
    allow_destructive: bool | None = None
    rate_limit_rps: float | None = Field(default=None, gt=0, le=100)
    speed: ScanSpeedIn | None = None
    window: ScanWindowIn | None = None
    sign_in_profile: str | None = Field(
        default=None, max_length=64,
        description="Sign in with this sign-in profile (GET /sign-in-profiles) instead of "
        "credentials given here.")
    exclude_paths: list[ExcludePattern] | None = Field(default=None, max_length=50)
    site_type: SiteType | None = Field(default=None, description=_SITE_TYPE_DESCRIPTION)
    endpoint_filter: list[EndpointSelector] | None = Field(
        default=None, max_length=5000, description=_ENDPOINT_FILTER_DESCRIPTION
    )
    auth_headers: dict[str, str] | None = None
    auth_query: dict[str, str] | None = None
    auth_cookies: dict[str, str] | None = None
    login: LoginIn | None = None
    oauth: OAuthIn | None = None
    dynamic_token: DynamicTokenIn | None = None
    secondary_login: LoginIn | None = None
    personas: Personas | None = None
    workspace_id: str | None = None
    additional_origins: list[InScopeOrigin] | None = Field(
        default=None, max_length=10,
        description=_ORIGINS_DESCRIPTION + " Needs authorized_by + confirm.",
    )
    override_verification: bool = False


class TargetLastScanOut(BaseModel):
    id: str
    status: str
    created_at: datetime | None = None
    finished_at: datetime | None = None
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    # Why a failed or stopped scan ended, so the dashboard and target list can say
    # so instead of a bare status pill. Null for a scan that completed.
    error: str | None = None
    stop_reason: str | None = None
    #: ``{complete, state, reason}`` — see ``ScanOut.completeness``.
    completeness: dict = Field(default_factory=dict)


class TargetOut(BaseModel):
    id: str
    name: str
    seed_url: str
    host: str | None
    kind: Literal["web", "api"]
    owner: str | None = None
    workspace_id: str | None = None
    authorized_by: str = ""
    notes: str = ""
    max_depth: int = 2
    max_pages: int = 50
    active: bool = True
    dynamic: bool = False
    profile: str = "deep"
    #: The policy's display name (a deleted custom policy shows its id).
    policy_name: str | None = None
    allow_destructive: bool = False
    rate_limit_rps: float | None = None
    #: Speed and limit settings that were set (ScanSpeedIn fields).
    speed: dict | None = None
    #: When the target may be scanned (ScanWindowIn fields), or None.
    window: dict | None = None
    #: The sign-in profile it signs in with, if any.
    sign_in_profile_id: str | None = None
    sign_in_profile_name: str | None = None
    exclude_paths: list[str] = Field(default_factory=list)
    # Which credentials are stored (login, auth_headers, oauth, secondary_login) —
    # never the secrets themselves.
    auth_kinds: list[str] = Field(default_factory=list)
    # Non-secret view of the stored login, for pre-filling the edit form.
    login: LoginSummaryOut | None = None
    auth_header_names: list[str] = Field(default_factory=list)
    oauth_token_url: str | None = None
    api_definition: dict | None = None
    site_type: SiteType = "web"
    endpoint_filter: list[EndpointSelector] = Field(default_factory=list)
    # Origins beyond the seed's this scan/target may reach; the scan is held to
    # these, its seed and its own auth endpoints.
    additional_origins: list[str] = Field(default_factory=list)
    last_scan: TargetLastScanOut | None = None
    schedule_ids: list[str] = Field(default_factory=list)
    created_at: datetime | None = None
    updated_at: datetime | None = None


class TargetScanIn(BaseModel):
    """Start a scan of a saved target. Every field is optional and overrides the
    target's setting for this one scan — a CI job typically passes the API
    definition from the commit under test and a faster profile."""

    api_definition: ApiDefinitionIn | None = None
    endpoint_filter: list[EndpointSelector] | None = Field(
        default=None, max_length=5000, description=_ENDPOINT_FILTER_DESCRIPTION
    )
    profile: PolicyId | None = Field(
        default=None, validation_alias=_POLICY_ALIAS, description=_POLICY_DESCRIPTION,
    )
    max_depth: int | None = Field(default=None, ge=0, le=10)
    max_pages: int | None = Field(default=None, ge=1, le=2000)
    active: bool | None = None
    dynamic: bool | None = None
    rate_limit_rps: float | None = Field(default=None, gt=0, le=100)
    speed: ScanSpeedIn | None = None
    window: ScanWindowIn | None = None
    override_verification: bool = False


class InjectableInputOut(BaseModel):
    url: str
    method: str
    location: str
    name: str
    example_value: str


TriageStatus = Literal["new", "confirmed", "false_positive", "accepted_risk", "fixed"]


class FixOut(BaseModel):
    """A fix snippet written for one technology the scan detected on the target."""

    tech: str
    label: str
    #: Where the snippet goes ("nginx.conf — server block").
    where: str
    language: str
    code: str
    note: str = ""
    #: The evidence the technology was detected from ("Server: nginx/1.24").
    because: str = ""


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
    #: vulnerability | hardening | note (detection/taxonomy.py).
    kind: str = "vulnerability"
    #: confirmed | observed | inferred (detection/provenance.py).
    provenance: str = "inferred"
    #: edge | application | "" — where it was observed (detection/attribution.py).
    observed_at: str = ""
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
    # Fix snippets for the stack the scan detected (empty when none was detected or
    # nothing detected has one); see reports/fixes.py.
    fixes: list[FixOut] = Field(default_factory=list)


class PriorityOut(BaseModel):
    """Deterministic triage priority — a 0–100 score, a P1–P4 band, and the
    human-readable factors that produced it. Computed offline, no model involved."""

    score: float
    band: str
    factors: list[str] = Field(default_factory=list)


class IssueOut(BaseModel):
    fingerprint: str
    check_id: str
    title: str
    severity: str
    #: vulnerability | hardening | note (detection/taxonomy.py).
    kind: str = "vulnerability"
    #: confirmed | observed | inferred (detection/provenance.py).
    provenance: str = "inferred"
    #: edge | application | "" — where it was observed (detection/attribution.py).
    observed_at: str = ""
    cvss_score: float = 0.0
    verified: bool = False
    #: False when at least one scan reached this finding with no authenticated
    #: session (i.e. it is reachable without logging in).
    requires_auth: bool = True
    priority: PriorityOut | None = None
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


class SuppressionRuleIn(BaseModel):
    """Generalise a verdict on one finding to every finding of the same shape."""

    fingerprint: str
    scope: Literal["similar", "check_on_host"] = Field(
        default="similar",
        description="similar: same check, host, templated path and parameter. "
        "check_on_host: same check anywhere on the host.",
    )
    status: Literal["false_positive", "accepted_risk"]
    note: str = Field(..., min_length=1, description="Why — shown on every finding it triages.")
    apply_existing: bool = Field(
        default=True, description="Also triage matching open findings from earlier scans."
    )
    dry_run: bool = Field(
        default=False, description="Report what would match; store and change nothing."
    )


class SuppressionRuleOut(BaseModel):
    id: str
    check_id: str
    host: str
    path_pattern: str
    param: str | None = None
    location: str | None = None
    status: str
    note: str
    source_fingerprint: str
    owner: str | None = None
    workspace_id: str | None = None
    created_at: datetime | None = None
    hits: int = 0
    last_matched_at: datetime | None = None
    #: One readable line: what the rule covers.
    description: str = ""


class SuppressionRuleCreatedOut(BaseModel):
    rule: SuppressionRuleOut
    #: Fingerprints triaged now (or that would be, for a dry run).
    applied: list[str] = Field(default_factory=list)
    dry_run: bool = False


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


class SignInViewOut(BaseModel):
    status: int
    title: str = ""
    bytes: int = 0
    login_form: bool = False
    #: Where a redirect sends the visitor (a dashboard sends a signed-in one onward).
    redirect: str | None = None


class SignInCheckOut(BaseModel):
    """What signing in as a scan would gave (POST /sign-in-check)."""

    signed_in: bool | None
    detail: str | None = None
    page: str
    signed_in_view: SignInViewOut | None = None
    anonymous_view: SignInViewOut | None = None
    #: Whether a signed-in page can be told from a signed-out one: what the scan needs
    #: to notice that its session ended.
    distinguishable: bool = False
    similarity: float | None = None
    sign_out_signals: list[str] = Field(default_factory=list)
    verdict: str
    #: How each other account (personas) signed in: label, level, signed_in, detail.
    identities: list[dict] = Field(default_factory=list)


class RetestScanIn(BaseModel):
    """Options for retesting a scan's open findings (POST /scans/{id}/retest)."""

    allow_destructive: bool = Field(
        default=False,
        description="Re-run destructive checks (logins, lockout) for findings that need "
        "them. Off: those findings are left as they were. Audit-logged.",
    )
    speed: ScanSpeedIn | None = None
    window: ScanWindowIn | None = None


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
    name: str = Field(default="", max_length=255, description="Human label for this token.")
    role: Role = Field(default="viewer", description="viewer | operator | admin")
    expires_in_days: int | None = Field(
        default=None, ge=1, le=3650,
        description="Optional lifetime; omitted, an API token does not expire.",
    )


class TokenOut(BaseModel):
    id: str
    name: str
    prefix: str
    role: str
    created_at: datetime
    kind: str = "api"
    expires_at: datetime | None = None
    last_used_at: datetime | None = None


class TokenCreatedOut(BaseModel):
    id: str
    name: str
    prefix: str
    role: str
    token: str = Field(..., description="The secret — shown once, store it now.")
    kind: str = "api"
    expires_at: datetime | None = None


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
    profile: PolicyId = Field(
        default="deep", validation_alias=_POLICY_ALIAS, description=_POLICY_DESCRIPTION,
    )
    login: LoginIn | None = None
    workspace_id: str | None = None
    rate_limit_rps: float | None = Field(default=None, gt=0, le=100)
    speed: ScanSpeedIn | None = None
    window: ScanWindowIn | None = None
    sign_in_profile: str | None = Field(
        default=None, max_length=64,
        description="Sign in with this sign-in profile (GET /sign-in-profiles) instead of "
        "credentials given here.")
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
    username: str = Field(..., max_length=255)
    password: str = Field(..., max_length=1024)


class LoginResp(BaseModel):
    """The outcome of a sign-in step.

    * Signed in: ``token`` (send as Bearer), ``role``, ``username``, ``expires_at``.
      ``mfa_enrollment_required`` true means the session only reaches ``/me``,
      ``/me/mfa/*`` and ``/logout`` until the user enrolls.
    * Second factor needed: ``mfa_required`` true and ``mfa_token`` (5 minutes,
      single use) for ``POST /login/mfa``; no ``token``.
    """

    token: str | None = Field(default=None, description="Session token — send as Bearer.")
    role: str | None = None
    username: str | None = None
    expires_at: datetime | None = None
    mfa_required: bool = False
    mfa_token: str | None = None
    mfa_enrollment_required: bool = False


class LoginMfaIn(BaseModel):
    mfa_token: str = Field(..., max_length=512)
    code: str | None = Field(default=None, max_length=16, description="6-digit TOTP code.")
    recovery_code: str | None = Field(default=None, max_length=64)


class UserIn(BaseModel):
    username: str = Field(..., max_length=255)
    password: str = Field(..., max_length=1024)
    role: Role = Field(default="operator", description="viewer | operator | admin")
    email: str | None = Field(default=None, max_length=320)


class UserPatchIn(BaseModel):
    role: Role | None = None
    disabled: bool | None = None
    break_glass: bool | None = Field(
        default=None, description="May still use a password when DAST_SSO_ONLY is on."
    )
    email: str | None = Field(default=None, max_length=320)


class UserOut(BaseModel):
    id: str
    username: str
    role: str
    disabled: bool = False
    created_at: datetime
    auth_source: str = "local"
    email: str | None = None
    mfa_enabled: bool = False
    break_glass: bool = False
    locked: bool = False
    locked_until: datetime | None = None
    failed_logins: int = 0


class MeOut(BaseModel):
    id: str
    username: str
    role: str
    mfa_enabled: bool = False
    auth_source: str = Field(
        ..., description="local | oidc | saml | scim (api_token / anonymous for non-users)"
    )
    sso_only: bool = False
    email: str | None = None
    mfa_enrollment_required: bool = False
    recovery_codes_remaining: int | None = None


class SessionOut(BaseModel):
    id: str
    prefix: str
    created_at: datetime
    expires_at: datetime | None = None
    last_used_at: datetime | None = None
    current: bool = False
    restricted: bool = False


class PasswordChangeIn(BaseModel):
    current_password: str = Field(..., max_length=1024)
    new_password: str = Field(..., max_length=1024)


class MfaEnrollOut(BaseModel):
    secret: str = Field(..., description="Base32 TOTP secret — shown once.")
    otpauth_uri: str


class MfaCodeIn(BaseModel):
    code: str = Field(..., max_length=16)


class MfaConfirmOut(BaseModel):
    recovery_codes: list[str] = Field(..., description="10 one-time codes — shown once.")


class MfaDisableIn(BaseModel):
    password: str = Field(..., max_length=1024)
    code: str = Field(..., max_length=16)


class SsoExchangeIn(BaseModel):
    code: str = Field(..., max_length=512)


class SsoProviderOut(BaseModel):
    kind: str
    name: str
    login_url: str


class SsoProvidersOut(BaseModel):
    providers: list[SsoProviderOut]
    password_login_enabled: bool


_ROLE_MAPPING_DESC = "IdP claim/attribute value -> viewer | operator | admin."


class OidcConfigIn(BaseModel):
    enabled: bool = False
    display_name: str | None = Field(
        default=None, max_length=60,
        description="Login button label ('Sign in with …'); default 'OpenID Connect'.",
    )
    issuer: str = Field(default="", max_length=512)
    client_id: str = Field(default="", max_length=512)
    client_secret: str | None = Field(
        default=None, max_length=2048,
        description="Write-only. Omit (or null) to keep the stored secret.",
    )
    scopes: list[str] = Field(default_factory=lambda: ["openid", "email", "profile"])
    role_claim: str | None = Field(default=None, max_length=255)
    role_mapping: dict[str, Role] = Field(default_factory=dict, description=_ROLE_MAPPING_DESC)
    default_role: Role = "viewer"
    allowed_domains: list[str] = Field(default_factory=list)
    auto_provision: bool = False
    group_claim: str | None = Field(default=None, max_length=255)
    group_workspace_mapping: dict[str, str] = Field(default_factory=dict)


class OidcConfigOut(BaseModel):
    enabled: bool
    display_name: str | None = None
    issuer: str
    client_id: str
    client_secret_set: bool
    scopes: list[str]
    role_claim: str | None
    role_mapping: dict[str, str]
    default_role: str
    allowed_domains: list[str]
    auto_provision: bool
    group_claim: str | None
    group_workspace_mapping: dict[str, str]
    redirect_uri: str | None = Field(
        default=None, description="Register this callback URL with the IdP."
    )
    updated_at: datetime | None = None


class SamlConfigIn(BaseModel):
    enabled: bool = False
    display_name: str | None = Field(
        default=None, max_length=60,
        description="Login button label ('Sign in with …'); default 'SAML'.",
    )
    idp_entity_id: str = Field(default="", max_length=1024)
    idp_sso_url: str = Field(default="", max_length=2048)
    idp_x509_cert: str = Field(default="", max_length=16384, description="PEM")
    sp_entity_id: str | None = Field(default=None, max_length=1024)
    attribute_email: str | None = Field(
        default=None, max_length=255, description="Attribute name; unset = the NameID."
    )
    attribute_role: str | None = Field(default=None, max_length=255)
    attribute_groups: str | None = Field(default=None, max_length=255)
    role_mapping: dict[str, Role] = Field(default_factory=dict, description=_ROLE_MAPPING_DESC)
    default_role: Role = "viewer"
    auto_provision: bool = False
    group_workspace_mapping: dict[str, str] = Field(default_factory=dict)
    want_assertions_signed: bool = True


class SamlConfigOut(BaseModel):
    enabled: bool
    display_name: str | None = None
    idp_entity_id: str
    idp_sso_url: str
    idp_x509_cert: str
    sp_entity_id: str
    acs_url: str | None
    metadata_url: str | None
    attribute_email: str | None
    attribute_role: str | None
    attribute_groups: str | None
    role_mapping: dict[str, str]
    default_role: str
    auto_provision: bool
    group_workspace_mapping: dict[str, str]
    want_assertions_signed: bool
    updated_at: datetime | None = None


class ScimTokenIn(BaseModel):
    name: str = Field(default="scim", max_length=255)


class ScimTokenOut(BaseModel):
    id: str
    name: str
    prefix: str
    token: str = Field(..., description="The SCIM bearer secret — shown once.")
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
    "slack", "webhook", "teams", "email", "jira", "github", "gitlab", "linear",
    "splunk_hec", "syslog", "http_ndjson", "elastic", "sentinel",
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


# ------------------------------------------------------------------ report sharing
class ShareCreateIn(BaseModel):
    format: Literal["html", "pdf", "json"] = "html"
    expires_in_hours: float | None = Field(
        default=None, gt=0, description="Link lifetime; clamped to 1..720 (default 168)."
    )
    note: str = Field(default="", max_length=500)


class ShareCreatedOut(BaseModel):
    """The only response that ever carries the link token (inside ``url``)."""

    id: str
    url: str
    format: str
    expires_at: datetime


class ShareOut(BaseModel):
    id: str
    scan_id: str
    format: str
    created_by: str | None = None
    created_at: datetime | None = None
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    last_accessed_at: datetime | None = None
    access_count: int = 0
    note: str = ""
    active: bool = Field(description="Not revoked and not expired.")


# ------------------------------------------------------------ scheduled report emails
class ReportScheduleIn(BaseModel):
    """Exactly one of ``target`` (host) / ``asset_id``, and one of ``cron`` /
    ``interval_seconds``. ``integration_id`` must be an ``email`` integration."""

    name: str = Field(default="", max_length=255)
    target: str | None = Field(default=None, max_length=255)
    asset_id: str | None = None
    cron: str | None = None
    interval_seconds: int | None = Field(default=None, ge=60)
    format: Literal["pdf", "html"] = "pdf"
    include_compliance: bool = False
    recipients: list[str] = Field(min_length=1, max_length=50)
    integration_id: str
    include_share_link: bool = False
    share_expires_in_hours: int = Field(default=168, ge=1, le=720)
    only_if_changed: bool = False
    enabled: bool = True
    workspace_id: str | None = None


class ReportSchedulePatchIn(BaseModel):
    name: str | None = Field(default=None, max_length=255)
    target: str | None = Field(default=None, max_length=255)
    asset_id: str | None = None
    cron: str | None = None
    interval_seconds: int | None = Field(default=None, ge=60)
    format: Literal["pdf", "html"] | None = None
    include_compliance: bool | None = None
    recipients: list[str] | None = Field(default=None, min_length=1, max_length=50)
    integration_id: str | None = None
    include_share_link: bool | None = None
    share_expires_in_hours: int | None = Field(default=None, ge=1, le=720)
    only_if_changed: bool | None = None
    enabled: bool | None = None
    workspace_id: str | None = None


class ReportScheduleOut(BaseModel):
    id: str
    name: str
    owner: str | None = None
    workspace_id: str | None = None
    target: str | None = None
    asset_id: str | None = None
    cron: str | None = None
    interval_seconds: int | None = None
    format: str
    include_compliance: bool
    recipients: list[str]
    integration_id: str
    include_share_link: bool
    share_expires_in_hours: int
    only_if_changed: bool
    enabled: bool
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None
    last_status: str | None = Field(default=None, description="sent | skipped | failed")
    last_detail: str | None = None
    last_scan_id: str | None = None
    created_at: datetime | None = None


# ----------------------------------------------------------------- trend metrics
class TrendTotalsOut(BaseModel):
    open: int
    new_last_7d: int
    fixed_last_7d: int


class TechnologyHostOut(BaseModel):
    host: str
    scan_id: str
    scanned_at: str | None
    evidence: list[str] = Field(description="What named the technology on this host.")
    versions: list[str] = Field(description="Versions a response disclosed; empty when none did.")
    status: str | None = Field(
        description="outdated (known CVEs at the disclosed version), unconfirmed (a "
        "distribution build: fixes may be backported), or null."
    )
    cves: int
    worst: str | None
    open_counts: dict[str, int] = Field(description="Open issues on this host, by severity.")


class TechnologyOut(BaseModel):
    tech: str
    label: str
    layer: str = Field(description="server, cdn, platform, frontend or library.")
    host_count: int
    outdated_hosts: int
    unconfirmed_hosts: int
    versions: list[str]
    worst: str | None
    open_counts: dict[str, int]
    hosts: list[TechnologyHostOut]


class TrendOut(BaseModel):
    generated_at: datetime
    days: list[dict[str, Any]] = Field(
        description="Oldest first: {date, open:{critical..info}, new, fixed, accepted}."
    )
    mttr_days: dict[str, float | None]
    totals: TrendTotalsOut


class ForecastOut(BaseModel):
    """Kaplan–Meier remediation forecast (reports/forecast.py)."""

    generated_at: str
    #: Per severity: basis (severity | pooled | null), events, censored, median_days,
    #: p80_days, longest_days.
    models: list[dict[str, Any]] = Field(default_factory=list)
    #: The most urgent open issues: band, p_breach, due, predicted_fix, age_days …
    issues: list[dict[str, Any]] = Field(default_factory=list)
    #: Every open issue the forecast covered (``issues`` may be truncated).
    issues_total: int = 0
    #: Open issues per band (overdue, likely, at_risk, on_track, unknown, no_deadline),
    #: plus likely_within_horizon and horizon_days.
    summary: dict[str, int] = Field(default_factory=dict)
    flow: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------- branding
class BrandingIn(BaseModel):
    """Replaces the stored branding. An empty value falls back to the environment."""

    org_name: str = Field(default="", max_length=1000)
    logo_url: str = Field(default="", max_length=300_000)
    report_title: str = Field(default="", max_length=1000)
    prepared_for: str = Field(default="", max_length=1000)


class BrandingOut(BaseModel):
    org_name: str
    logo_url: str
    report_title: str
    prepared_for: str
    source: dict[str, Literal["settings", "env", "default"]]


class RelatedHostsSettingIn(BaseModel):
    """Whether a scan of a domain name looks up the domain's other hosts in public
    certificate logs (crt.sh, Cert Spotter) to list them as not tested. The lookup
    sends the target's registrable domain to those services."""

    lookup_enabled: bool


class RelatedHostsSettingOut(BaseModel):
    lookup_enabled: bool
    source: Literal["settings", "env", "default"]


class LibraryCdnSettingIn(BaseModel):
    """Whether the scan's browser may load a page's scripts, stylesheets and fonts
    from a fixed list of public library CDNs (GET only, without the target's
    credentials). Off holds the browser to the scan's scope alone, and pages that
    load jQuery and the like from a CDN then do not run in the crawl."""

    enabled: bool


class LibraryCdnSettingOut(BaseModel):
    enabled: bool
    source: Literal["settings", "env", "default"]
    hosts: list[str]


# ------------------------------------------------------------------ scan policies
class CheckOut(BaseModel):
    """One entry of the check catalog (detection/catalog.py)."""

    id: str
    name: str
    stages: list[str]
    risk: str
    owasp: str
    owasp_category: str
    cwes: list[str]
    severity: str
    kind: str
    needs: list[str]
    site_types: list[str]
    summary: str = ""


class PolicyUsageOut(BaseModel):
    targets: list[dict] = Field(default_factory=list)
    schedules: list[dict] = Field(default_factory=list)


class PolicyOut(BaseModel):
    id: str
    name: str
    description: str = ""
    group: Literal["general", "focused", "compliance", "custom"]
    builtin: bool
    checks: list[str]
    check_count: int
    catalog_size: int
    base: str | None = None
    include_new: bool = False
    attack: dict | None = None
    created_by: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    #: Saved targets and schedules that run this policy (custom policies only).
    used_by: PolicyUsageOut | None = None


class AttackSettingsIn(BaseModel):
    """Which discovered inputs the active pass attacks (detection/attack.py). Every
    field left out keeps full coverage (or the deployment default)."""

    locations: list[Literal["query", "body", "header", "cookie", "path", "json_pointer",
                            "file", "xml_element"]] | None = Field(
        default=None, min_length=1,
        description="Input locations to attack; left out, every location.")
    max_inputs_per_page: int | None = Field(
        default=None, ge=1, le=1000, description="At most this many inputs per page.")
    route_samples: int | None = Field(
        default=None, ge=0, le=100,
        description="Instances of one route to test (0 = every one).")
    header_endpoints: int | None = Field(
        default=None, ge=0, le=1000,
        description="Endpoints whose header inputs are tested (0 = none).")
    payload_limit: int | None = Field(
        default=None, ge=1, le=50,
        description="Each injection check tries at most this many payloads of each "
                    "technique on an input; left out, every payload.")

    def stored(self) -> dict | None:
        out = {k: v for k, v in self.model_dump().items() if v is not None}
        return out or None


class PolicyIn(BaseModel):
    """A custom policy. ``base`` clones a policy's checks when ``checks`` is omitted;
    with both, ``checks`` wins and ``base`` is recorded as where it came from."""

    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    base: str | None = Field(default=None, max_length=32)
    checks: list[str] | None = Field(default=None, max_length=500)
    include_new: bool = Field(
        default=True,
        description="Enable checks added in later releases automatically.",
    )
    attack: AttackSettingsIn | None = None


class PolicyPatchIn(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    checks: list[str] | None = Field(default=None, max_length=500)
    include_new: bool | None = None
    #: An explicit null returns to attacking every input.
    attack: AttackSettingsIn | None = None



# --------------------------------------------------------------- sign-in profiles
class SignInProfileIn(BaseModel):
    """A login shared by several targets. ``hosts`` are the host patterns it may be
    used for (``app.example.com``, ``*.example.com``); it is never applied anywhere
    else. Give one credential kind: a login, a fixed header, OAuth 2.0 or a dynamic
    token."""

    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    hosts: list[str] = Field(..., min_length=1, max_length=100)
    login: LoginIn | None = None
    auth_headers: dict[str, str] | None = None
    oauth: OAuthIn | None = None
    dynamic_token: DynamicTokenIn | None = None


class SignInProfilePatchIn(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    hosts: list[str] | None = Field(default=None, min_length=1, max_length=100)
    #: Any of these replaces the stored credentials; none keeps them.
    login: LoginIn | None = None
    auth_headers: dict[str, str] | None = None
    oauth: OAuthIn | None = None
    dynamic_token: DynamicTokenIn | None = None


class SignInProfileOut(BaseModel):
    id: str
    name: str
    description: str = ""
    hosts: list[str]
    auth_kinds: list[str]
    #: The login's non-secret parts; secrets are never returned.
    summary: dict = Field(default_factory=dict)
    created_by: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    used_by: list[dict] = Field(default_factory=list)
