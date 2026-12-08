"""FastAPI control plane — Phase 1 endpoints.

Endpoints:
  GET  /healthz                 liveness
  GET  /scope                   current scope rules
  PUT  /scope                   replace scope config
  POST /authorizations          the visible authorization gate (confirm=true)
  GET  /authorizations          list granted authorizations
  POST /scans                   start a scan (refused unless target authorized + in scope)
  GET  /scans                   list scans
  GET  /scans/{scan_id}         poll a scan
  GET  /scans/{scan_id}/inputs  discovered injectable inputs
  GET  /scans/{scan_id}/findings          verified findings (+ triage status)
  GET  /scans/{scan_id}/report.json|html|sarif   downloadable reports
  GET  /scans/{scan_id}/report/executive.html|pdf  one-page management summary
  GET  /scans/{scan_id}/report/sbom.cdx.json  CycloneDX SBOM of observed components
  GET  /findings                issues (findings deduped across scans) + status
  POST /findings/{fp}/triage    set triage status (new|confirmed|false_positive|…)
  POST /findings/{fp}/retest    re-run the check; auto-sets fixed/confirmed
  POST /tokens                  create an API token (secret shown once)
  GET  /tokens                  list tokens (no secrets)
  DELETE /tokens/{id}           revoke a token
  GET  /audit                   read the append-only audit log (admin; ?limit=&since=)
  *    /workspaces, /assets, /verifications   tenancy, inventory, ownership proof
  GET  /findings/{fp}/history   triage + retest timeline
  POST /findings/triage/bulk    triage many issues at once
  GET|POST /suppression-rules, DELETE /suppression-rules/{id}
                                generalise a false-positive verdict to similar findings
  POST /api-definitions/infer   OpenAPI 3 document inferred from a HAR capture
  PATCH /schedules/{id}         edit a persisted schedule
  GET  /scans/{id}/report/compliance.csv|pdf, /report/diff.html
  *    /integrations              notification channels + issue trackers (admin)
  POST /integrations/sync-tickets pull tracker status (operator)
  POST /findings/{fp}/ticket    open a tracker ticket for an issue (operator)
  *    /login, /logout, /me, /sessions, /auth/sso/*, /auth/scim/token   identity
       (sessions, lockout, MFA, OIDC/SAML SSO; see api/routes_auth.py)
  *    /scim/v2/*                 SCIM 2.0 provisioning (SCIM token only)
  *    /scans/{id}/shares, /shares/{id}, GET /share/{token}   read-only report links
       (see api/routes_sharing.py; /share/{token} is public)
  *    /report-schedules, /metrics/trend, /exports/findings.ndjson   reporting
       (see api/routes_reporting.py)
  GET|PUT /settings/branding    report branding (see api/routes_settings.py)
  GET|PUT /settings/related-hosts  certificate-log lookup of the target's other hosts
  GET|PUT /settings/browser-library-cdns  scan browser may load page libraries from CDNs

Tenancy: every scan/campaign/schedule records its creator (``owner``) and optional
``workspace_id``. Admins see everything; anyone else sees what they own plus what
belongs to a workspace they are a member of. Invisible records 404 (never 403), so
an id's existence does not leak.

Every endpoint except those listed in ``_AUTH_EXEMPT`` (liveness, docs, the sign-in
and SSO entry points) and /oast/{token} requires a Bearer token when
auth is enabled (the default; disable with DAST_AUTH_DISABLED for dev). The scan
authorization gate is enforced HERE server-side too: a scan against an unauthorized
target returns 403 and the attempt is audit-logged.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import socket
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response

from detection.aggregation import find_fingerprint
from licensing import check_license, licensing_active
from recon import DEFAULT_PORTS, ReconGuard, discover, findings_for, scan_hosts
from reports import ScanReport, render_html, to_json, to_sarif
from reports.completeness import scan_completeness
from scanner.crawler.dom_probe import available as dom_available
from scanner.http_engine import FormLoginConfig
from scanner.importers import (
    DefinitionError,
    detect_format,
    infer_openapi,
    parse_definition,
    resolved_format,
)
from scanner.scope import ScopeConfig, ScopeError, ScopeRule, egress_refusal, host_of
from scanner.scope.blocked import ORIGINS_FIELD, origin_of
from storage import DEFAULT_URL

from . import auth_identity
from . import origins as origins_scope
from .auth_identity import AuthError
from .auth_passwords import PasswordPolicyError
from .schemas import (
    ApiAuthSchemeOut,
    ApiDefinitionPreviewIn,
    ApiDefinitionPreviewOut,
    ApiEndpointOut,
    ApiInferIn,
    ApiInferOut,
    AuditEventOut,
    AuthorizationOut,
    AuthorizeIn,
    CampaignIn,
    CampaignOut,
    DiscoveredHostOut,
    DiscoverIn,
    DiscoverOut,
    FindingOut,
    FixOut,
    HistoryEntryOut,
    HostScanOut,
    InjectableInputOut,
    IssueOut,
    LoginIn2,
    LoginResp,
    LoginSummaryOut,
    PortScanIn,
    PortScanOut,
    QuickScanIn,
    RetestOut,
    RetestScanIn,
    ScanLimitsOut,
    ScanOut,
    ScanStartIn,
    ScheduleIn,
    ScheduleOut,
    SchedulePatchIn,
    ScopeConfigIn,
    ScopeConfigOut,
    ScopeRuleOut,
    SignInCheckOut,
    SuppressionRuleCreatedOut,
    SuppressionRuleIn,
    SuppressionRuleOut,
    TokenCreatedOut,
    TokenCreateIn,
    TokenOut,
    TriageBulkIn,
    TriageBulkOut,
    TriageIn,
    TriageOut,
    UserIn,
    UserOut,
)
from .state import SCAN_CONFIG_KEY, AppState, ScanRecord, _env_int
from .state import covers as _covers

# Identifies this process as a scheduler-lease holder. Unique per process so two
# replicas (or two workers of one replica) never believe they share the lease.
_PROCESS_ID = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
_SCHEDULER_LEASE_TTL_S = 60.0


@asynccontextmanager
async def _lifespan(_app: FastAPI):  # type: ignore[no-untyped-def]
    # If Redis is configured, scans are enqueued to the Arq worker; otherwise they
    # run in-process (the asyncio fallback), so dev needs no Redis.
    # Ensure a control-plane token exists; log a generated one so the operator can
    # grab it (does nothing if auth is off, tokens exist, or one was supplied).
    generated = state.bootstrap_token()
    if generated:
        print(f"[dast] AUTH bootstrap token (store it now): {generated}", flush=True)
    # Ensure a human login account exists (username+password) when auth is on.
    seeded = state.ensure_seed_user()
    if seeded:
        u, p = seeded
        print(f"[dast] AUTH login account created — username: {u}  password: {p}", flush=True)

    # License gate: log the state so an operator sees at boot whether the build is
    # locked and how long the current license has left. No-op when licensing is off.
    if licensing_active():
        status = check_license()
        if not status.ok:
            print(f"[dast] LICENSE invalid — API is blocked: {status.reason}", flush=True)
        elif status.expiring_soon:
            print(
                f"[dast] LICENSE valid for '{status.client}' — expires in "
                f"{status.days_remaining:.1f} day(s)",
                flush=True,
            )
        else:
            print(f"[dast] LICENSE valid for '{status.client}'", flush=True)

    # Register the DB-backed vulnerability-intelligence feed for this process (and
    # seed an empty table from the bundled JSON) so component-version checks correlate
    # against the persisted feed.
    seeded = state.install_intel_feed()
    if seeded:
        print(f"[dast] seeded {seeded} intel feed record(s) from the bundled data", flush=True)

    # Close out scans a previous process left marked running when it was killed —
    # otherwise they poll forever in the dashboard with a frozen progress bar.
    for scan_id in state.reap_stale_scans():
        print(f"[dast] reaped orphaned scan on startup: {scan_id}", flush=True)

    redis_url = os.environ.get("DAST_REDIS_URL")
    if redis_url:
        from arq import create_pool
        from arq.connections import RedisSettings

        state.queue_pool = await create_pool(RedisSettings.from_dsn(redis_url))

    scheduler_task: asyncio.Task[None] | None = None
    if os.environ.get("DAST_SCHEDULER_DISABLED") is None:
        scheduler_task = asyncio.create_task(_scheduler_loop())

    yield

    if scheduler_task is not None:
        scheduler_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await scheduler_task
    if state.queue_pool is not None:
        await state.queue_pool.close()


async def _scheduler_loop() -> None:
    """Periodically fire due schedules and sweep orphaned scans.

    Best-effort; errors never stop the loop. The orphan sweep also runs as a worker
    cron job, but is repeated here so a deployment running scans in-process (no
    Redis, no worker) still self-heals rather than needing an API restart.
    """
    interval = max(1, _env_int("DAST_SCHEDULER_INTERVAL_SECONDS", 60))
    while True:
        await asyncio.sleep(interval)
        try:
            fired = await _scheduler_tick()
            if fired is not None:
                # Lease holder only: SLA-breach sweep + tracker sync, hourly.
                await state.maintenance_tick()
        except Exception:  # noqa: BLE001 — a scheduling hiccup must not kill the loop
            pass
        try:
            state.reap_stale_scans()
        except Exception:  # noqa: BLE001 — same: never kill the loop
            pass


async def _scheduler_tick() -> list[str] | None:
    """Fire due schedules if this process holds the "scheduler" lease (renewed each
    tick). Returns the fired scan ids, or None when another replica holds it."""
    created: list[ScanRecord] = []
    fired = state.scheduler_tick(
        _PROCESS_ID, dispatch=created.append, ttl_seconds=_SCHEDULER_LEASE_TTL_S
    )
    for record in created:
        await _dispatch(record, None)
    return fired


# Paths reachable without a token. Every public route is listed here explicitly,
# each with the reason it must be public; nothing is exempt by accident.
_AUTH_EXEMPT = (
    "/healthz",  # liveness probe
    "/docs", "/openapi.json", "/redoc",  # API documentation
    "/license",  # the UI shows why a locked install is locked
    "/login",  # password sign-in: step 1
    "/login/mfa",  # password sign-in: step 2 (needs the single-use mfa_token)
    "/auth/sso/providers",  # the login page lists enabled SSO buttons
    "/auth/sso/exchange",  # swaps a single-use SSO code for a session
    "/auth/sso/oidc/login",  # starts the OIDC redirect (browser has no token yet)
    "/auth/sso/oidc/callback",  # the IdP redirects the browser back here
    "/auth/sso/saml/metadata",  # SP metadata the IdP admin imports
    "/auth/sso/saml/login",  # starts the SAML redirect
    "/auth/sso/saml/acs",  # the IdP POSTs the signed assertion here
)
# Prefixes reachable without a control-plane token: the OOB callback (targets call
# /oast/{token} and obviously have no API token), and read-only report share links
# (/share/{token}: the recipient has no account; the unguessable, hashed, expiring,
# revocable token in the path is the credential, and the route is rate-limited per
# client IP). Note "/share/" does not match the authenticated "/shares/..." routes.
_AUTH_EXEMPT_PREFIXES = ("/oast/", "/share/")
# SCIM has its own credential: a "scim" token, valid only under this prefix.
_SCIM_PREFIX = "/scim/v2"
# What a session narrowed to MFA enrollment may reach until the user enrolls.
_MFA_ENROLL_PATHS = ("/me", "/me/mfa/enroll", "/me/mfa/confirm", "/logout")

# Least-privilege RBAC. viewer: read only. operator: + scan/authorize/configure.
# admin: + token management.
_ROLE_RANK = {"viewer": 0, "operator": 1, "admin": 2}


def _is_exempt(path: str) -> bool:
    return path in _AUTH_EXEMPT or path.startswith(_AUTH_EXEMPT_PREFIXES)


def _is_scim(path: str) -> bool:
    return path == _SCIM_PREFIX or path.startswith(_SCIM_PREFIX + "/")


def _required_role(method: str, path: str) -> str:
    # Self-service identity routes: any signed-in user manages their own sessions,
    # password and MFA (each route checks it acts on the caller only).
    if path in ("/logout", "/me") or path.startswith(("/me/", "/sessions")):
        return "viewer"
    if path.startswith(("/tokens", "/users", "/audit", "/auth/", "/intel")):
        return "admin"
    # Integration settings hold third-party credentials: admin. Pulling ticket
    # status is routine operator work.
    if path.startswith("/integrations"):
        return "operator" if path.rstrip("/") == "/integrations/sync-tickets" else "admin"
    reading = method in ("GET", "HEAD")
    # Organisation settings (report branding): anyone signed in reads, admin writes.
    if path.startswith("/settings") and not reading:
        return "admin"
    # Report schedules mail reports to external addresses; the bulk findings export
    # dumps every visible finding. Both are operator work, reads included.
    if path.startswith(("/report-schedules", "/exports")):
        return "operator"
    # Workspace management is admin-only; reading (your own workspaces, a
    # workspace's member list) is checked per-object in the route.
    if path.startswith("/workspaces") and not reading:
        return "admin"
    # Revoking a proof of ownership lowers the platform's guard; admin only.
    if path.startswith("/verifications") and method == "DELETE":
        return "admin"
    if method not in ("GET", "HEAD"):
        # writes: set scope, authorize a target, start a scan
        return "operator"
    return "viewer"


app = FastAPI(title="NovaScan — Control Plane", version="0.1.0", lifespan=_lifespan)


def _scim_unauthorized() -> JSONResponse:
    return JSONResponse(
        status_code=401,
        media_type="application/scim+json",
        content={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status": "401",
            "detail": "a SCIM provisioning token is required",
        },
    )


@app.middleware("http")
async def _auth_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
    # Bearer-token auth on every control-plane request. Registered before CORS so
    # CORS remains the outermost layer and 401 responses still carry CORS headers.
    path = request.url.path
    if request.method == "OPTIONS" or not state.auth_enabled or _is_exempt(path):
        return await call_next(request)
    header = request.headers.get("authorization", "")
    secret = header[7:] if header.lower().startswith("bearer ") else ""
    token = state.verify_token(secret)
    if _is_scim(path):
        # SCIM accepts only SCIM tokens, and a SCIM token grants nothing else; the
        # role check does not apply (the token's only power is provisioning).
        if token is None or token.get("kind") != "scim":
            return _scim_unauthorized()
        request.state.token = token
        return await call_next(request)
    if token is None or token.get("kind") == "scim":
        return JSONResponse(status_code=401, content={"detail": "invalid or missing API token"})
    if token.get("scope") == "mfa_enroll" and path not in _MFA_ENROLL_PATHS:
        return JSONResponse(
            status_code=403,
            content={
                "detail": "multi-factor enrollment required before using this session",
                "mfa_enrollment_required": True,
            },
        )
    required = _required_role(request.method, path)
    if _ROLE_RANK.get(token.get("role", "viewer"), 0) < _ROLE_RANK[required]:
        return JSONResponse(
            status_code=403, content={"detail": f"requires '{required}' role or higher"}
        )
    # Routes that attribute an action (triage verdicts) read the caller off here.
    request.state.token = token
    return await call_next(request)


# Paths that stay reachable even when the license is expired/invalid, so the
# dashboard can render a clear "license expired" banner instead of a dead app.
_LICENSE_EXEMPT = ("/healthz", "/license", "/docs", "/openapi.json", "/redoc")


@app.middleware("http")
async def _license_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
    # Registered after auth so it runs *outside* it (checked first) but still inside
    # CORS, so a 403 here carries CORS headers. When the license is invalid or
    # expired every endpoint except the exempt few returns 403 — the app "stops
    # working" until a fresh license file is supplied.
    if (
        request.method == "OPTIONS"
        or not licensing_active()
        or request.url.path in _LICENSE_EXEMPT
    ):
        return await call_next(request)
    status = check_license()
    if not status.ok:
        return JSONResponse(
            status_code=403,
            content={
                "detail": f"license check failed: {status.reason}",
                "license": status.to_dict(),
            },
        )
    return await call_next(request)


@app.get("/license", include_in_schema=True)
async def license_status() -> JSONResponse:
    """Current license state — always reachable (even when expired) so the UI can
    show why the app is locked and how long is left."""
    return JSONResponse(check_license().to_dict())


# CORS for the dashboard. Unset, only the local dashboard origins may call the API
# from a browser — a permissive default would let any web page drive the control
# plane of an install that forgot to configure it. Set DAST_CORS_ORIGINS
# (comma-separated) to the dashboard's public origin; "*" is honoured only when set
# explicitly. No cookies are used, so credentials stay off.
_DEFAULT_CORS_ORIGINS = ("http://localhost:27310", "http://127.0.0.1:27310")


def _cors_origins(value: str | None) -> list[str]:
    if value is None or not value.strip():
        return list(_DEFAULT_CORS_ORIGINS)
    if value.strip() == "*":
        return ["*"]
    return [o.strip().rstrip("/") for o in value.split(",") if o.strip()]


app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins(os.environ.get("DAST_CORS_ORIGINS")),
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
    # A cross-origin dashboard must read the lockout wait and download filenames.
    expose_headers=["Retry-After", "Content-Disposition"],
)

state = AppState(
    audit_path=os.environ.get("DAST_AUDIT_LOG", "data/audit.jsonl"),
    db_url=os.environ.get("DAST_DATABASE_URL", DEFAULT_URL),
    oast_base_url=os.environ.get("DAST_OAST_BASE_URL", "http://localhost:27311/oast"),
)


@app.exception_handler(ScopeError)
async def _scope_error_handler(_: Request, exc: ScopeError) -> JSONResponse:
    return JSONResponse(status_code=403, content={"detail": exc.reason, "url": exc.url})


def _rule_from_in(r) -> ScopeRule:  # type: ignore[no-untyped-def]
    # A localhost scope rule from inside the container must point at the host gateway,
    # to stay consistent with the target-URL rewrite (else the scan would be refused).
    gw = _host_gateway()
    host = gw if (gw and r.host.lower() in _LOCAL_HOSTS) else r.host
    return ScopeRule(
        host=host,
        schemes=frozenset(r.schemes),
        ports=frozenset(r.ports) if r.ports is not None else None,
        include_paths=tuple(r.include_paths),
        exclude_paths=tuple(r.exclude_paths),
    )


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt is not None else None


def _branding(st: AppState | None = None) -> dict[str, str]:
    """White-label report branding: the dashboard's stored settings, each empty
    field falling back to its DAST_REPORT_* environment variable."""
    from .routes_settings import effective_branding

    b = effective_branding(st or state)
    return {
        "org_name": b["org_name"],
        "org_logo_url": b["logo_url"],
        "report_title": b["report_title"],
    }


def _prepared_for_default(st: AppState | None = None) -> str:
    from .routes_settings import effective_branding

    return effective_branding(st or state)["prepared_for"]


def _build_report(
    record: ScanRecord, *, prepared_for: str | None = None, st: AppState | None = None
) -> ScanReport:
    """``st`` defaults to the module's ``state`` (the scheduler passes its own)."""
    st = st or state
    stats = {
        k: v
        for k, v in (record.result or {}).items()
        if k not in {"findings", "findings_by_severity", SCAN_CONFIG_KEY}
    }
    # What the compliance coverage and SARIF read: how the scan was configured, and
    # when it ran.
    stats.setdefault("active", record.active)
    stats.setdefault("dynamic", record.dynamic)
    stats.setdefault("profile", record.profile)
    stats["started_at"] = _iso(record.started_at)
    stats["finished_at"] = _iso(record.finished_at)
    try:
        diff = st.compute_scan_diff(record.id)
    except Exception:  # noqa: BLE001 — a diff problem must not break the report
        diff = None
    # A report attests only to THIS scan's target — never the whole (shared) scope
    # or every other target's authorization records.
    attestation = st.report_attestation([record])
    return ScanReport(
        scan_id=record.id,
        target=record.target,
        seed_url=record.seed_url,
        status=record.status,
        started_at=record.started_at,
        finished_at=record.finished_at,
        generated_at=datetime.now(UTC),
        findings=record.findings,
        # What authorized the test when it started, not what is on file now.
        scope_rules=attestation[0],
        authorizations=attestation[1],
        attestation_recorded_at=attestation[2],
        stats=stats,
        triage=st.triage_for(list({f.fingerprint for f in record.findings})),
        diff=diff,
        prepared_for=(
            prepared_for if prepared_for is not None else _prepared_for_default(st)
        ),
        **_branding(st),
    )


# ---------------------------------------------------------------- identity/tenancy
_ANONYMOUS_ADMIN = {"id": "anonymous", "role": "admin", "prefix": "", "kind": "anonymous"}


def _caller(request: Request) -> dict:
    """Who is making this request: ``{"id", "role", "prefix", "kind"}``.

    ``kind`` is "user" for a session (``id`` is then the stable user id, so
    ownership survives signing in again), "token" for an API token (``id`` is the
    token id), and "anonymous" when auth is disabled — which is a synthetic admin,
    matching what an auth-off deployment already allows. ``token_id`` and
    ``token_kind`` identify the presented credential itself (for /logout).
    """
    cached = getattr(request.state, "caller", None)
    if isinstance(cached, dict):
        return cached
    token = getattr(request.state, "token", None)
    if not state.auth_enabled:
        caller = dict(_ANONYMOUS_ADMIN)
    elif not isinstance(token, dict):
        caller = {"id": "anonymous", "role": "viewer", "prefix": "", "kind": "anonymous"}
    else:
        caller = {
            "id": token.get("id") or "",
            "role": token.get("role") or "viewer",
            "prefix": token.get("prefix") or "",
            "kind": "token",
            "token_id": token.get("id") or "",
            "token_kind": token.get("kind") or "api",
            "scope": token.get("scope"),
        }
        if token.get("user_id"):
            caller.update(
                id=token["user_id"], kind="user", username=token.get("username") or ""
            )
    request.state.caller = caller
    return caller


def _is_admin(caller: dict) -> bool:
    return caller.get("role") == "admin"


def _caller_workspaces(caller: dict) -> set[str]:
    if "_workspaces" not in caller:
        caller["_workspaces"] = {
            m["workspace_id"] for m in state.repo.workspaces_for_user(caller["id"])
        }
    return caller["_workspaces"]


def _visible(caller: dict, owner: str | None, workspace_id: str | None) -> bool:
    """Admin sees everything; otherwise owner match or workspace membership.

    A record with neither an owner nor a workspace predates tenancy (an existing
    install upgraded in place): it stays visible to every authenticated caller, as
    it was before, rather than vanishing for everyone but admins."""
    if _is_admin(caller):
        return True
    if owner is None and workspace_id is None:
        return True
    if owner is not None and owner == caller.get("id"):
        return True
    return workspace_id is not None and workspace_id in _caller_workspaces(caller)


def _resolve_workspace(caller: dict, workspace_id: str | None) -> str | None:
    """Validate a workspace a new record is being put in."""
    if not workspace_id:
        return None
    if state.repo.get_workspace(workspace_id) is None:
        raise HTTPException(status_code=422, detail=f"unknown workspace {workspace_id!r}")
    if not _is_admin(caller) and workspace_id not in _caller_workspaces(caller):
        raise HTTPException(status_code=403, detail="not a member of that workspace")
    return workspace_id


def _visible_scan_rows(caller: dict) -> list[dict]:
    return [
        d
        for d in state.repo.list_scans()
        if _visible(caller, d.get("owner"), d.get("workspace_id"))
    ]


def _require_scan(scan_id: str, request: Request | None = None) -> ScanRecord:
    record = state.load_scan(scan_id)
    caller = _caller(request) if request is not None else _ANONYMOUS_ADMIN
    # 404, not 403, for an invisible scan: a 403 would confirm the id exists.
    if record is None or not _visible(caller, record.owner, record.workspace_id):
        raise HTTPException(status_code=404, detail="scan not found")
    return record


def _fingerprint_visible(caller: dict, fingerprint: str) -> bool:
    if _is_admin(caller):
        return True
    return any(
        find_fingerprint(state.repo.get_findings(d["id"]), fingerprint) is not None
        for d in _visible_scan_rows(caller)
    )


def _require_fingerprint(request: Request, fingerprint: str) -> dict:
    caller = _caller(request)
    if not _fingerprint_visible(caller, fingerprint):
        raise HTTPException(status_code=404, detail="no finding with that fingerprint")
    return caller


# ------------------------------------------------------ target ownership verification
def _verification_required() -> bool:
    return os.environ.get("DAST_REQUIRE_TARGET_VERIFICATION", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _host_verified(host: str) -> bool:
    """The host, or any parent domain of it (a verified apex covers subdomains)."""
    labels = host.lower().rstrip(".").split(".")
    return any(state.repo.is_verified(".".join(labels[i:])) for i in range(len(labels)))


def _verification_instructions(host: str) -> str:
    pending = state.repo.get_verification(host)
    if pending is not None and pending.get("method") in {"dns-txt", "http-file"}:
        token = pending["token"]
        where = (
            f'publish the DNS record _novascan.{host} TXT "{token}"'
            if pending["method"] == "dns-txt"
            else f"serve {token!r} at https://{host}/.well-known/novascan-verify.txt"
        )
        return f"{where}, then POST /verifications/{host}/check."
    return (
        f"POST /verifications with {{\"host\": \"{host}\", \"method\": \"dns-txt\"}} "
        f"(or \"http-file\"), publish the record it returns (DNS: _novascan.{host} TXT "
        f"\"novascan-verify=<token>\"; HTTP: https://{host}/.well-known/novascan-verify.txt), "
        f"then POST /verifications/{host}/check."
    )


def _enforce_verification(host: str, caller: dict, override: bool, context: str) -> None:
    """With DAST_REQUIRE_TARGET_VERIFICATION on, refuse unverified hosts (422, with
    the steps to verify) unless an admin explicitly overrides (audit-logged)."""
    if not _verification_required() or _host_verified(host):
        return
    if override:
        if not _is_admin(caller):
            raise HTTPException(
                status_code=403, detail="override_verification requires the admin role"
            )
        state.audit.record(
            "verification.overridden", target=host, actor=caller.get("id"), context=context
        )
        return
    state.audit.record(
        "scan.refused", target=host, reason="target_not_verified", actor=caller.get("id")
    )
    raise HTTPException(
        status_code=422,
        detail=(
            f"target {host} has not been verified as yours "
            f"(DAST_REQUIRE_TARGET_VERIFICATION is on). To verify: "
            f"{_verification_instructions(host)}"
        ),
    )


def _login_summary(record: ScanRecord) -> LoginSummaryOut | None:
    """Non-secret view of a scan's login, so 'Edit & re-run' can pre-fill the form.

    The password / session cookie are never included — they remain encrypted at rest
    and are re-entered by the operator. A plain re-run still runs authenticated
    because it reuses the stored config server-side.
    """
    return _login_summary_from(record.login or state.stored_login(record.id))


def _login_summary_from(login) -> LoginSummaryOut | None:  # type: ignore[no-untyped-def]
    """The secret-free summary of a login config (a dataclass or its dict form)."""
    if login is None:
        return None
    get = login.get if isinstance(login, dict) else lambda k, d=None: getattr(login, k, d)
    # A digest login shares the encrypted login store, tagged mode="digest"; summarise
    # it without ever surfacing the password.
    if get("mode") == "digest":
        return LoginSummaryOut(
            mode="digest", login_url=get("login_url", "") or "",
            username=get("username", "") or "",
            success_contains=get("success_contains"),
        )
    return LoginSummaryOut(
        mode="cookie" if get("session_cookie") or get("browser_state") else "form",
        login_url=get("login_url", "") or "",
        username=get("username", "") or "",
        browser=bool(get("browser", False)),
        has_browser_state=bool(get("browser_state")),
        has_totp=bool(get("totp_secret")),
        totp_field=get("totp_field"),
        signed_out_contains=get("signed_out_contains"),
        signed_out_redirect=get("signed_out_redirect"),
        username_field=get("username_field", "username") or "username",
        password_field=get("password_field", "password") or "password",
        csrf_field=get("csrf_field"),
        verify_url=get("verify_url"),
        success_contains=get("success_contains"),
        extra_fields=dict(get("extra_fields", {}) or {}),
        cookies=dict(get("cookies", {}) or {}),
    )


@app.get("/scan-limits", response_model=ScanLimitsOut)
async def get_scan_limits() -> ScanLimitsOut:
    """This deployment's defaults and ceilings for a scan's speed settings."""
    from .state import scan_limits

    return ScanLimitsOut(**scan_limits())


def _policy_label(policy_id: str | None, result: dict | None = None) -> str:
    """A scan's policy name: the one its result recorded when it ran (a custom policy
    may be renamed or deleted since), else the policy's current name."""
    recorded = ((result or {}).get("policy") or {}).get("name")
    return str(recorded) if recorded else state.policy_name(policy_id)


def _scan_out(record: ScanRecord) -> ScanOut:
    host = record.target or host_of(record.seed_url) or ""
    authorized_by = next(
        (a.authorized_by for a in state.scope.authorizations() if _covers(a.target, host)),
        "",
    )
    return ScanOut(
        id=record.id,
        target=record.target,
        seed_url=record.seed_url,
        status=record.status,
        max_depth=record.max_depth,
        max_pages=record.max_pages,
        active=record.active,
        dynamic=record.dynamic,
        allow_destructive=record.allow_destructive,
        profile=record.profile,
        policy_name=_policy_label(record.profile, record.result),
        started_at=record.started_at,
        finished_at=record.finished_at,
        result=record.result,
        error=record.error,
        authorized_by=authorized_by,
        login=_login_summary(record),
        owner=record.owner,
        workspace_id=record.workspace_id,
        asset_id=record.asset_id,
        rate_limit_rps=record.rate_limit_rps,
        speed=record.speed,
        retest_of=record.retest_of,
        window=record.window,
        continues=record.continues,
        incremental_of=record.incremental_of,
        exclude_paths=list(record.exclude_paths or []),
        saved_target_id=record.saved_target_id,
        api_definition=record.api_summary,
        additional_origins=list(record.additional_origins or []),
    )


_CI_CLIENT = Path(__file__).resolve().parent.parent / "cli" / "novascan_ci.py"


@app.get("/downloads/novascan-ci.py", include_in_schema=True)
async def download_ci_client() -> Response:
    """The dependency-free CI client (Python 3.8+ standard library only). Pipelines
    fetch it from their own NovaScan server, so build agents need nothing installed
    and nothing from the internet."""
    try:
        body = _CI_CLIENT.read_bytes()
    except OSError as exc:
        raise HTTPException(status_code=404, detail="CI client not bundled") from exc
    return Response(
        content=body, media_type="text/x-python; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="novascan-ci.py"'},
    )


@app.get("/healthz")
async def healthz() -> dict[str, object]:
    # browser_available: whether JS/SPA rendering can run here (Playwright + Chromium
    # installed). The dashboard uses it to default the rendering toggle on when it
    # will actually work, instead of shipping a static crawl of every SPA.
    return {"status": "ok", "browser_available": dom_available()}


@app.get("/scope", response_model=ScopeConfigOut)
async def get_scope() -> ScopeConfigOut:
    rules = [
        ScopeRuleOut(
            host=r.host,
            schemes=sorted(r.schemes),
            ports=sorted(r.ports) if r.ports is not None else None,
            include_paths=list(r.include_paths),
            exclude_paths=list(r.exclude_paths),
        )
        for r in state.scope.config.rules
    ]
    return ScopeConfigOut(rules=rules)


@app.put("/scope", response_model=ScopeConfigOut)
async def set_scope(payload: ScopeConfigIn) -> ScopeConfigOut:
    try:
        config = ScopeConfig(rules=tuple(_rule_from_in(r) for r in payload.rules))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    state.set_scope_config(config)
    return await get_scope()


@app.post("/authorizations", response_model=AuthorizationOut, status_code=201)
async def authorize(payload: AuthorizeIn) -> AuthorizationOut:
    if not payload.confirm:
        raise HTTPException(
            status_code=400,
            detail="Authorization requires explicit confirmation (confirm=true).",
        )
    auth = state.authorize(
        target=payload.target,
        authorized_by=payload.authorized_by,
        method=payload.method,
        note=payload.note,
    )
    return AuthorizationOut(
        target=auth.target,
        authorized_by=auth.authorized_by,
        authorized_at=auth.authorized_at,
        method=auth.method,
        note=auth.note,
    )


@app.get("/authorizations", response_model=list[AuthorizationOut])
async def list_authorizations() -> list[AuthorizationOut]:
    return [
        AuthorizationOut(
            target=a.target,
            authorized_by=a.authorized_by,
            authorized_at=a.authorized_at,
            method=a.method,
            note=a.note,
        )
        for a in state.scope.authorizations()
    ]


@app.post("/scans", response_model=ScanOut, status_code=201)
async def start_scan(payload: ScanStartIn, request: Request) -> ScanOut:
    caller = _caller(request)
    workspace_id = _resolve_workspace(caller, payload.workspace_id)
    _require_policy(payload.profile)
    _speed(payload.speed)
    # Reach the operator's localhost from inside the container (no-op on host).
    payload.seed_url = _apply_gateway(payload.seed_url) or payload.seed_url
    # Gate 1: URL must be in scope.
    decision = state.scope.evaluate(payload.seed_url)
    if not decision.allowed:
        state.audit.record(
            "scan.refused", target=host_of(payload.seed_url),
            seed_url=payload.seed_url, reason=decision.reason,
        )
        raise HTTPException(status_code=403, detail=f"seed URL out of scope: {decision.reason}")

    # Gate 2: target must be explicitly authorized.
    if not state.scope.is_authorized(host_of(payload.seed_url) or ""):
        state.audit.record(
            "scan.refused", target=host_of(payload.seed_url),
            seed_url=payload.seed_url, reason="target_not_authorized",
        )
        raise HTTPException(
            status_code=403,
            detail="target not authorized — POST /authorizations first",
        )
    _enforce_verification(
        host_of(payload.seed_url) or "", caller, payload.override_verification, "scan"
    )

    login = _login_from(payload.login)
    digest = _digest_from(payload.login)
    oauth = _oauth_from(payload.oauth)
    record = _create_scan_or_422(
        payload.seed_url,
        max_depth=payload.max_depth,
        max_pages=payload.max_pages,
        active=payload.active,
        dynamic=payload.dynamic,
        allow_destructive=payload.allow_destructive,
        profile=payload.profile,
        auth_headers={
            **(payload.auth_headers or {}),
            **(_basic_auth_headers(payload.login) or {}),
        } or None,
        auth_query=payload.auth_query,
        auth_cookies=payload.auth_cookies,
        login=login,
        digest=digest,
        oauth=oauth,
        dynamic_token=_dynamic_token_from(payload.dynamic_token),
        secondary_login=_secondary_login_from(payload.secondary_login),
        personas=_personas_from(payload.personas),
        api_definition=_definition_from(payload.api_definition),
        site_type=payload.site_type,
        endpoint_filter=_endpoint_filter(payload.endpoint_filter),
        owner=caller["id"],
        workspace_id=workspace_id,
        rate_limit_rps=payload.rate_limit_rps,
        speed=_speed(payload.speed),
        window=_window(payload.window),
        exclude_paths=payload.exclude_paths,
        additional_origins=_scoped_origins(
            payload.additional_origins, payload.seed_url, caller,
            payload.override_verification,
        ),
    )
    await _dispatch(record, login)
    return _scan_out(record)


@app.post("/api-definitions/preview", response_model=ApiDefinitionPreviewOut)
async def preview_api_definition(payload: ApiDefinitionPreviewIn) -> ApiDefinitionPreviewOut:
    """Show what an API definition declares — endpoints and authentication — without
    storing it or scanning anything.

    This is how an operator sees the attack surface *before* committing to it: which
    operations exist, which of them write, and which credentials the API says it
    wants. Nothing is persisted (the document is parsed in memory and dropped) and
    nothing is fetched, so this needs no authorization for a target host — it touches
    no network at all.

    What comes back is derived, never the document: endpoint metadata, and auth
    scheme *names and types*. Definitions routinely carry live tokens; none of them
    are read, and none come back.
    """
    definition = _definition_from(payload.definition)
    if definition is None:
        raise HTTPException(status_code=422, detail="api_definition: the definition is empty")
    content = definition.get("content") or ""
    if not content and definition.get("source_url"):
        raise HTTPException(
            status_code=422,
            detail=(
                "api_definition: a definition given as a URL is fetched when the scan "
                "runs, through the scan's own scope gate, so there is nothing to "
                "preview yet. Paste the document to preview it, or start the scan and "
                "read the endpoint coverage it reports."
            ),
        )
    fmt = resolved_format(payload.definition.format, content)
    try:
        result = parse_definition(
            fmt, content,
            base_url=payload.base_url or None,
            environment=definition.get("environment"),
        )
    except DefinitionError as exc:
        raise HTTPException(status_code=422, detail=f"api_definition: {exc}") from exc
    return ApiDefinitionPreviewOut(
        format=fmt,
        endpoints=[ApiEndpointOut(**op.to_dict()) for op in result.operations],
        auth_schemes=[ApiAuthSchemeOut(**s.to_dict()) for s in result.auth_schemes],
        warnings=list(result.warnings),
        inputs=len(result.inputs),
    )


@app.post("/api-definitions/infer", response_model=ApiInferOut)
async def infer_api_definition(payload: ApiInferIn) -> ApiInferOut:
    """Describe the API a HAR capture exercises as an OpenAPI 3 document.

    Routes are templated (``/users/41`` → ``/users/{userId}``), parameter and body
    types and required fields are inferred from the observed values, and each
    observed response status gets a schema read off the JSON bodies. Deterministic
    statistics over the capture — no model, no network, nothing stored.

    A capture of a logged-in session holds live credentials: no header or cookie
    value is copied, examples are withheld for anything secret- or person-shaped,
    and response bodies contribute types only. The document is a starting point to
    review; it is usable directly as a scan's ``api_definition`` (format openapi).
    """
    if detect_format(payload.content) != "har":
        raise HTTPException(
            status_code=422,
            detail="not a HAR capture — export one from the browser's devtools "
            "(Network tab → Save all as HAR)",
        )
    result = infer_openapi(
        payload.content,
        base_url=payload.base_url or None,
        include_hosts={h.strip().lower() for h in payload.hosts if h.strip()} or None,
        title=payload.title or None,
    )
    if not result.operations:
        raise HTTPException(
            status_code=422,
            detail="api_definition: " + ("; ".join(result.warnings) or "no API requests found"),
        )
    return ApiInferOut(**result.to_dict())


def _endpoint_filter(selectors) -> list[dict] | None:  # type: ignore[no-untyped-def]
    """The operator's endpoint selection as the state layer stores it, or None for
    "every operation" — which is what an empty selection and an absent one both mean."""
    if not selectors:
        return None
    return [{"method": s.method.upper(), "path": s.path} for s in selectors]


def _require_policy(policy_id: str | None):  # type: ignore[no-untyped-def]
    """The named scan policy, or a 422 (api/routes_policies.py)."""
    from .routes_policies import require_policy

    return require_policy(policy_id)


def _profile_credentials(profile_id: str, target_url: str, authorized_by: str,
                         method: str) -> dict:
    """The ``create_scan`` credentials of a sign-in profile for ``target_url``, or a
    422 (unknown profile, or not one for this host). A profile's token endpoint is a
    real outbound request, so it is authorized here, under this scan's attestation."""
    try:
        creds = state.profile_scan_kwargs(profile_id, target_url)
    except KeyError as exc:
        raise HTTPException(status_code=422, detail=f"unknown sign-in profile {profile_id!r}") \
            from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    for config, what in ((creds.get("oauth"), "oauth token endpoint"),
                         (creds.get("dynamic_token"), "token service")):
        if config is not None:
            _authorize_token_endpoint(config.token_url, authorized_by, f"{method} ({what})")
    if creds.get("login") is not None:
        _login_in_scope(creds["login"])  # the same rule as a login given directly
    return creds


def _profile_precheck(profile_id: str, target_url: str) -> None:
    """A 422 unless the profile exists and is for this host. Run before anything is
    recorded, so a wrong pick authorizes nothing."""
    try:
        state.profile_scan_kwargs(profile_id, _apply_gateway(target_url) or target_url)
    except KeyError as exc:
        raise HTTPException(status_code=422, detail=f"unknown sign-in profile {profile_id!r}") \
            from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _no_credentials_beside(payload) -> None:  # type: ignore[no-untyped-def]
    """A sign-in profile replaces the credentials: refuse both at once."""
    given = [k for k in ("login", "auth_headers", "auth_query", "auth_cookies", "oauth",
                         "dynamic_token") if getattr(payload, k, None)]
    if given:
        raise HTTPException(status_code=422, detail="use a sign-in profile or credentials, "
                            "not both (" + ", ".join(given) + " given)")


def _window(window_in) -> dict | None:  # type: ignore[no-untyped-def]
    """The scan window as stored (scheduling/window.py), or None for any time."""
    return window_in.stored() if window_in is not None else None


def _speed(speed_in) -> dict | None:  # type: ignore[no-untyped-def]
    """The speed settings that were set, or a 422 naming the ceiling one exceeds."""
    from .state import speed_problems

    speed = speed_in.stored() if speed_in is not None else None
    problems = speed_problems(speed)
    if problems:
        raise HTTPException(status_code=422, detail="speed: " + "; ".join(problems))
    return speed


def _create_scan_or_422(seed_url: str, **kwargs) -> ScanRecord:  # type: ignore[no-untyped-def]
    """``state.create_scan``, with an unusable API definition or an unknown scan
    policy reported as a 422."""
    _require_policy(kwargs.get("profile"))
    try:
        return state.create_scan(seed_url, **kwargs)
    except DefinitionError as exc:
        raise HTTPException(status_code=422, detail=f"api_definition: {exc}") from exc


def _definition_from(definition_in) -> dict | None:  # type: ignore[no-untyped-def]
    """The API definition as the state layer stores it, or None.

    A ``source_url`` is checked against scope here — the same rule as an OAuth token
    endpoint — so naming a URL cannot make the scanner fetch somewhere it is not
    permitted to go. The fetch itself happens when the scan runs.
    """
    if definition_in is None:
        return None
    source_url = (getattr(definition_in, "source_url", "") or "").strip()
    if source_url:
        source_url = _apply_gateway(source_url) or source_url
        if not state.scope.evaluate(source_url).allowed or not state.scope.is_authorized(
            host_of(source_url) or ""
        ):
            raise HTTPException(
                status_code=403,
                detail=(
                    "the API definition URL is out of scope or not authorized. Fetching "
                    "it is a real request and is gated like any other — authorize its "
                    "host first."
                ),
            )
    return {
        "format": definition_in.format,
        "content": definition_in.content,
        "source_url": source_url,
        "environment": definition_in.environment,
        "filename": definition_in.filename,
    }


def _secondary_login_from(login_in):  # type: ignore[no-untyped-def]
    """The second identity for the IDOR/BOLA checks: a form login or session cookie.
    Digest has no session to compare, so it is refused up front."""
    if login_in is None:
        return None
    if getattr(login_in, "mode", None) == "digest":
        raise HTTPException(
            status_code=422,
            detail="secondary_login must be a form login or session cookie, not digest",
        )
    return _login_from(login_in)


def _personas_from(personas_in):  # type: ignore[no-untyped-def]
    """Other accounts for the access-control checks (scanner/personas.py). Each signs
    in as the second account does (a form login or session cookie, not digest) or sends
    fixed headers; a login page passes the same scope rule as the main login's."""
    if not personas_in:
        return None
    from scanner.personas import Persona

    return [Persona(label=p.label.strip(), level=p.level,
                    login=_secondary_login_from(p.login) if p.login is not None else None,
                    headers=dict(p.auth_headers) if p.auth_headers else None,
                    shares_data=p.shares_data)
            for p in personas_in]


def _authorize_token_endpoint(token_url: str, authorized_by: str, method: str) -> None:
    """Make an OAuth2 token endpoint reachable under the scan's attestation.

    The identity provider is usually a separate host. When nothing in scope covers
    it yet, add a rule restricted to the token endpoint's own path — so the scanner
    can fetch a token there but never crawls or attacks the rest of the IdP — and
    authorize the host. A host the operator has already scoped some other way is
    left alone; ``_oauth_from`` then reports it clearly if it is not authorized."""
    token_url = _apply_gateway(token_url) or token_url
    parts = urlsplit(token_url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise HTTPException(status_code=422, detail="oauth.token_url must be an http(s) URL")
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if state.scope.is_authorized(host) and state.scope.evaluate(token_url).allowed:
        return
    if any(
        r.host_matches(host) and parts.scheme in r.schemes and port in r.effective_ports()
        for r in state.scope.config.rules
    ):
        # The operator scoped this origin some other way; leave it alone and let the
        # caller report plainly if it is not authorized. A rule for the same host on
        # another port is not that: a SPA scoped at :5173 says nothing about its API
        # at :8000, and treating it as if it did refused every such token service.
        return
    egress = egress_refusal(host)
    if egress is not None:
        raise HTTPException(
            status_code=422, detail=f"OAuth2 token endpoint refused by egress policy ({egress})"
        )
    rule = ScopeRule(
        host=host, schemes=frozenset({parts.scheme}), ports=frozenset({port}),
        include_paths=("^" + re.escape(parts.path or "/") + "$",),
    )
    state.set_scope_config(ScopeConfig(rules=(*state.scope.config.rules, rule)))
    state.authorize(
        host, authorized_by=authorized_by, method=method,
        note=f"OAuth2 token endpoint only ({parts.path or '/'})",
    )


_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _host_gateway() -> str:
    return os.environ.get("DAST_HOST_GATEWAY", "").strip()


def _apply_gateway(url: str | None) -> str | None:
    """Map a localhost/127.0.0.1 URL to the configured host gateway so a scanner
    running in a container can reach services on the operator's machine. No-op when
    DAST_HOST_GATEWAY is unset (scanner running directly on the host)."""
    gw = _host_gateway()
    if not gw or not url:
        return url
    parts = urlsplit(url)
    if (parts.hostname or "").lower() not in _LOCAL_HOSTS:
        return url
    auth = ""
    if parts.username:
        auth = parts.username + (f":{parts.password}" if parts.password else "") + "@"
    netloc = f"{auth}{gw}" + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme, netloc, parts.path or "", parts.query, parts.fragment))


def _digest_from(login_in):  # type: ignore[no-untyped-def]
    """Build a DigestLoginConfig when the login block requests Digest auth, else None.

    The login URL (a Digest-protected page) must be in scope and authorized, exactly
    like a form login's login/verify URL — the handshake is a real outbound request."""
    if login_in is None or getattr(login_in, "mode", None) != "digest":
        return None
    from scanner.http_engine.auth import DigestLoginConfig

    login_url = _apply_gateway(login_in.login_url) or login_in.login_url
    if not login_url:
        raise HTTPException(status_code=422, detail="digest login requires a login_url")
    if (
        not state.scope.evaluate(login_url).allowed
        or not state.scope.is_authorized(host_of(login_url) or "")
    ):
        raise HTTPException(
            status_code=403,
            detail=(
                "digest login URL out of scope or not authorized. If it is on another "
                f"origin of this app, add {origin_of(login_url)} to '{ORIGINS_FIELD}'"
            ),
        )
    return DigestLoginConfig(
        login_url=login_url,
        username=login_in.username,
        password=login_in.password,
        success_contains=login_in.success_contains,
        failure_contains=login_in.failure_contains,
    )


def _basic_auth_headers(login_in) -> dict[str, str] | None:  # type: ignore[no-untyped-def]
    """HTTP Basic as a first-class mode: the credential becomes an Authorization
    header here, so nobody has to base64 a username and password by hand and paste
    the result into a "custom header" box (where a typo is silently a failed scan)."""
    if login_in is None or getattr(login_in, "mode", None) != "basic":
        return None
    if not login_in.username:
        raise HTTPException(status_code=422, detail="basic auth requires a username")
    from scanner.http_engine import basic_auth_header

    return {"Authorization": basic_auth_header(login_in.username, login_in.password)}


def _totp_secret(raw: str | None) -> str | None:
    """The base32 secret, from the secret or an otpauth:// link, or a 422."""
    from scanner.http_engine.otp import normalize_secret, valid_secret

    if not (raw or "").strip():
        return None
    if not valid_secret(raw or ""):
        raise HTTPException(status_code=422, detail="login.totp_secret: not a base32 "
                            "authenticator secret or an otpauth:// link")
    return normalize_secret(raw or "")


def _login_from(login_in, *, check_scope: bool = True):  # type: ignore[no-untyped-def]
    # Digest does a handshake; basic is a static header — neither is a form login.
    if login_in is None or getattr(login_in, "mode", None) in {"digest", "basic"}:
        return None
    login = FormLoginConfig(
        login_url=_apply_gateway(login_in.login_url),
        username_field=login_in.username_field,
        password_field=login_in.password_field,
        username=login_in.username,
        password=login_in.password,
        extra_fields=login_in.extra_fields,
        prefetch=login_in.prefetch,
        csrf_field=login_in.csrf_field,
        cookies=login_in.cookies,
        verify_url=_apply_gateway(login_in.verify_url),
        success_contains=login_in.success_contains,
        failure_contains=login_in.failure_contains,
        session_cookie=login_in.session_cookie,
        browser=bool(getattr(login_in, "browser", False)),
        browser_state=(getattr(login_in, "browser_state", None) or "").strip() or None,
        totp_secret=_totp_secret(getattr(login_in, "totp_secret", None)),
        totp_field=(getattr(login_in, "totp_field", None) or "").strip() or None,
        totp_digits=int(getattr(login_in, "totp_digits", 6) or 6),
        totp_period=int(getattr(login_in, "totp_period", 30) or 30),
        totp_algorithm=str(getattr(login_in, "totp_algorithm", "SHA1") or "SHA1"),
        signed_out_contains=(getattr(login_in, "signed_out_contains", None) or "").strip()
        or None,
        signed_out_redirect=(getattr(login_in, "signed_out_redirect", None) or "").strip()
        or None,
    )
    if login.browser_state:
        # Read it now, so a file that will not load is a clear 422 on submit rather
        # than a scan that fails at its first step.
        from scanner.crawler.browser_login import session_from_text

        try:
            session_from_text(login.browser_state, login.verify_url or login.login_url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"browser session: {exc}") from exc
    if login.browser and not login.login_url:
        raise HTTPException(status_code=422, detail="browser login needs the login page URL")
    # Whatever URL the authenticator will actually fetch (login form, or the verify
    # page in cookie mode) must be in scope + authorized. A sign-in profile is checked
    # where a scan uses it instead (``_profile_credentials``).
    if check_scope:
        _login_in_scope(login)
    return login


def _login_in_scope(login) -> None:  # type: ignore[no-untyped-def]
    """A 403 unless the URL a login will fetch is in scope and authorized."""
    check_url = login.login_url or login.verify_url or ""
    if check_url and (
        not state.scope.evaluate(check_url).allowed
        or not state.scope.is_authorized(host_of(check_url) or "")
    ):
        raise HTTPException(
            status_code=403,
            detail=(
                "login/verify URL out of scope or not authorized. If it is on another "
                f"origin of this app, add {origin_of(check_url)} to '{ORIGINS_FIELD}'"
            ),
        )


def _dynamic_token_from(token_in, *, check_scope: bool = True):  # type: ignore[no-untyped-def]
    """Validated request model → engine config, with the same scope rule as OAuth.

    The auth service is a real outbound request and usually a different host from the
    target, so it must be in scope and authorized. Catching that here gives a clear
    403 up front rather than a scan that fails at its first request. ``check_scope``
    is off only where a config is stored for later and authorized when used (a
    sign-in profile).
    """
    if token_in is None:
        return None
    from scanner.http_engine import DynamicTokenConfig

    token_url = _apply_gateway(token_in.token_url) or token_in.token_url
    if check_scope and (not state.scope.evaluate(token_url).allowed
                        or not state.scope.is_authorized(host_of(token_url) or "")):
        raise HTTPException(
            status_code=403,
            detail=(
                "the token service is out of scope or not authorized — it is often a "
                "different host from the target and must be authorized separately."
            ),
        )
    try:
        return DynamicTokenConfig(
            token_url=token_url,
            method=token_in.method,
            headers=dict(token_in.headers),
            body=token_in.body,
            extract_kind=token_in.extract_kind,
            extract_expr=token_in.extract_expr,
            apply_location=token_in.apply_location,
            apply_name=token_in.apply_name,
            apply_prefix=token_in.apply_prefix,
            refresh_every_s=token_in.refresh_every_s,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"dynamic_token: {exc}") from exc


def _oauth_from(oauth_in, *, check_scope: bool = True):  # type: ignore[no-untyped-def]
    if oauth_in is None:
        return None
    from scanner.http_engine import OAuth2Config

    token_url = _apply_gateway(oauth_in.token_url) or oauth_in.token_url
    # The token endpoint is a real outbound request; it must be in scope and
    # authorized like the target. The IdP is usually a separate host, so this catches
    # the common "forgot to authorize the identity provider" misconfiguration up
    # front with a clear 403 rather than failing the scan later. ``check_scope`` is
    # off only for a sign-in profile, whose endpoint is authorized when a scan uses it.
    if check_scope and (not state.scope.evaluate(token_url).allowed
                        or not state.scope.is_authorized(host_of(token_url) or "")):
        raise HTTPException(
            status_code=403,
            detail=(
                "OAuth2 token endpoint out of scope or not authorized — its host is "
                "usually the identity provider, a different host than the target, and "
                "must be authorized separately."
            ),
        )
    try:
        return OAuth2Config(
            token_url=token_url,
            client_id=oauth_in.client_id,
            client_secret=oauth_in.client_secret,
            grant=oauth_in.grant,
            scope=oauth_in.scope,
            username=oauth_in.username,
            password=oauth_in.password,
            refresh_token=oauth_in.refresh_token,
            use_basic_auth=oauth_in.use_basic_auth,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


async def _dispatch(record: ScanRecord, login=None) -> None:  # type: ignore[no-untyped-def]
    # Every scan type goes to the worker when a queue is configured. The worker
    # rehydrates the whole scan from the DB by id: dynamic / allow_destructive /
    # profile ride in the persisted scan config, and the form login, static auth
    # headers and OAuth client are stored encrypted per scan (see
    # AppState.create_scan / load_scan_for_run). The worker image carries the
    # browser, so dynamic scans are queued too. ``login`` is kept for callers only.
    del login
    if state.hold_for_window(record):
        return  # waiting: the scheduler tick dispatches it when its window opens
    if state.queue_pool is not None:
        await state.queue_pool.enqueue_job("run_scan_job", record.id)
    else:
        state.launch(record)


def _checked_origins(
    origins: list[str] | None, target_url: str, caller: dict, override: bool, method: str
) -> list[str]:
    """The additional origins, gateway-mapped, each through the target's own gates
    (egress, ownership verification). Records nothing, so a bad entry adds none."""
    seed = urlsplit(target_url)
    out: dict[str, None] = {}
    for value in origins or []:
        origin = origin_of(_apply_gateway(value) or value)
        if origin == origin_of(target_url) or origin in out:
            continue
        host = host_of(origin) or ""
        egress = egress_refusal(host)
        if egress is not None:
            raise HTTPException(
                status_code=422,
                detail=f"additional origin {origin} refused by egress policy ({egress})",
            )
        limited = origins_scope.restriction(state.scope.config, origin)
        if limited:
            raise HTTPException(status_code=422, detail=limited)
        if host != seed.hostname:  # the target's own host was verified with it
            _enforce_verification(host, caller, override, method)
        out[origin] = None
    return list(out)


def _scoped_origins(
    origins: list[str] | None, seed_url: str, caller: dict, override: bool
) -> list[str]:
    """POST /scans's additional origins: that path takes no attestation, so each
    must already be in scope and authorized, like its seed. Refused with 403
    naming the origin otherwise."""
    out: dict[str, None] = {}
    for value in origins or []:
        origin = origin_of(_apply_gateway(value) or value)
        if not origin or origin == origin_of(seed_url):
            continue
        host = host_of(origin) or ""
        egress = egress_refusal(host)
        if egress is not None:
            raise HTTPException(
                status_code=422,
                detail=f"additional origin {origin} refused by egress policy ({egress})",
            )
        # The origin itself, whatever path limits its rule sets.
        decision = state.scope.evaluate(origin + "/")
        reachable = decision.allowed or decision.reason in {
            "path_excluded", "path_not_included",
        }
        if not reachable or not state.scope.is_authorized(host):
            raise HTTPException(
                status_code=403,
                detail=f"additional origin {origin} is not in scope and authorized: add it "
                "to scope (POST /scope) and authorize it (POST /authorizations), or use "
                "POST /quickscan, which scopes it under your attestation",
            )
        if host != host_of(seed_url):
            _enforce_verification(host, caller, override, "scan")
        out[origin] = None
    return list(out)


def _add_origins(
    origins: list[str], target_url: str, authorized_by: str, method: str,
    caller: dict, exclude_paths: list[str] | None = None,
) -> None:
    """Scope and authorize origins that passed :func:`_checked_origins`. The scan's
    path exclusions follow them: /logout on the API ends the session too."""
    for origin in origins:
        config = origins_scope.with_origin(state.scope.config, origin)
        if config is not state.scope.config:
            state.set_scope_config(config)
        if exclude_paths:
            state.apply_exclusions(origin, list(exclude_paths))
        host = host_of(origin) or ""
        if host != host_of(target_url) or not state.scope.is_authorized(host):
            state.authorize(
                host, authorized_by=authorized_by, method=method,
                note=f"additional origin of {origin_of(target_url)}",
            )
        state.audit.record(
            "scope.origin_added", target=host, origin=origin, of=origin_of(target_url),
            authorized_by=authorized_by, actor=caller.get("id"),
        )


def _scope_and_authorize(
    target_url: str,
    authorized_by: str,
    confirm: bool,
    method: str,
    caller: dict | None = None,
    override_verification: bool = False,
    exclude_paths: list[str] | None = None,
    additional_origins: list[str] | None = None,
) -> str:
    """:func:`_scope_authorize_origins` for a caller that keeps no origin list."""
    return _scope_authorize_origins(
        target_url, authorized_by, confirm, method, caller, override_verification,
        exclude_paths, additional_origins,
    )[0]


def _scope_authorize_origins(
    target_url: str,
    authorized_by: str,
    confirm: bool,
    method: str,
    caller: dict | None = None,
    override_verification: bool = False,
    exclude_paths: list[str] | None = None,
    additional_origins: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Validate the target, ensure it's in scope, and record the authorization.
    Returns the (gateway-applied) target URL and its checked additional origins,
    which the scan must keep: a scan reaches only its own origins (ScanScope).
    Raises HTTPException on bad input.

    With DAST_REQUIRE_TARGET_VERIFICATION on, an unverified host is refused (422)
    before anything is recorded, unless an admin passes ``override_verification``."""
    target_url = _apply_gateway(target_url) or target_url
    parts = urlsplit(target_url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise HTTPException(status_code=422, detail="target must be an http(s) URL")
    if not confirm or not authorized_by.strip():
        raise HTTPException(status_code=400, detail="authorization attestation required")
    host = parts.hostname
    # Egress policy before anything is recorded: a scan of the cloud metadata
    # service (or, in strict mode, a private network) is refused outright rather
    # than self-authorized and then blocked at the wire.
    egress = egress_refusal(host)
    if egress is not None:
        raise HTTPException(
            status_code=422,
            detail=f"target refused by egress policy ({egress}); see DAST_ALLOW_PRIVATE_TARGETS",
        )
    caller = caller or _ANONYMOUS_ADMIN
    _enforce_verification(host, caller, override_verification, method)
    origins = _checked_origins(
        additional_origins, target_url, caller, override_verification, method
    )
    port = parts.port or (443 if parts.scheme == "https" else 80)
    rules = list(state.scope.config.rules)
    covered = any(
        r.host_matches(host) and parts.scheme in r.schemes and port in r.effective_ports()
        for r in rules
    )
    if not covered:
        rules.append(
            ScopeRule(host=host, schemes=frozenset({parts.scheme}), ports=frozenset({port}))
        )
        state.set_scope_config(ScopeConfig(rules=tuple(rules)))
    if exclude_paths:
        try:
            state.apply_exclusions(target_url, list(exclude_paths))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    state.authorize(host, authorized_by=authorized_by, method=method)
    _add_origins(origins, target_url, authorized_by, method, caller, exclude_paths)
    return target_url, origins


@app.post("/quickscan", response_model=ScanOut, status_code=201)
async def quickscan(payload: QuickScanIn, request: Request) -> ScanOut:
    """Scope + authorize + scan in one call, deriving scope from the target URL."""
    caller = _caller(request)
    workspace_id = _resolve_workspace(caller, payload.workspace_id)
    _require_policy(payload.profile)
    _speed(payload.speed)
    if payload.sign_in_profile:
        _no_credentials_beside(payload)
        _profile_precheck(payload.sign_in_profile, payload.target_url)
    target_url, origins = _scope_authorize_origins(
        payload.target_url, payload.authorized_by, payload.confirm, "quickscan",
        caller, payload.override_verification, payload.exclude_paths,
        payload.additional_origins,
    )
    login = _login_from(payload.login)
    digest = _digest_from(payload.login)
    # Token endpoints are authorized before their configs are built: building one
    # checks its endpoint is in scope.
    if payload.oauth is not None:
        _authorize_token_endpoint(
            payload.oauth.token_url, payload.authorized_by, "quickscan (oauth token endpoint)"
        )
    if payload.dynamic_token is not None:
        _authorize_token_endpoint(
            payload.dynamic_token.token_url, payload.authorized_by,
            "quickscan (token service)",
        )
    if payload.sign_in_profile:
        creds = _profile_credentials(payload.sign_in_profile, target_url,
                                     payload.authorized_by, "quickscan")
        # A second account for the authorization checks is another identity, not
        # the profile's: it may come with one.
        if payload.secondary_login is not None:
            creds["secondary_login"] = _secondary_login_from(payload.secondary_login)
        creds["personas"] = _personas_from(payload.personas)
    else:
        creds = {
            "auth_headers": {**(payload.auth_headers or {}),
                             **(_basic_auth_headers(payload.login) or {})} or None,
            "login": login, "digest": digest, "oauth": _oauth_from(payload.oauth),
            "dynamic_token": _dynamic_token_from(payload.dynamic_token),
            "secondary_login": _secondary_login_from(payload.secondary_login),
            "personas": _personas_from(payload.personas),
        }
    record = _create_scan_or_422(
        target_url,
        max_depth=payload.max_depth,
        max_pages=payload.max_pages,
        active=payload.active,
        dynamic=payload.dynamic,
        allow_destructive=payload.allow_destructive,
        profile=payload.profile,
        **creds,
        auth_query=payload.auth_query,
        auth_cookies=payload.auth_cookies,
        api_definition=_definition_from(payload.api_definition),
        site_type=payload.site_type,
        endpoint_filter=_endpoint_filter(payload.endpoint_filter),
        owner=caller["id"],
        workspace_id=workspace_id,
        rate_limit_rps=payload.rate_limit_rps,
        speed=_speed(payload.speed),
        window=_window(payload.window),
        exclude_paths=payload.exclude_paths,
        additional_origins=origins,
    )
    await _dispatch(record, login)
    return _scan_out(record)


@app.post("/sign-in-check", response_model=SignInCheckOut)
async def sign_in_check(payload: QuickScanIn, request: Request) -> SignInCheckOut:
    """Sign in as a scan with these settings would, and compare the check page signed
    in and signed out — before spending a scan on it. Takes the same body as
    /quickscan (and the same attestation, since it sends a login to the target); no
    scan is created."""
    caller = _caller(request)
    if payload.sign_in_profile:
        _no_credentials_beside(payload)
        _profile_precheck(payload.sign_in_profile, payload.target_url)
    target_url, origins = _scope_authorize_origins(
        payload.target_url, payload.authorized_by, payload.confirm, "sign-in-check",
        caller, payload.override_verification, payload.exclude_paths,
        payload.additional_origins,
    )
    if payload.oauth is not None:
        _authorize_token_endpoint(
            payload.oauth.token_url, payload.authorized_by, "sign-in-check (oauth token endpoint)"
        )
    if payload.dynamic_token is not None:
        _authorize_token_endpoint(
            payload.dynamic_token.token_url, payload.authorized_by,
            "sign-in-check (token service)",
        )
    if payload.sign_in_profile:
        # The profile's credentials, checked the way a scan with it would sign in.
        creds = _profile_credentials(payload.sign_in_profile, target_url,
                                     payload.authorized_by, "sign-in-check")
    else:
        creds = {
            "auth_headers": {**(payload.auth_headers or {}),
                             **(_basic_auth_headers(payload.login) or {})} or None,
            "login": _login_from(payload.login), "digest": _digest_from(payload.login),
            "oauth": _oauth_from(payload.oauth),
            "dynamic_token": _dynamic_token_from(payload.dynamic_token),
        }
    record = ScanRecord(
        id="sign-in-check", seed_url=target_url, target=host_of(target_url),
        auth_headers=creds.get("auth_headers"),
        auth_query=payload.auth_query, auth_cookies=payload.auth_cookies,
        login=creds.get("login"), digest=creds.get("digest"),
        oauth=creds.get("oauth"), dynamic_token=creds.get("dynamic_token"),
        secondary_login=_secondary_login_from(payload.secondary_login),
        personas=_personas_from(payload.personas),
        rate_limit_rps=payload.rate_limit_rps, additional_origins=origins or None,
    )
    try:
        result = await state.check_sign_in(record)
    except ScopeError as exc:
        raise HTTPException(status_code=403, detail=f"refused by scope: {exc.reason}") from exc
    state.audit.record("sign_in.checked", target=record.target, actor=caller["id"],
                       signed_in=result["signed_in"], distinguishable=result["distinguishable"])
    return SignInCheckOut(**result)


@app.post("/scans/{scan_id}/cancel", response_model=ScanOut)
async def cancel_scan(scan_id: str, request: Request) -> ScanOut:
    """Request cancellation of a running/queued scan. The worker stops it at the
    next governance check and finalizes with partial results."""
    _require_scan(scan_id, request)  # 404 if unknown / not visible
    state.request_cancel(scan_id, actor=_caller(request)["id"])
    return _scan_out(_require_scan(scan_id, request))


@app.post("/scans/clear-failed")
async def clear_failed_scans(request: Request) -> dict:
    """Delete failed / refused / stopped / cancelled scans in one call — every one
    for an admin, otherwise only those the caller can see."""
    caller = _caller(request)
    if _is_admin(caller):
        return {"deleted": state.clear_failed_scans(actor=caller["id"])}
    ids = [d["id"] for d in _visible_scan_rows(caller)]
    return {"deleted": state.clear_failed_scans(ids, actor=caller["id"])}


@app.delete("/scans/{scan_id}", status_code=204)
async def delete_scan(scan_id: str, request: Request) -> Response:
    _require_scan(scan_id, request)  # 404 if unknown / not visible
    state.delete_scan(scan_id, actor=_caller(request)["id"])
    return Response(status_code=204)


# ------------------------------------------------------------------ schedules
def _schedule_out(sched) -> ScheduleOut:  # type: ignore[no-untyped-def]
    cfg = sched.scan_config or {}
    return ScheduleOut(
        id=sched.id,
        seed_url=sched.seed_url,
        target=host_of(sched.seed_url),
        cron=sched.spec.cron,
        interval_seconds=sched.spec.interval_seconds,
        enabled=sched.enabled,
        next_run_at=sched.next_run_at,
        last_run_at=sched.last_run_at,
        max_depth=cfg.get("max_depth", 2),
        max_pages=cfg.get("max_pages", 50),
        active=cfg.get("active", True),
        dynamic=cfg.get("dynamic", False),
        profile=cfg.get("profile") or "deep",
        policy_name=state.policy_name(cfg.get("profile") or "deep"),
        allow_destructive=bool(cfg.get("allow_destructive", False)),
        rate_limit_rps=cfg.get("rate_limit_rps"),
        speed=cfg.get("speed") or None,
        window=cfg.get("window") or None,
        exclude_paths=list(cfg.get("exclude_paths") or []),
        authorized_by=getattr(sched, "authorized_by", ""),
        owner=getattr(sched, "owner", None),
        workspace_id=getattr(sched, "workspace_id", None),
        created_at=getattr(sched, "created_at", None),
        target_id=getattr(sched, "target_id", None),
        additional_origins=list(cfg.get("additional_origins") or []),
    )


def _require_schedule(request: Request, schedule_id: str):  # type: ignore[no-untyped-def]
    sched = state.get_schedule(schedule_id)
    if sched is None or not _visible(
        _caller(request), getattr(sched, "owner", None), getattr(sched, "workspace_id", None)
    ):
        raise HTTPException(status_code=404, detail="schedule not found")
    return sched


@app.post("/schedules", response_model=ScheduleOut, status_code=201)
async def create_schedule(payload: ScheduleIn, request: Request) -> ScheduleOut:
    """Register a recurring scan (cron or interval). Scopes + authorizes the target so
    the scan can run unattended when it fires."""
    from scheduling import ScheduleSpec

    caller = _caller(request)
    workspace_id = _resolve_workspace(caller, payload.workspace_id)
    _require_policy(payload.profile)
    speed = _speed(payload.speed)
    try:
        spec = ScheduleSpec(cron=payload.cron, interval_seconds=payload.interval_seconds)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if payload.target_id:
        from .routes_targets import require_target

        target = require_target(request, payload.target_id)
        host = host_of(target["seed_url"]) or ""
        if not state.scope.is_authorized(host):
            raise HTTPException(
                status_code=403, detail="target no longer authorized — re-authorize it"
            )
        _enforce_verification(host, caller, payload.override_verification, "schedule")
        sched = state.add_schedule(
            target["seed_url"], spec,
            owner=caller["id"],
            workspace_id=workspace_id or target.get("workspace_id"),
            authorized_by=target.get("authorized_by") or "",
            target_id=target["id"],
        )
        return _schedule_out(sched)
    if not payload.target_url:
        raise HTTPException(status_code=422, detail="target_url or target_id is required")
    target_url, origins = _scope_authorize_origins(
        payload.target_url, payload.authorized_by, payload.confirm, "schedule",
        caller, payload.override_verification, payload.exclude_paths,
        payload.additional_origins,
    )
    sched = state.add_schedule(
        target_url,
        spec,
        scan_config={
            "max_depth": payload.max_depth,
            "max_pages": payload.max_pages,
            "active": payload.active,
            "dynamic": payload.dynamic,
            "profile": payload.profile,
            "allow_destructive": payload.allow_destructive,
            "rate_limit_rps": payload.rate_limit_rps,
            "exclude_paths": list(payload.exclude_paths),
            "additional_origins": origins,
            "speed": speed,
            "window": _window(payload.window),
        },
        owner=caller["id"],
        workspace_id=workspace_id,
        authorized_by=payload.authorized_by,
    )
    return _schedule_out(sched)


@app.get("/schedules", response_model=list[ScheduleOut])
async def list_schedules(request: Request) -> list[ScheduleOut]:
    caller = _caller(request)
    return [
        _schedule_out(s)
        for s in state.list_schedules()
        if _visible(caller, getattr(s, "owner", None), getattr(s, "workspace_id", None))
    ]


@app.get("/schedules/{schedule_id}", response_model=ScheduleOut)
async def get_schedule(schedule_id: str, request: Request) -> ScheduleOut:
    return _schedule_out(_require_schedule(request, schedule_id))


@app.patch("/schedules/{schedule_id}", response_model=ScheduleOut)
async def update_schedule(
    schedule_id: str, payload: SchedulePatchIn, request: Request
) -> ScheduleOut:
    from scheduling import ScheduleSpec

    caller = _caller(request)
    _require_schedule(request, schedule_id)
    if payload.profile is not None:
        _require_policy(payload.profile)
    fields = payload.model_dump(exclude_unset=True)
    if "speed" in fields:
        # An explicit null (or every field blank) returns to the defaults.
        fields["speed"] = _speed(payload.speed)
    if "window" in fields:
        fields["window"] = _window(payload.window)  # null: any time
    spec = None
    if "cron" in fields or "interval_seconds" in fields:
        try:
            spec = ScheduleSpec(cron=payload.cron, interval_seconds=payload.interval_seconds)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    if "workspace_id" in fields:
        fields["workspace_id"] = _resolve_workspace(caller, payload.workspace_id)
    fields.pop("cron", None)
    fields.pop("interval_seconds", None)
    updated = state.update_schedule(schedule_id, spec=spec, actor=caller["id"], **fields)
    if updated is None:
        raise HTTPException(status_code=404, detail="schedule not found")
    return _schedule_out(updated)


@app.delete("/schedules/{schedule_id}", status_code=204)
async def delete_schedule(schedule_id: str, request: Request) -> Response:
    _require_schedule(request, schedule_id)
    if not state.remove_schedule(schedule_id, actor=_caller(request)["id"]):
        raise HTTPException(status_code=404, detail="schedule not found")
    return Response(status_code=204)


@app.post("/schedules/run-due")
async def run_due_schedules() -> dict:
    """Fire every schedule that is due now. Called on a timer; exposed for manual runs.
    Honours the scheduler lease, so it never double-fires alongside another replica."""
    fired = await _scheduler_tick()
    if fired is None:
        return {"fired": [], "skipped": "another process holds the scheduler lease"}
    return {"fired": fired}


def _load_for_rerun(scan_id: str, request: Request, why: str) -> tuple[dict, ScanRecord]:
    caller = _caller(request)
    _require_scan(scan_id, request)
    old = state.load_scan_for_run(scan_id)
    assert old is not None  # _require_scan just loaded it
    host = old.target or host_of(old.seed_url) or ""
    if not state.scope.is_authorized(host):
        raise HTTPException(status_code=403, detail="target no longer authorized — re-authorize it")
    _enforce_verification(host, caller, False, why)
    if old.definition_error:
        raise HTTPException(status_code=422, detail=f"api_definition: {old.definition_error}")
    return caller, old


@app.post("/scans/{scan_id}/rerun", response_model=ScanOut, status_code=201)
async def rerun_scan(scan_id: str, request: Request) -> ScanOut:
    """Start a fresh scan with the same target, config, and credentials as an
    existing one — so re-running an authenticated scan reproduces its results.
    Destructive checks are deliberately not carried over; opt in again explicitly."""
    caller, old = _load_for_rerun(scan_id, request, "rerun")
    record = _create_scan_or_422(old.seed_url, **state.same_scan_kwargs(old, caller["id"]))
    await _dispatch(record, old.login)
    return _scan_out(record)


@app.post("/scans/{scan_id}/retest", response_model=ScanOut, status_code=201)
async def retest_scan(
    scan_id: str, request: Request, payload: RetestScanIn | None = None
) -> ScanOut:
    """Re-run the checks of this scan's open findings, on their pages and inputs only,
    with this scan's target, settings and login. When it completes, a finding that did
    not reproduce where the retest really tested it is marked fixed, one that did is
    confirmed, and the rest keep their verdict; the retest's diff against this scan
    lists all three. Destructive checks run only if ``allow_destructive`` is set."""
    payload = payload or RetestScanIn()
    caller, old = _load_for_rerun(scan_id, request, "retest")
    if old.retest_of:
        raise HTTPException(status_code=409, detail="retest the original scan, "
                                                    f"{old.retest_of}, not a retest of it")
    open_findings = state.open_findings(scan_id)
    if not open_findings:
        raise HTTPException(status_code=409, detail="this scan has no open findings to retest")
    kwargs = state.same_scan_kwargs(old, caller["id"])
    if payload.speed is not None:
        kwargs["speed"] = {**(old.speed or {}), **(_speed(payload.speed) or {})}
    if payload.window is not None:
        kwargs["window"] = _window(payload.window)
    record = _create_scan_or_422(old.seed_url, **kwargs, retest_of=scan_id,
                                 allow_destructive=payload.allow_destructive)
    await _dispatch(record, old.login)
    return _scan_out(record)


@app.post("/scans/{scan_id}/incremental", response_model=ScanOut, status_code=201)
async def incremental_scan(scan_id: str, request: Request) -> ScanOut:
    """Scan again, attacking only what changed since this scan: the whole site is
    crawled and passively checked, and the active pass tests only pages that are new or
    whose inputs differ. Unchanged pages' inputs are left out, counted, and never let a
    finding there be called fixed. Same target, settings, login and window; opt-in, never
    the default. Destructive checks are not carried over, as for a rerun: opt in on a
    new scan. Compared only with a whole scan: a changed-pages scan's findings leave out
    what it carried, so comparing with one would drop those."""
    caller, old = _load_for_rerun(scan_id, request, "incremental")
    row = state.repo.get_scan(scan_id) or {}
    if old.retest_of or old.continues or old.incremental_of:
        raise HTTPException(status_code=409, detail="compare with a whole scan, not a retest, "
                                                    "a continuation or a changed-pages scan")
    if row.get("status") not in {"completed", "stopped"}:
        raise HTTPException(status_code=409, detail="the scan to compare with has not finished")
    if not (row.get("result") or {}).get("endpoints_tested"):
        raise HTTPException(status_code=409, detail="that scan recorded no pages to compare "
                                                    "with; run a full scan first")
    kwargs = state.same_scan_kwargs(old, caller["id"])
    record = _create_scan_or_422(old.seed_url, **kwargs, incremental_of=scan_id)
    state.audit.record("scan.incremental", scan_id=record.id, incremental_of=scan_id,
                       target=record.target, actor=caller["id"])
    await _dispatch(record, old.login)
    return _scan_out(record)


@app.post("/scans/{scan_id}/continue", response_model=ScanOut, status_code=201)
async def continue_scan(scan_id: str, request: Request) -> ScanOut:
    """Carry on a stopped scan: test the inputs its active pass did not reach, on the
    pages it found, with its settings, login and window (a scan stopped by its time
    limit, its request budget or its window). A scan stopped during its crawl is
    scanned again in full."""
    caller, old = _load_for_rerun(scan_id, request, "continue")
    row = state.repo.get_scan(scan_id) or {}
    if row.get("status") != "stopped":
        raise HTTPException(status_code=409, detail="only a stopped scan can be continued")
    if not state.has_work_left(row):
        raise HTTPException(status_code=409, detail="this scan finished all of its work")
    record = state.create_continuation(scan_id, caller["id"])
    await _dispatch(record, old.login)
    return _scan_out(record)


@app.get("/scans", response_model=list[ScanOut])
async def list_scans(request: Request, workspace_id: str | None = None) -> list[ScanOut]:
    caller = _caller(request)
    return [
        _scan_out(r)
        for r in state.load_scans()
        if _visible(caller, r.owner, r.workspace_id)
        and (workspace_id is None or r.workspace_id == workspace_id)
    ]


@app.get("/scans/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: str, request: Request) -> ScanOut:
    return _scan_out(_require_scan(scan_id, request))


@app.get("/scans/{scan_id}/inputs", response_model=list[InjectableInputOut])
async def get_scan_inputs(scan_id: str, request: Request) -> list[InjectableInputOut]:
    record = _require_scan(scan_id, request)
    return [
        InjectableInputOut(
            url=i.url,
            method=i.method,
            location=str(i.location),
            name=i.name,
            example_value=i.example_value,
        )
        for i in record.inputs
    ]


def _named(report: object, what: str, ext: str, *, attachment: bool = False) -> dict[str, str]:
    """The Content-Disposition naming a scan export (reports/filenames.py). Inline
    unless ``attachment``: a report opened in the browser stays viewable, and the UI
    saves it under this name."""
    from reports.filenames import disposition, export_filename

    return {"Content-Disposition": disposition(export_filename(report, what, ext),
                                               attachment=attachment)}


@app.get("/scans/{scan_id}/report.json")
async def get_report_json(scan_id: str, request: Request) -> JSONResponse:
    report = _build_report(_require_scan(scan_id, request))
    return JSONResponse(to_json(report), headers=_named(report, "report", "json"))


@app.get("/scans/{scan_id}/report.sarif")
async def get_report_sarif(scan_id: str, request: Request) -> JSONResponse:
    report = _build_report(_require_scan(scan_id, request))
    return JSONResponse(
        to_sarif(report), media_type="application/sarif+json",
        headers=_named(report, "report", "sarif"),
    )


@app.get("/scans/{scan_id}/report.html", response_class=HTMLResponse)
async def get_report_html(scan_id: str, request: Request) -> HTMLResponse:
    report = _build_report(_require_scan(scan_id, request))
    return HTMLResponse(render_html(report), headers=_named(report, "report", "html"))


@app.get("/scans/{scan_id}/report/executive.html", response_class=HTMLResponse)
async def get_executive_html(scan_id: str, request: Request) -> HTMLResponse:
    """A one-to-two-page management summary: posture, business impact, what changed,
    what to fix first and by when, and what the scan did not cover. Written from
    fixed templates over the scan's data (reports/executive.py)."""
    from reports.executive import render_executive_html

    report = _build_report(_require_scan(scan_id, request))
    return HTMLResponse(render_executive_html(report),
                        headers=_named(report, "executive-summary", "html"))


@app.get("/scans/{scan_id}/report/executive.json")
async def get_executive_json(scan_id: str, request: Request) -> JSONResponse:
    """The executive brief as data: posture, headline, business-impact categories and
    the first actions. The scan page shows it inline; the HTML/PDF render the same
    brief (reports/executive.py), so the three never disagree."""
    from reports.executive import build_brief

    report = _build_report(_require_scan(scan_id, request))
    return JSONResponse(build_brief(report).to_dict())


@app.get("/scans/{scan_id}/report/sbom.cdx.json")
async def get_sbom(scan_id: str, request: Request) -> JSONResponse:
    """A CycloneDX 1.5 SBOM of the components this scan observed from outside, with
    their known vulnerabilities (reports/sbom.py). Its metadata says it is not the
    application's full dependency tree."""
    from reports.sbom import build_sbom

    report = _build_report(_require_scan(scan_id, request))
    return JSONResponse(build_sbom(report), media_type="application/vnd.cyclonedx+json",
                        headers=_named(report, "sbom", "cdx.json"))


@app.get("/scans/{scan_id}/report/executive.pdf")
async def get_executive_pdf(scan_id: str, request: Request) -> Response:
    from reports import pdf_report
    from reports.executive import render_executive_html

    report = _build_report(_require_scan(scan_id, request))  # 404s first if unknown
    if not pdf_report.available():
        return JSONResponse(
            status_code=501,
            content={"detail": "PDF export requires Chromium in the server image "
                     "(install the 'browser' extra + `playwright install chromium`). "
                     "The HTML version is available at report/executive.html."},
        )
    pdf = await pdf_report.html_to_pdf(
        render_executive_html(report), footer_brand=report.brand_name,
        logo_url=report.org_logo_url,
    )
    return Response(
        content=pdf, media_type="application/pdf",
        headers=_named(report, "executive-summary", "pdf", attachment=True),
    )


@app.get("/scans/{scan_id}/report.junit")
async def get_report_junit(scan_id: str, request: Request) -> Response:
    from reports import to_junit

    report = _build_report(_require_scan(scan_id, request))
    return Response(content=to_junit(report), media_type="application/xml",
                    headers=_named(report, "junit", "xml"))


@app.get("/scans/{scan_id}/report/diff")
async def get_report_diff(
    scan_id: str, request: Request, baseline: str | None = None
) -> JSONResponse:
    from reports import to_diff_json

    _require_scan(scan_id, request)  # 404 if unknown / not visible
    if baseline is not None:
        _require_scan(baseline, request)
    diff = state.compute_scan_diff(scan_id, baseline_id=baseline)
    if diff is None:
        return JSONResponse(status_code=404, content={"detail": "scan not found"})
    return JSONResponse(to_diff_json(diff))


def _compliance_standards_param(standards: str | None) -> list[str] | None:
    if not standards:
        return None
    return [s.strip() for s in standards.split(",") if s.strip()]


@app.get("/scans/{scan_id}/report/compliance.json")
async def get_compliance_json(
    scan_id: str, request: Request, standards: str | None = None
) -> JSONResponse:
    from reports.compliance import build_compliance_report, to_compliance_json

    report = _build_report(_require_scan(scan_id, request))
    try:
        compliance = build_compliance_report(report, _compliance_standards_param(standards))
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
    return JSONResponse(to_compliance_json(compliance))


@app.get("/scans/{scan_id}/report/compliance.html", response_class=HTMLResponse)
async def get_compliance_html(
    scan_id: str, request: Request, standards: str | None = None
) -> Response:
    from reports.compliance import build_compliance_report, render_compliance_html

    report = _build_report(_require_scan(scan_id, request))
    try:
        compliance = build_compliance_report(report, _compliance_standards_param(standards))
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
    return HTMLResponse(render_compliance_html(compliance, main_report_href="report.html"),
                        headers=_named(report, "compliance", "html"))


@app.get("/scans/{scan_id}/report/compliance.csv")
async def get_compliance_csv(
    scan_id: str, request: Request, standards: str | None = None
) -> Response:
    from reports.compliance import build_compliance_report, to_csv

    report = _build_report(_require_scan(scan_id, request))
    try:
        compliance = build_compliance_report(report, _compliance_standards_param(standards))
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
    return Response(
        content=to_csv(compliance), media_type="text/csv",
        headers=_named(report, "compliance", "csv", attachment=True),
    )


@app.get("/scans/{scan_id}/report/compliance.pdf")
async def get_compliance_pdf(
    scan_id: str, request: Request, standards: str | None = None
) -> Response:
    from reports import pdf_report, render_compliance_pdf
    from reports.compliance import build_compliance_report

    report = _build_report(_require_scan(scan_id, request))  # 404s first if unknown
    try:
        compliance = build_compliance_report(report, _compliance_standards_param(standards))
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
    if not pdf_report.available():
        return JSONResponse(
            status_code=503,
            content={"detail": "Compliance PDF export requires Chromium in the server image "
                     "(install the 'browser' extra + `playwright install chromium`). "
                     "The HTML version is available at report/compliance.html."},
        )
    pdf = await render_compliance_pdf(compliance, main_report_href="report.html")
    return Response(
        content=pdf, media_type="application/pdf",
        headers=_named(report, "compliance", "pdf", attachment=True),
    )


@app.get("/scans/{scan_id}/report/diff.html", response_class=HTMLResponse)
async def get_report_diff_html(
    scan_id: str, request: Request, baseline: str | None = None
) -> Response:
    from reports import render_diff_html

    record = _require_scan(scan_id, request)
    if baseline is not None:
        _require_scan(baseline, request)
    diff = state.compute_scan_diff(scan_id, baseline_id=baseline)
    if diff is None:
        return JSONResponse(status_code=404, content={"detail": "scan not found"})
    return HTMLResponse(render_diff_html(diff), headers=_named(record, "changes", "html"))


def _surface_entries(scan_id: str) -> list[dict]:
    """A scan's discovered injectable inputs as surface-diff endpoint dicts: the URL
    templated (identifier path segments → placeholders), the method, and the
    parameter's name and location."""
    from scanner.inputs import template_url

    return [
        {
            "url_template": template_url(i.url) or i.url,
            "method": i.method,
            "param": i.name,
            "location": str(i.location),
        }
        for i in state.repo.get_inputs(scan_id)
    ]


def _compute_surface_diff(scan_id: str, baseline: str | None):  # type: ignore[no-untyped-def]
    """Surface diff of a scan against a baseline, picking the baseline the way the
    finding diff does (the most recent earlier completed scan of the same target)."""
    from reports.diff import compute_surface_diff

    current = state.repo.get_scan(scan_id)
    baseline_id = baseline if baseline is not None else (
        state._auto_baseline(current) if current is not None else None
    )
    previous = _surface_entries(baseline_id) if baseline_id else []
    return baseline_id, compute_surface_diff(previous, _surface_entries(scan_id))


@app.get("/scans/{scan_id}/report/surface-diff")
async def get_report_surface_diff(
    scan_id: str, request: Request, baseline: str | None = None
) -> JSONResponse:
    """The reachable-surface diff (endpoints + injectable inputs) of a scan vs. a
    baseline, as JSON. Mirrors the finding diff; viewer role, visible scans."""
    from reports.diff import to_surface_diff_json

    _require_scan(scan_id, request)  # 404 if unknown / not visible
    if baseline is not None:
        _require_scan(baseline, request)
    baseline_id, diff = _compute_surface_diff(scan_id, baseline)
    return JSONResponse(to_surface_diff_json(diff) | {"baseline_scan_id": baseline_id})


@app.get("/scans/{scan_id}/report/surface-diff.html", response_class=HTMLResponse)
async def get_report_surface_diff_html(
    scan_id: str, request: Request, baseline: str | None = None
) -> Response:
    from reports.diff import render_surface_diff_html

    record = _require_scan(scan_id, request)  # 404 if unknown / not visible
    if baseline is not None:
        _require_scan(baseline, request)
    _, diff = _compute_surface_diff(scan_id, baseline)
    return HTMLResponse(render_surface_diff_html(diff),
                        headers=_named(record, "attack-surface-changes", "html"))


@app.get("/scans/{scan_id}/report.pdf")
async def get_report_pdf(scan_id: str, request: Request) -> Response:
    from reports import pdf_report

    report = _build_report(_require_scan(scan_id, request))  # 404s first if unknown
    if not pdf_report.available():
        return JSONResponse(
            status_code=501,
            content={"detail": "PDF export requires Chromium in the server image "
                     "(install the 'browser' extra + `playwright install chromium`). "
                     "The HTML report is available at report.html."},
        )
    pdf = await pdf_report.render_pdf(report)
    return Response(
        content=pdf, media_type="application/pdf",
        headers=_named(report, "report", "pdf", attachment=True),
    )


@app.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
async def get_scan_findings(scan_id: str, request: Request) -> list[FindingOut]:
    record = _require_scan(scan_id, request)
    triage = state.triage_for([f.fingerprint for f in record.findings])
    stack = _scan_stack(record)
    return [
        _finding_out(f, triage=triage.get(f.fingerprint), stack=stack) for f in record.findings
    ]


def _scan_stack(record: ScanRecord) -> list[dict]:
    """The stack a scan detected — recorded in its result, or (for a scan from before
    detection existed) read off the stored proving responses."""
    from reports.fixes import stack_from_findings

    stored = (record.result or {}).get("stack")
    return stored if isinstance(stored, list) else stack_from_findings(record.findings)


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


@app.get("/findings", response_model=list[IssueOut])
async def list_issues(
    request: Request,
    severity: str | None = Query(default=None, description="Comma-separated severities."),
    status: str | None = Query(default=None, description="Comma-separated triage statuses."),
    target: str | None = Query(default=None, description="Substring of the host."),
    check_id: str | None = None,
    assignee: str | None = None,
    workspace_id: str | None = None,
    overdue: str | None = Query(default=None, description="true: only SLA-breached issues."),
    q: str | None = Query(default=None, description="Free text over title / URL / check id."),
) -> list[IssueOut]:
    """Findings de-duplicated into issues across the scans the caller can see, with
    triage, lifecycle dates, age and SLA state. Every filter is optional."""
    caller = _caller(request)
    scans = _visible_scan_rows(caller)
    if workspace_id is not None:
        scans = [d for d in scans if d.get("workspace_id") == workspace_id]
    severities = {x.strip().lower() for x in (severity or "").split(",") if x.strip()}
    statuses = {x.strip().lower() for x in (status or "").split(",") if x.strip()}
    needle = (q or "").strip().lower()
    want_overdue = _truthy(overdue)
    out: list[IssueOut] = []
    for issue in state.list_issues(scans):
        if severities and issue["severity"].lower() not in severities:
            continue
        if statuses and issue["status"].lower() not in statuses:
            continue
        if target and target.lower() not in (host_of(issue["target_url"]) or "").lower():
            continue
        if check_id and issue["check_id"] != check_id:
            continue
        if assignee is not None and (issue["assignee"] or "") != assignee:
            continue
        if want_overdue and not issue["sla_breached"]:
            continue
        if needle and not any(
            needle in (issue[k] or "").lower() for k in ("title", "target_url", "check_id")
        ):
            continue
        out.append(IssueOut(**issue))
    return out


_NOTE_REQUIRED = {"false_positive", "accepted_risk"}


def _require_note(status: str, note: str | None) -> None:
    if status in _NOTE_REQUIRED and not (note or "").strip():
        raise HTTPException(
            status_code=422,
            detail=f"a note explaining the decision is required for status '{status}'",
        )


@app.post("/findings/triage/bulk", response_model=TriageBulkOut)
async def bulk_triage(payload: TriageBulkIn, request: Request) -> TriageBulkOut:
    """Apply one verdict / assignee / due date to many issues. All-or-nothing: every
    fingerprint is validated (visible, note rule) before any is written. Omitted
    fields keep each issue's current value."""
    caller = _caller(request)
    fingerprints = list(dict.fromkeys(payload.fingerprints))
    for fp in fingerprints:
        if not _fingerprint_visible(caller, fp):
            raise HTTPException(status_code=404, detail=f"no finding with fingerprint {fp}")
    current = state.triage_for(fingerprints)
    plans: list[tuple[str, str, str]] = []
    for fp in fingerprints:
        cur = current.get(fp, {})
        status = payload.status or cur.get("status") or "new"
        note = payload.note if payload.note is not None else (cur.get("note") or "")
        _require_note(status, note)
        plans.append((fp, status, note))
    for fp, status, note in plans:
        state.set_triage(
            fp, status, note, caller["id"], assignee=payload.assignee, due_at=payload.due_at
        )
    state.audit.record(
        "finding.triaged_bulk", count=len(plans), status=payload.status, actor=caller["id"]
    )
    return TriageBulkOut(updated=[fp for fp, _, _ in plans], status=payload.status)


@app.post("/findings/{fingerprint}/triage", response_model=TriageOut)
async def set_triage(fingerprint: str, payload: TriageIn, request: Request) -> TriageOut:
    caller = _require_fingerprint(request, fingerprint)
    _require_note(payload.status, payload.note)
    state.set_triage(
        fingerprint, payload.status, payload.note, caller["id"],
        assignee=payload.assignee, due_at=payload.due_at,
    )
    t = state.triage_for([fingerprint]).get(fingerprint, {})
    return TriageOut(
        fingerprint=fingerprint, status=payload.status, note=payload.note,
        assignee=t.get("assignee"), due_at=t.get("due_at"),
    )


def _rule_out(rule: dict) -> SuppressionRuleOut:
    from reports.suppression import describe

    return SuppressionRuleOut(**rule, description=describe(rule))


@app.get("/suppression-rules", response_model=list[SuppressionRuleOut])
async def list_suppression_rules(request: Request) -> list[SuppressionRuleOut]:
    """Suppression rules the caller can see, oldest first, with how many findings
    each has triaged."""
    caller = _caller(request)
    return [
        _rule_out(r)
        for r in state.repo.list_suppression_rules()
        if _visible(caller, r.get("owner"), r.get("workspace_id"))
    ]


@app.post("/suppression-rules", response_model=SuppressionRuleCreatedOut)
async def create_suppression_rule(
    payload: SuppressionRuleIn, request: Request
) -> SuppressionRuleCreatedOut:
    """Turn a false-positive / accepted-risk verdict on one finding into a rule that
    triages every finding of the same shape — now (``apply_existing``) and as later
    scans find them. ``dry_run`` reports the matches without storing anything."""
    caller = _require_fingerprint(request, payload.fingerprint)
    out = state.create_suppression_rule(
        payload.fingerprint,
        scans=_visible_scan_rows(caller),
        scope=payload.scope,
        status=payload.status,
        note=payload.note.strip(),
        actor=caller["id"],
        apply_existing=payload.apply_existing,
        dry_run=payload.dry_run,
    )
    if out is None:
        raise HTTPException(status_code=404, detail="no finding with that fingerprint")
    rule, applied = out
    return SuppressionRuleCreatedOut(
        rule=_rule_out(rule), applied=applied, dry_run=payload.dry_run
    )


@app.delete("/suppression-rules/{rule_id}", status_code=204)
async def delete_suppression_rule(rule_id: str, request: Request) -> None:
    """Stop a rule matching future findings. Findings it already triaged keep their
    verdict; reopen them explicitly if that is wanted."""
    caller = _caller(request)
    rule = state.repo.get_suppression_rule(rule_id)
    if rule is None or not _visible(caller, rule.get("owner"), rule.get("workspace_id")):
        raise HTTPException(status_code=404, detail="suppression rule not found")
    state.delete_suppression_rule(rule_id, actor=caller["id"])


@app.get("/findings/{fingerprint}/history", response_model=list[HistoryEntryOut])
async def finding_history(fingerprint: str, request: Request) -> list[HistoryEntryOut]:
    """Triage verdicts and retest outcomes for one issue, newest first."""
    _require_fingerprint(request, fingerprint)
    return [HistoryEntryOut(**e) for e in state.finding_history(fingerprint)]


@app.post("/findings/{fingerprint}/retest", response_model=RetestOut)
async def retest_finding(fingerprint: str, request: Request) -> RetestOut:
    caller = _require_fingerprint(request, fingerprint)
    result = await state.retest_finding(fingerprint, actor=caller["id"])
    if result is None:
        raise HTTPException(status_code=404, detail="no finding with that fingerprint")
    return RetestOut(**result)


_OAST_METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"]


async def _oast_callback(token: str, request: Request, rest: str = "") -> dict[str, bool]:
    # An interaction here means some server fetched our unique OOB URL — the
    # out-of-band proof that a check's payload triggered a server-side request.
    state.oast.record(
        token,
        method=request.method,
        path=request.url.path,
        remote_addr=request.client.host if request.client else "",
        headers=dict(request.headers),
    )
    return {"ok": True}


app.add_api_route("/oast/{token}", _oast_callback, methods=_OAST_METHODS, include_in_schema=False)
app.add_api_route(
    "/oast/{token}/{rest:path}", _oast_callback, methods=_OAST_METHODS, include_in_schema=False
)


@app.post("/tokens", response_model=TokenCreatedOut, status_code=201)
async def create_token(payload: TokenCreateIn, request: Request) -> TokenCreatedOut:
    if payload.name.startswith(("login:", "session:")):
        raise HTTPException(status_code=422, detail="token names starting with "
                                                    "'login:' or 'session:' are reserved")
    expires_at = (
        auth_identity.utcnow() + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days else None
    )
    token_id, secret, prefix = state.create_token(
        payload.name, role=payload.role, expires_at=expires_at
    )
    state.audit.record(
        "token.created", actor=_caller(request)["id"], token_id=token_id, name=payload.name,
        role=payload.role, expires_at=_iso(expires_at),
    )
    return TokenCreatedOut(
        id=token_id, name=payload.name, prefix=prefix, role=payload.role, token=secret,
        kind="api", expires_at=expires_at,
    )


@app.get("/tokens", response_model=list[TokenOut])
async def list_tokens() -> list[TokenOut]:
    """API and SCIM tokens. Sessions are listed per user under /sessions."""
    return [
        TokenOut(
            id=t["id"], name=t["name"], prefix=t["prefix"], role=t["role"],
            created_at=t["created_at"], kind=t["kind"], expires_at=t["expires_at"],
            last_used_at=t["last_used_at"],
        )
        for t in state.list_tokens()
    ]


@app.delete("/tokens/{token_id}", status_code=204)
async def revoke_token(token_id: str, request: Request) -> None:
    if not state.revoke_token(token_id):
        raise HTTPException(status_code=404, detail="token not found")
    state.audit.record("token.revoked", actor=_caller(request)["id"], token_id=token_id)


# ------------------------------------------------------- recon (assets/network)
def _transaction_out(f) -> dict | None:  # type: ignore[no-untyped-def]
    """The proving request/response, as the Finding already sanitised it."""
    tx = getattr(f, "transaction", None)
    if tx is None:
        return None
    return {
        "request": {
            "method": tx.method,
            "url": tx.url,
            "headers": dict(tx.request_headers or {}),
            "body": tx.request_body,
        },
        "response": {
            "status": tx.status_code,
            "headers": dict(tx.response_headers or {}),
            "body": tx.text,
            "elapsed_ms": tx.elapsed_ms,
        },
    }


def _curl_out(f) -> str | None:  # type: ignore[no-untyped-def]
    from reports.reproduction import curl_command

    try:
        return curl_command(f) or None
    except Exception:  # noqa: BLE001 — a reproduction hint must never 500 a listing
        return None


def _finding_out(  # type: ignore[no-untyped-def]
    f, status: str | None = None, triage: dict | None = None, stack: list[dict] | None = None
) -> FindingOut:
    """``triage`` is the fingerprint's triage-map entry, when the caller has one:
    its status / note / assignee / due date ride along with the finding. ``stack``
    (the scan's detected technologies) adds fix snippets written for it."""
    from reports.fixes import fixes_for

    t = triage or {}
    status = status or t.get("status") or "new"
    return FindingOut(
        check_id=f.check_id, title=f.title, severity=str(f.severity),
        confidence=f.confidence, cwe=f.cwe, owasp=f.owasp, target_url=f.target_url,
        param=f.param, location=f.location, method=f.method, evidence=f.evidence,
        remediation=f.remediation, verified=f.verified, fingerprint=f.fingerprint,
        status=status, cvss_score=f.cvss_score, cvss_vector=f.cvss_vector, kind=f.kind,
        provenance=f.provenance,
        observed_at=f.observed_at,
        stride=[str(getattr(c, "label", c)) for c in f.stride],
        transaction=_transaction_out(f),
        curl=_curl_out(f),
        references=[str(r) for r in (getattr(f, "references", None) or [])],
        note=t.get("note") or "",
        assignee=t.get("assignee"),
        due_at=t.get("due_at"),
        fixes=[FixOut(**x.to_dict()) for x in fixes_for(f, stack or [])],
    )


@app.post("/recon/discover", response_model=DiscoverOut)
async def recon_discover(payload: DiscoverIn) -> DiscoverOut:
    """Enumerate candidate hosts under a domain from public certificate-transparency
    logs and DNS. Passive: no request is made to the client's infrastructure, and
    nothing here is scanned — each host is reported with whether it is already in
    scope and authorized, so the operator decides what to include."""
    result = await discover(
        payload.root, resolve=payload.resolve, max_hosts=payload.max_hosts
    )
    guard = ReconGuard(state.scope)
    state.audit.record(
        "recon.discovered", target=payload.root,
        total=len(result.hosts), live=len(result.live_hosts),
    )
    return DiscoverOut(
        root=result.root, total=len(result.hosts), live=len(result.live_hosts),
        sources_used=result.sources_used, errors=result.errors,
        hosts=[
            DiscoveredHostOut(
                host=h.host, source=h.source, addresses=list(h.addresses),
                resolves=h.resolves, in_scope=guard.in_scope(h.host),
                authorized=guard.is_authorized(h.host),
            )
            for h in result.hosts
        ],
    )


@app.post("/recon/scan", response_model=PortScanOut)
async def recon_port_scan(payload: PortScanIn) -> PortScanOut:
    """Scan authorized hosts for exposed services.

    Active: each host must be in scope AND carry an authorization attestation. Hosts
    that fail either gate are refused (and audited), never scanned.
    """
    if not payload.confirm or not payload.authorized_by.strip():
        raise HTTPException(status_code=400, detail="authorization attestation required")

    guard = ReconGuard(state.scope)
    allowed, refused = [], []
    for host in payload.hosts:
        clean = host.strip().lower().rstrip(".")
        # Attest each host explicitly before it is probed.
        if guard.in_scope(clean):
            state.authorize(clean, authorized_by=payload.authorized_by, method="port-scan")
        try:
            allowed.append(guard.check_active(clean))
        except ScopeError:
            refused.append(clean)

    ports = tuple(payload.ports) if payload.ports else DEFAULT_PORTS
    scans = await scan_hosts(allowed, ports=ports) if allowed else []
    findings = findings_for(scans)
    return PortScanOut(
        scanned=[HostScanOut(**s.to_dict()) for s in scans],
        refused=refused,
        findings=[_finding_out(f) for f in findings],
    )


# ------------------------------------------------------------------- campaigns
def _campaign_out(campaign: dict) -> CampaignOut:
    scans = campaign.get("scans", [])
    return CampaignOut(
        id=campaign["id"], name=campaign["name"], client=campaign["client"],
        authorized_by=campaign["authorized_by"], created_at=campaign["created_at"],
        scan_ids=campaign["scan_ids"], rollup=state.campaign_rollup(scans),
        scans=[_scan_out(s) for s in scans],
        owner=campaign.get("owner"), workspace_id=campaign.get("workspace_id"),
    )


def _require_campaign(request: Request, campaign_id: str) -> dict:
    campaign = state.get_campaign(campaign_id)
    if campaign is None or not _visible(
        _caller(request), campaign.get("owner"), campaign.get("workspace_id")
    ):
        raise HTTPException(status_code=404, detail="campaign not found")
    return campaign


def _precheck_target(
    target_url: str, authorized_by: str, confirm: bool, caller: dict, override_verification: bool
) -> None:
    """The refusals of :func:`_scope_authorize_origins` (bad URL, no attestation,
    egress policy, unverified host), run without recording anything. A campaign runs
    this over every target first, so one refused target stops the whole campaign
    before any scan starts instead of after the earlier targets are already running."""
    target_url = _apply_gateway(target_url) or target_url
    parts = urlsplit(target_url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise HTTPException(status_code=422, detail=f"target must be an http(s) URL: {target_url}")
    if not confirm or not authorized_by.strip():
        raise HTTPException(status_code=400, detail="authorization attestation required")
    egress = egress_refusal(parts.hostname)
    if egress is not None:
        raise HTTPException(
            status_code=422,
            detail=f"target {parts.hostname} refused by egress policy ({egress}); "
            "see DAST_ALLOW_PRIVATE_TARGETS",
        )
    if override_verification:
        # The override itself is checked and audit-logged once, when the target is
        # recorded; here only its precondition.
        if _verification_required() and not _host_verified(parts.hostname) and not _is_admin(caller):
            raise HTTPException(
                status_code=403, detail="override_verification requires the admin role"
            )
    else:
        _enforce_verification(parts.hostname, caller, False, "campaign")


@app.post("/campaigns", response_model=CampaignOut, status_code=201)
async def create_campaign(payload: CampaignIn, request: Request) -> CampaignOut:
    """Scan many targets as one engagement. Every target is checked (URL,
    attestation, egress policy, ownership verification) before any is recorded or
    scanned; then each is put in scope, authorized and dispatched."""
    caller = _caller(request)
    workspace_id = _resolve_workspace(caller, payload.workspace_id)
    _require_policy(payload.profile)
    speed = _speed(payload.speed)
    if payload.sign_in_profile:
        _no_credentials_beside(payload)
    for target in payload.targets:
        _precheck_target(target, payload.authorized_by, payload.confirm, caller,
                         payload.override_verification)
        if payload.sign_in_profile:
            # Every address must be one the profile is for, before anything starts.
            _profile_precheck(payload.sign_in_profile, target)
    login = None
    scan_ids: list[str] = []
    for target in payload.targets:
        target_url = _scope_and_authorize(
            target, payload.authorized_by, payload.confirm, "campaign",
            caller, payload.override_verification,
        )
        # Resolved once the first target has put its host in scope.
        if login is None and payload.login is not None:
            login = _login_from(payload.login)
        creds = (_profile_credentials(payload.sign_in_profile, target_url,
                                      payload.authorized_by, "campaign")
                 if payload.sign_in_profile else {"login": login})
        record = state.create_scan(
            target_url,
            max_depth=payload.max_depth,
            max_pages=payload.max_pages,
            active=payload.active,
            dynamic=payload.dynamic,
            allow_destructive=payload.allow_destructive,
            profile=payload.profile,
            **creds,
            owner=caller["id"],
            workspace_id=workspace_id,
            rate_limit_rps=payload.rate_limit_rps,
            speed=speed,
            window=_window(payload.window),
        )
        await _dispatch(record, login)
        scan_ids.append(record.id)
    campaign = state.create_campaign(
        payload.name, payload.client, payload.authorized_by, scan_ids,
        owner=caller["id"], workspace_id=workspace_id,
    )
    return _campaign_out(campaign)


@app.get("/campaigns", response_model=list[CampaignOut])
async def list_campaigns(request: Request) -> list[CampaignOut]:
    caller = _caller(request)
    return [
        _campaign_out(c)
        for c in state.list_campaigns()
        if _visible(caller, c.get("owner"), c.get("workspace_id"))
    ]


@app.get("/campaigns/{campaign_id}", response_model=CampaignOut)
async def get_campaign(campaign_id: str, request: Request) -> CampaignOut:
    return _campaign_out(_require_campaign(request, campaign_id))


@app.delete("/campaigns/{campaign_id}", status_code=204)
async def delete_campaign(campaign_id: str, request: Request) -> None:
    _require_campaign(request, campaign_id)
    if not state.delete_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="campaign not found")


@app.get("/campaigns/{campaign_id}/report.html")
async def campaign_report_html(campaign_id: str, request: Request) -> Response:
    """One client-level report covering every target in the engagement."""
    _require_campaign(request, campaign_id)
    return Response(content=render_html(_build_campaign_report(campaign_id)),
                    media_type="text/html")


@app.get("/campaigns/{campaign_id}/report.json")
async def campaign_report_json(campaign_id: str, request: Request) -> JSONResponse:
    _require_campaign(request, campaign_id)
    return JSONResponse(to_json(_build_campaign_report(campaign_id)))


def _build_campaign_report(campaign_id: str) -> ScanReport:
    """Merge every member scan into a single report, reusing the scan renderer.
    Callers check visibility first (see ``_require_campaign``)."""
    campaign = state.get_campaign(campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="campaign not found")
    scans: list[ScanRecord] = campaign.get("scans", [])
    findings = [f for record in scans for f in record.findings]
    rollup = state.campaign_rollup(scans)
    hosts = [r.target or host_of(r.seed_url) or "" for r in scans]
    starts = [r.started_at for r in scans if r.started_at]
    ends = [r.finished_at for r in scans if r.finished_at]
    attestation = state.report_attestation(scans)
    # A member scan that failed, stopped or lost its session makes the engagement
    # partial: carried as a stop reason so the report's completeness reads it.
    short = [r.target or host_of(r.seed_url) or r.id for r in scans
             if r.status not in {"queued", "running", "cancelling", "waiting"}
             and not scan_completeness(r.status, r.result).complete]
    return ScanReport(
        scan_id=campaign["id"],
        target=campaign["client"] or campaign["name"],
        seed_url=", ".join(h for h in hosts if h) or "—",
        status="completed" if not rollup["running"] else "running",
        started_at=min(starts) if starts else None,
        finished_at=max(ends) if ends and not rollup["running"] else None,
        generated_at=datetime.now(UTC),
        findings=findings,
        # Each scan's record from when it started (see AppState.report_attestation).
        scope_rules=attestation[0],
        authorizations=attestation[1],
        attestation_recorded_at=attestation[2],
        triage=state.triage_for(list({f.fingerprint for f in findings})),
        prepared_for=campaign["client"] or _prepared_for_default(),
        **_branding(),
        stats={
            "started_at": _iso(min(starts)) if starts else None,
            "finished_at": _iso(max(ends)) if ends and not rollup["running"] else None,
            "targets": rollup["targets"],
            "pages_crawled": sum(
                int((r.result or {}).get("pages_crawled") or 0) for r in scans
            ),
            "injectable_inputs": sum(
                int((r.result or {}).get("injectable_inputs") or 0) for r in scans
            ),
            # Blind spots apply to the engagement as a whole — de-duplicated across
            # member scans so the client report states them once.
            "coverage_warnings": list(
                dict.fromkeys(
                    w
                    for r in scans
                    for w in ((r.result or {}).get("coverage_warnings") or [])
                )
            ),
            "stop_reason": (
                f"{len(short)} of {len(scans)} scans did not complete: {', '.join(short)}"
                if short else None
            ),
        },
    )


# ------------------------------------------------------------- human login/users
def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _auth_http_error(exc: AuthError) -> HTTPException:
    headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
    return HTTPException(status_code=exc.status, detail=exc.detail, headers=headers)


@app.post("/login", response_model=LoginResp)
async def login(payload: LoginIn2, request: Request) -> LoginResp:
    """Public. Password sign-in. Returns a session, or ``mfa_required`` with a
    single-use ``mfa_token`` for ``POST /login/mfa``. Any failure is the same
    generic 401 (with Retry-After while the username is locked out); with
    DAST_SSO_ONLY on, non-break-glass accounts get 403."""
    try:
        result = state.authenticate_password(
            payload.username, payload.password, client=_client_ip(request)
        )
    except AuthError as exc:
        raise _auth_http_error(exc) from exc
    return LoginResp(**{k: v for k, v in result.items() if k in LoginResp.model_fields})


def _user_out(u: dict) -> UserOut:
    now = auth_identity.utcnow()
    locked_until = u.get("locked_until")
    locked = locked_until is not None and locked_until > now
    return UserOut(
        id=u["id"], username=u["username"], role=u["role"], disabled=u["disabled"],
        created_at=u["created_at"], auth_source=u.get("auth_source") or "local",
        email=u.get("email"), mfa_enabled=u.get("mfa_enabled", False),
        break_glass=u.get("break_glass", False), locked=locked,
        locked_until=locked_until if locked else None,
        failed_logins=u.get("failed_logins", 0),
    )


@app.post("/users", response_model=UserOut, status_code=201)
async def create_user(payload: UserIn, request: Request) -> UserOut:
    try:
        user_id = state.create_user(
            payload.username, payload.password, role=payload.role,
            email=(payload.email or "").strip().lower() or None,
        )
    except PasswordPolicyError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    user = state.repo.get_user(user_id)
    state.audit.record(
        "user.created", actor=_caller(request)["id"], user_id=user_id,
        username=user["username"], role=user["role"],
    )
    return _user_out(user)


@app.get("/users", response_model=list[UserOut])
async def list_users() -> list[UserOut]:
    return [_user_out(u) for u in state.list_users()]


@app.delete("/users/{user_id}", status_code=204)
async def delete_user(user_id: str, request: Request) -> None:
    """Deletes the account with its sessions, recovery codes and memberships."""
    if not state.delete_user(user_id, actor=_caller(request)["id"]):
        raise HTTPException(status_code=404, detail="user not found")


@app.get("/audit", response_model=list[AuditEventOut])
async def get_audit(
    limit: int = Query(default=200, ge=1, le=5000, description="Newest N events."),
    since: datetime | None = None,
) -> list[AuditEventOut]:
    """Admin only. ``since`` (ISO datetime) keeps events at or after it; ``limit``
    keeps the newest N. Oldest first within the window."""
    return [
        AuditEventOut(
            event=e.event, timestamp=e.timestamp, target=e.target, detail=dict(e.detail)
        )
        for e in state.audit.events(limit=limit, since=since)
    ]


# Route groups kept in their own modules. Imported last: they reach back into this
# module (state, _caller, visibility helpers) at request time.
from . import (  # noqa: E402
    routes_auth,
    routes_discovery,
    routes_integrations,
    routes_intel,
    routes_mobile,
    routes_policies,
    routes_reporting,
    routes_scim,
    routes_settings,
    routes_sharing,
    routes_sign_in_profiles,
    routes_targets,
    routes_tenancy,
    routes_verification,
)

app.include_router(routes_tenancy.router)
app.include_router(routes_auth.router)
app.include_router(routes_scim.router)
app.add_exception_handler(routes_scim.ScimError, routes_scim.scim_error_handler)  # type: ignore[arg-type]
app.include_router(routes_verification.router)
app.include_router(routes_integrations.router)
app.include_router(routes_sharing.router)
app.include_router(routes_reporting.router)
app.include_router(routes_settings.router)
app.include_router(routes_intel.router)
app.include_router(routes_mobile.router)
app.include_router(routes_targets.router)
app.include_router(routes_policies.router)
app.include_router(routes_discovery.router)
app.include_router(routes_sign_in_profiles.router)
