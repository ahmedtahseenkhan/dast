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
  GET  /findings                issues (findings deduped across scans) + status
  POST /findings/{fp}/triage    set triage status (new|confirmed|false_positive|…)
  POST /findings/{fp}/retest    re-run the check; auto-sets fixed/confirmed
  POST /tokens                  create an API token (secret shown once)
  GET  /tokens                  list tokens (no secrets)
  DELETE /tokens/{id}           revoke a token
  GET  /audit                   read the append-only audit log

Every endpoint except /healthz and /oast/{token} requires a Bearer API token when
auth is enabled (the default; disable with DAST_AUTH_DISABLED for dev). The scan
authorization gate is enforced HERE server-side too: a scan against an unauthorized
target returns 403 and the attempt is audit-logged.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response

from licensing import check_license, licensing_active
from recon import DEFAULT_PORTS, ReconGuard, discover, findings_for, scan_hosts
from reports import ScanReport, render_html, to_json, to_sarif
from scanner.http_engine import FormLoginConfig
from scanner.scope import ScopeConfig, ScopeError, ScopeRule, host_of
from storage import DEFAULT_URL

from .schemas import (
    AuditEventOut,
    AuthorizationOut,
    AuthorizeIn,
    CampaignIn,
    CampaignOut,
    DiscoveredHostOut,
    DiscoverIn,
    DiscoverOut,
    FindingOut,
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
    ScanOut,
    ScanStartIn,
    ScheduleIn,
    ScheduleOut,
    ScopeConfigIn,
    ScopeConfigOut,
    ScopeRuleOut,
    TokenCreatedOut,
    TokenCreateIn,
    TokenOut,
    TriageIn,
    TriageOut,
    UserIn,
    UserOut,
)
from .state import AppState, ScanRecord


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

    # Close out scans a previous process left marked running when it was killed —
    # otherwise they poll forever in the dashboard with a frozen progress bar.
    for scan_id in state.reap_stale_scans():
        print(f"[dast] reaped orphaned scan on startup: {scan_id}", flush=True)

    redis_url = os.environ.get("DAST_REDIS_URL")
    if redis_url:
        from arq import create_pool
        from arq.connections import RedisSettings

        state.queue_pool = await create_pool(RedisSettings.from_dsn(redis_url))

    scheduler_task: asyncio.Task | None = None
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
    interval = int(os.environ.get("DAST_SCHEDULER_INTERVAL_SECONDS", "60"))
    while True:
        await asyncio.sleep(interval)
        try:
            state.run_due_schedules()
        except Exception:  # noqa: BLE001 — a scheduling hiccup must not kill the loop
            pass
        try:
            state.reap_stale_scans()
        except Exception:  # noqa: BLE001 — same: never kill the loop
            pass


# Paths reachable without a token: liveness, docs, and the OOB callback (targets
# call /oast/{token} and obviously have no API token).
_AUTH_EXEMPT = ("/healthz", "/docs", "/openapi.json", "/redoc", "/login", "/license")

# Least-privilege RBAC. viewer: read only. operator: + scan/authorize/configure.
# admin: + token management.
_ROLE_RANK = {"viewer": 0, "operator": 1, "admin": 2}


def _is_exempt(path: str) -> bool:
    return path in _AUTH_EXEMPT or path.startswith("/oast/")


def _required_role(method: str, path: str) -> str:
    if path.startswith("/tokens") or path.startswith("/users"):
        return "admin"
    if method not in ("GET", "HEAD"):
        # writes: set scope, authorize a target, start a scan
        return "operator"
    return "viewer"


app = FastAPI(title="NovaScan — Control Plane", version="0.1.0", lifespan=_lifespan)


@app.middleware("http")
async def _auth_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
    # Bearer-token auth on every control-plane request. Registered before CORS so
    # CORS remains the outermost layer and 401 responses still carry CORS headers.
    if request.method == "OPTIONS" or not state.auth_enabled or _is_exempt(request.url.path):
        return await call_next(request)
    header = request.headers.get("authorization", "")
    secret = header[7:] if header.lower().startswith("bearer ") else ""
    token = state.verify_token(secret)
    if token is None:
        return JSONResponse(status_code=401, content={"detail": "invalid or missing API token"})
    required = _required_role(request.method, request.url.path)
    if _ROLE_RANK.get(token.get("role", "viewer"), 0) < _ROLE_RANK[required]:
        return JSONResponse(
            status_code=403, content={"detail": f"requires '{required}' role or higher"}
        )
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


# CORS for the dashboard. Dev default is permissive; lock down via DAST_CORS_ORIGINS
# (comma-separated) in production. No cookies are used, so credentials stay off.
_cors = os.environ.get("DAST_CORS_ORIGINS", "*")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if _cors == "*" else [o.strip() for o in _cors.split(",")],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

state = AppState(
    audit_path=os.environ.get("DAST_AUDIT_LOG", "data/audit.jsonl"),
    db_url=os.environ.get("DAST_DATABASE_URL", DEFAULT_URL),
    oast_base_url=os.environ.get("DAST_OAST_BASE_URL", "http://localhost:48000/oast"),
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


def _scope_rule_str(rule: ScopeRule) -> str:
    schemes = "/".join(sorted(rule.schemes))
    ports = ",".join(str(p) for p in sorted(rule.effective_ports()))
    s = f"{schemes}://{rule.host} (ports: {ports})"
    if rule.exclude_paths:
        s += f" excluding {list(rule.exclude_paths)}"
    return s


def _covers(pattern: str, host: str) -> bool:
    """Does a scope/authorization host pattern apply to this scan's host?"""
    if not pattern or not host:
        return False
    if pattern == host:
        return True
    return pattern.startswith("*.") and (host == pattern[2:] or host.endswith(pattern[1:]))


def _build_report(record: ScanRecord) -> ScanReport:
    stats = {
        k: v
        for k, v in (record.result or {}).items()
        if k not in {"findings", "findings_by_severity"}
    }
    # A report attests only to THIS scan's target — never the whole (shared) scope
    # or every other target's authorization records.
    host = record.target or host_of(record.seed_url) or ""
    return ScanReport(
        scan_id=record.id,
        target=record.target,
        seed_url=record.seed_url,
        status=record.status,
        started_at=record.started_at,
        finished_at=record.finished_at,
        generated_at=datetime.now(UTC),
        findings=record.findings,
        scope_rules=[
            _scope_rule_str(r) for r in state.scope.config.rules if _covers(r.host, host)
        ],
        authorizations=[
            {
                "target": a.target,
                "authorized_by": a.authorized_by,
                "authorized_at": a.authorized_at.isoformat(),
                "method": a.method,
            }
            for a in state.scope.authorizations()
            if _covers(a.target, host)
        ],
        stats=stats,
    )


def _require_scan(scan_id: str) -> ScanRecord:
    record = state.load_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return record


def _login_summary(record: ScanRecord) -> LoginSummaryOut | None:
    """Non-secret view of a scan's login, so 'Edit & re-run' can pre-fill the form.

    The password / session cookie are never included — they remain encrypted at rest
    and are re-entered by the operator. A plain re-run still runs authenticated
    because it reuses the stored config server-side.
    """
    login = record.login or state.stored_login(record.id)
    if login is None:
        return None
    get = login.get if isinstance(login, dict) else lambda k, d=None: getattr(login, k, d)
    return LoginSummaryOut(
        mode="cookie" if get("session_cookie") else "form",
        login_url=get("login_url", "") or "",
        username=get("username", "") or "",
        username_field=get("username_field", "username") or "username",
        password_field=get("password_field", "password") or "password",
        csrf_field=get("csrf_field"),
        verify_url=get("verify_url"),
        success_contains=get("success_contains"),
        extra_fields=dict(get("extra_fields", {}) or {}),
        cookies=dict(get("cookies", {}) or {}),
    )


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
        started_at=record.started_at,
        finished_at=record.finished_at,
        result=record.result,
        error=record.error,
        authorized_by=authorized_by,
        login=_login_summary(record),
    )


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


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
async def start_scan(payload: ScanStartIn) -> ScanOut:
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

    login = _login_from(payload.login)
    oauth = _oauth_from(payload.oauth)
    record = state.create_scan(
        payload.seed_url,
        max_depth=payload.max_depth,
        max_pages=payload.max_pages,
        active=payload.active,
        dynamic=payload.dynamic,
        allow_destructive=payload.allow_destructive,
        profile=payload.profile,
        auth_headers=payload.auth_headers,
        login=login,
        oauth=oauth,
    )
    await _dispatch(record, login)
    return _scan_out(record)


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


def _login_from(login_in):  # type: ignore[no-untyped-def]
    if login_in is None:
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
    )
    # Whatever URL the authenticator will actually fetch (login form, or the verify
    # page in cookie mode) must be in scope + authorized.
    check_url = login.login_url or login.verify_url or ""
    if check_url and (
        not state.scope.evaluate(check_url).allowed
        or not state.scope.is_authorized(host_of(check_url) or "")
    ):
        raise HTTPException(
            status_code=403, detail="login/verify URL out of scope or not authorized"
        )
    return login


def _oauth_from(oauth_in):  # type: ignore[no-untyped-def]
    if oauth_in is None:
        return None
    from scanner.http_engine import OAuth2Config

    token_url = _apply_gateway(oauth_in.token_url) or oauth_in.token_url
    # The token endpoint is a real outbound request; it must be in scope and
    # authorized like the target. The IdP is usually a separate host, so this catches
    # the common "forgot to authorize the identity provider" misconfiguration up
    # front with a clear 403 rather than failing the scan later.
    if not state.scope.evaluate(token_url).allowed or not state.scope.is_authorized(
        host_of(token_url) or ""
    ):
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


async def _dispatch(record: ScanRecord, login) -> None:  # type: ignore[no-untyped-def]
    # The worker rehydrates a scan from the DB by id, but the DB row only stores a
    # subset of the config — auth_headers (a credential), dynamic, and
    # allow_destructive are NOT persisted. Sending such a scan to the worker would
    # silently drop them: a token scan runs unauthenticated, a JS/SPA scan falls back
    # to the static crawler (one page on a single-page app). So any scan carrying
    # non-persisted runtime state runs in-process — the same reason login scans do.
    runtime_only = (
        login is not None
        or record.oauth is not None
        or record.auth_headers
        or record.dynamic
        or record.allow_destructive
    )
    if state.queue_pool is not None and not runtime_only:
        await state.queue_pool.enqueue_job("run_scan_job", record.id)
    else:
        state.launch(record)


def _scope_and_authorize(target_url: str, authorized_by: str, confirm: bool, method: str) -> str:
    """Validate the target, ensure it's in scope, and record the authorization.
    Returns the (gateway-applied) target URL. Raises HTTPException on bad input."""
    target_url = _apply_gateway(target_url) or target_url
    parts = urlsplit(target_url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise HTTPException(status_code=422, detail="target must be an http(s) URL")
    if not confirm or not authorized_by.strip():
        raise HTTPException(status_code=400, detail="authorization attestation required")
    host = parts.hostname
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
    state.authorize(host, authorized_by=authorized_by, method=method)
    return target_url


@app.post("/quickscan", response_model=ScanOut, status_code=201)
async def quickscan(payload: QuickScanIn) -> ScanOut:
    """Scope + authorize + scan in one call, deriving scope from the target URL."""
    target_url = _scope_and_authorize(
        payload.target_url, payload.authorized_by, payload.confirm, "quickscan"
    )
    login = _login_from(payload.login)
    record = state.create_scan(
        target_url,
        max_depth=payload.max_depth,
        max_pages=payload.max_pages,
        active=payload.active,
        dynamic=payload.dynamic,
        allow_destructive=payload.allow_destructive,
        auth_headers=payload.auth_headers,
        login=login,
    )
    await _dispatch(record, login)
    return _scan_out(record)


@app.post("/scans/{scan_id}/cancel", response_model=ScanOut)
async def cancel_scan(scan_id: str) -> ScanOut:
    """Request cancellation of a running/queued scan. The worker stops it at the
    next governance check and finalizes with partial results."""
    _require_scan(scan_id)  # 404 if unknown
    state.request_cancel(scan_id)
    return _scan_out(_require_scan(scan_id))


@app.post("/scans/clear-failed")
async def clear_failed_scans() -> dict:
    """Delete every failed / refused / stopped / cancelled scan in one call."""
    return {"deleted": state.clear_failed_scans()}


@app.delete("/scans/{scan_id}", status_code=204)
async def delete_scan(scan_id: str) -> Response:
    _require_scan(scan_id)  # 404 if unknown
    state.delete_scan(scan_id)
    return Response(status_code=204)


# ------------------------------------------------------------------ schedules
def _schedule_out(sched) -> ScheduleOut:  # type: ignore[no-untyped-def]
    return ScheduleOut(
        id=sched.id,
        seed_url=sched.seed_url,
        target=host_of(sched.seed_url),
        cron=sched.spec.cron,
        interval_seconds=sched.spec.interval_seconds,
        enabled=sched.enabled,
        next_run_at=sched.next_run_at,
        last_run_at=sched.last_run_at,
    )


@app.post("/schedules", response_model=ScheduleOut, status_code=201)
async def create_schedule(payload: ScheduleIn) -> ScheduleOut:
    """Register a recurring scan (cron or interval). Scopes + authorizes the target so
    the scan can run unattended when it fires."""
    from scheduling import ScheduleSpec

    target_url = _scope_and_authorize(
        payload.target_url, payload.authorized_by, payload.confirm, "schedule"
    )
    try:
        spec = ScheduleSpec(cron=payload.cron, interval_seconds=payload.interval_seconds)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    sched = state.add_schedule(
        target_url,
        spec,
        scan_config={
            "max_depth": payload.max_depth,
            "max_pages": payload.max_pages,
            "active": payload.active,
            "dynamic": payload.dynamic,
            "allow_destructive": payload.allow_destructive,
        },
    )
    return _schedule_out(sched)


@app.get("/schedules", response_model=list[ScheduleOut])
async def list_schedules() -> list[ScheduleOut]:
    return [_schedule_out(s) for s in state.list_schedules()]


@app.delete("/schedules/{schedule_id}", status_code=204)
async def delete_schedule(schedule_id: str) -> Response:
    if not state.remove_schedule(schedule_id):
        raise HTTPException(status_code=404, detail="schedule not found")
    return Response(status_code=204)


@app.post("/schedules/run-due")
async def run_due_schedules() -> dict:
    """Fire every schedule that is due now. Called on a timer; exposed for manual runs."""
    return {"fired": state.run_due_schedules()}


@app.post("/scans/{scan_id}/rerun", response_model=ScanOut, status_code=201)
async def rerun_scan(scan_id: str) -> ScanOut:
    """Start a fresh scan with the same target, config, and login as an existing
    one — so re-running an authenticated scan reproduces its results."""
    old = _require_scan(scan_id)
    host = old.target or host_of(old.seed_url) or ""
    if not state.scope.is_authorized(host):
        raise HTTPException(status_code=403, detail="target no longer authorized — re-authorize it")
    stored = state.repo.get_scan_login(scan_id)
    login = FormLoginConfig(**stored) if stored else None
    record = state.create_scan(
        old.seed_url,
        max_depth=old.max_depth,
        max_pages=old.max_pages,
        active=old.active,
        dynamic=old.dynamic,
        login=login,
    )
    await _dispatch(record, login)
    return _scan_out(record)


@app.get("/scans", response_model=list[ScanOut])
async def list_scans() -> list[ScanOut]:
    return [_scan_out(r) for r in state.load_scans()]


@app.get("/scans/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: str) -> ScanOut:
    return _scan_out(_require_scan(scan_id))


@app.get("/scans/{scan_id}/inputs", response_model=list[InjectableInputOut])
async def get_scan_inputs(scan_id: str) -> list[InjectableInputOut]:
    record = _require_scan(scan_id)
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


@app.get("/scans/{scan_id}/report.json")
async def get_report_json(scan_id: str) -> JSONResponse:
    return JSONResponse(to_json(_build_report(_require_scan(scan_id))))


@app.get("/scans/{scan_id}/report.sarif")
async def get_report_sarif(scan_id: str) -> JSONResponse:
    return JSONResponse(
        to_sarif(_build_report(_require_scan(scan_id))),
        media_type="application/sarif+json",
    )


@app.get("/scans/{scan_id}/report.html", response_class=HTMLResponse)
async def get_report_html(scan_id: str) -> HTMLResponse:
    return HTMLResponse(render_html(_build_report(_require_scan(scan_id))))


@app.get("/scans/{scan_id}/report.junit")
async def get_report_junit(scan_id: str) -> Response:
    from reports import to_junit

    xml = to_junit(_build_report(_require_scan(scan_id)))
    return Response(content=xml, media_type="application/xml")


@app.get("/scans/{scan_id}/report/diff")
async def get_report_diff(scan_id: str, baseline: str | None = None) -> JSONResponse:
    from reports import to_diff_json

    _require_scan(scan_id)  # 404 if unknown
    diff = state.compute_scan_diff(scan_id, baseline_id=baseline)
    if diff is None:
        return JSONResponse(status_code=404, content={"detail": "scan not found"})
    return JSONResponse(to_diff_json(diff))


def _compliance_standards_param(standards: str | None) -> list[str] | None:
    if not standards:
        return None
    return [s.strip() for s in standards.split(",") if s.strip()]


@app.get("/scans/{scan_id}/report/compliance.json")
async def get_compliance_json(scan_id: str, standards: str | None = None) -> JSONResponse:
    from reports.compliance import build_compliance_report, to_compliance_json

    report = _build_report(_require_scan(scan_id))
    try:
        compliance = build_compliance_report(report, _compliance_standards_param(standards))
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
    return JSONResponse(to_compliance_json(compliance))


@app.get("/scans/{scan_id}/report/compliance.html", response_class=HTMLResponse)
async def get_compliance_html(scan_id: str, standards: str | None = None) -> Response:
    from reports.compliance import build_compliance_report, render_compliance_html

    report = _build_report(_require_scan(scan_id))
    try:
        compliance = build_compliance_report(report, _compliance_standards_param(standards))
    except ValueError as exc:
        return JSONResponse(status_code=400, content={"detail": str(exc)})
    return HTMLResponse(render_compliance_html(compliance))


@app.get("/scans/{scan_id}/report.pdf")
async def get_report_pdf(scan_id: str) -> Response:
    from reports import pdf_report

    report = _build_report(_require_scan(scan_id))  # 404s first if unknown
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
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.pdf"'},
    )


@app.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
async def get_scan_findings(scan_id: str) -> list[FindingOut]:
    record = _require_scan(scan_id)
    triage = state.triage_for([f.fingerprint for f in record.findings])
    return [
        FindingOut(
            check_id=f.check_id,
            title=f.title,
            severity=str(f.severity),
            confidence=f.confidence,
            cwe=f.cwe,
            owasp=f.owasp,
            target_url=f.target_url,
            param=f.param,
            location=f.location,
            method=f.method,
            evidence=f.evidence,
            remediation=f.remediation,
            verified=f.verified,
            fingerprint=f.fingerprint,
            status=triage.get(f.fingerprint, {}).get("status", "new"),
        )
        for f in record.findings
    ]


@app.get("/findings", response_model=list[IssueOut])
async def list_issues() -> list[IssueOut]:
    """All findings de-duplicated into issues (across scans), with triage status."""
    return [IssueOut(**issue) for issue in state.list_issues()]


@app.post("/findings/{fingerprint}/triage", response_model=TriageOut)
async def set_triage(fingerprint: str, payload: TriageIn, request: Request) -> TriageOut:
    token = getattr(request.state, "token", None)
    updated_by = token.get("prefix", "") if isinstance(token, dict) else ""
    state.set_triage(fingerprint, payload.status, payload.note, updated_by)
    return TriageOut(fingerprint=fingerprint, status=payload.status, note=payload.note)


@app.post("/findings/{fingerprint}/retest", response_model=RetestOut)
async def retest_finding(fingerprint: str) -> RetestOut:
    result = await state.retest_finding(fingerprint)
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
async def create_token(payload: TokenCreateIn) -> TokenCreatedOut:
    token_id, secret, prefix = state.create_token(payload.name, role=payload.role)
    return TokenCreatedOut(
        id=token_id, name=payload.name, prefix=prefix, role=payload.role, token=secret
    )


@app.get("/tokens", response_model=list[TokenOut])
async def list_tokens() -> list[TokenOut]:
    return [
        TokenOut(
            id=t["id"], name=t["name"], prefix=t["prefix"], role=t["role"],
            created_at=t["created_at"],
        )
        for t in state.list_tokens()
    ]


@app.delete("/tokens/{token_id}", status_code=204)
async def revoke_token(token_id: str) -> None:
    if not state.revoke_token(token_id):
        raise HTTPException(status_code=404, detail="token not found")


# ------------------------------------------------------- recon (assets/network)
def _finding_out(f) -> FindingOut:  # type: ignore[no-untyped-def]
    return FindingOut(
        check_id=f.check_id, title=f.title, severity=str(f.severity),
        confidence=f.confidence, cwe=f.cwe, owasp=f.owasp, target_url=f.target_url,
        param=f.param, location=f.location, method=f.method, evidence=f.evidence,
        remediation=f.remediation, verified=f.verified, fingerprint=f.fingerprint,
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
    )


@app.post("/campaigns", response_model=CampaignOut, status_code=201)
async def create_campaign(payload: CampaignIn) -> CampaignOut:
    """Scan many targets as one engagement. Every target is scope-checked and
    authorization-attested individually before any traffic is sent."""
    login = None
    scan_ids: list[str] = []
    for target in payload.targets:
        target_url = _scope_and_authorize(
            target, payload.authorized_by, payload.confirm, "campaign"
        )
        # Resolved once the first target has put its host in scope.
        if login is None and payload.login is not None:
            login = _login_from(payload.login)
        record = state.create_scan(
            target_url,
            max_depth=payload.max_depth,
            max_pages=payload.max_pages,
            active=payload.active,
            dynamic=payload.dynamic,
            allow_destructive=payload.allow_destructive,
            login=login,
        )
        await _dispatch(record, login)
        scan_ids.append(record.id)
    campaign = state.create_campaign(
        payload.name, payload.client, payload.authorized_by, scan_ids
    )
    return _campaign_out(campaign)


@app.get("/campaigns", response_model=list[CampaignOut])
async def list_campaigns() -> list[CampaignOut]:
    return [_campaign_out(c) for c in state.list_campaigns()]


@app.get("/campaigns/{campaign_id}", response_model=CampaignOut)
async def get_campaign(campaign_id: str) -> CampaignOut:
    campaign = state.get_campaign(campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="campaign not found")
    return _campaign_out(campaign)


@app.delete("/campaigns/{campaign_id}", status_code=204)
async def delete_campaign(campaign_id: str) -> None:
    if not state.delete_campaign(campaign_id):
        raise HTTPException(status_code=404, detail="campaign not found")


@app.get("/campaigns/{campaign_id}/report.html")
async def campaign_report_html(campaign_id: str) -> Response:
    """One client-level report covering every target in the engagement."""
    return Response(content=render_html(_build_campaign_report(campaign_id)),
                    media_type="text/html")


@app.get("/campaigns/{campaign_id}/report.json")
async def campaign_report_json(campaign_id: str) -> JSONResponse:
    return JSONResponse(to_json(_build_campaign_report(campaign_id)))


def _build_campaign_report(campaign_id: str) -> ScanReport:
    """Merge every member scan into a single report, reusing the scan renderer."""
    campaign = state.get_campaign(campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="campaign not found")
    scans: list[ScanRecord] = campaign.get("scans", [])
    findings = [f for record in scans for f in record.findings]
    rollup = state.campaign_rollup(scans)
    hosts = [r.target or host_of(r.seed_url) or "" for r in scans]
    starts = [r.started_at for r in scans if r.started_at]
    ends = [r.finished_at for r in scans if r.finished_at]
    return ScanReport(
        scan_id=campaign["id"],
        target=campaign["client"] or campaign["name"],
        seed_url=", ".join(h for h in hosts if h) or "—",
        status="completed" if not rollup["running"] else "running",
        started_at=min(starts) if starts else None,
        finished_at=max(ends) if ends and not rollup["running"] else None,
        generated_at=datetime.now(UTC),
        findings=findings,
        scope_rules=[
            _scope_rule_str(r)
            for r in state.scope.config.rules
            if any(_covers(r.host, h) for h in hosts)
        ],
        authorizations=[
            {
                "target": a.target,
                "authorized_by": a.authorized_by,
                "authorized_at": a.authorized_at.isoformat(),
                "method": a.method,
            }
            for a in state.scope.authorizations()
            if any(_covers(a.target, h) for h in hosts)
        ],
        stats={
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
        },
    )


# ------------------------------------------------------------- human login/users
@app.post("/login", response_model=LoginResp)
async def login(payload: LoginIn2) -> LoginResp:
    # Public endpoint: verify username+password, return a session API token.
    result = state.login(payload.username, payload.password)
    if result is None:
        raise HTTPException(status_code=401, detail="invalid username or password")
    return LoginResp(**result)


@app.post("/users", response_model=UserOut, status_code=201)
async def create_user(payload: UserIn) -> UserOut:
    try:
        user_id = state.create_user(payload.username, payload.password, role=payload.role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return UserOut(id=user_id, username=payload.username.strip().lower(), role=payload.role,
                   disabled=False, created_at=datetime.now(UTC))


@app.get("/users", response_model=list[UserOut])
async def list_users() -> list[UserOut]:
    return [UserOut(**u) for u in state.list_users()]


@app.delete("/users/{user_id}", status_code=204)
async def delete_user(user_id: str) -> None:
    if not state.delete_user(user_id):
        raise HTTPException(status_code=404, detail="user not found")


@app.get("/audit", response_model=list[AuditEventOut])
async def get_audit() -> list[AuditEventOut]:
    return [
        AuditEventOut(
            event=e.event, timestamp=e.timestamp, target=e.target, detail=dict(e.detail)
        )
        for e in state.audit.events()
    ]
