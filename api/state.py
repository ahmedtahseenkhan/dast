"""Application state — now backed by the persistence layer.

Phase 2b: scope, authorizations, scans, injectable inputs, and findings are
persisted via the :class:`Repository` (SQLite by default, Postgres-ready) and
rehydrated on startup, so state survives a restart. The audit log stays as
append-only JSONL (already durable). An in-memory mirror of scans is kept for fast
reads and to hold references to running tasks; it is populated from the DB at boot.

``run_scan`` remains the seam a real task queue slots into later.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import secrets
import time
import uuid
from collections.abc import Callable
from contextlib import AsyncExitStack
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from detection import Finding, cvss
from detection.engine import Severity
from detection.orchestrator import LocalDetectionEngine, build_default_engine
from integrations import Notifier
from oast import DbCollaborator
from recon.cloud_storage import probe_cloud_storage
from recon.email_security import probe_email_security
from reports import ScanDiff, compute_diff
from scanner.crawler import CrawlConfig, Crawler, DynamicCrawler
from scanner.crawler.dom_probe import PlaywrightDomRenderer
from scanner.crawler.dom_probe import available as dom_available
from scanner.crawler.dynamic import playwright_cookies, storage_seed_from_headers
from scanner.executor import Executor
from scanner.governor import GovernedProber
from scanner.http_engine import (
    FormLoginAuthenticator,
    FormLoginConfig,
    FormLoginReauthenticator,
    GuardedHttpEngine,
    OAuth2Authenticator,
    OAuth2Config,
    SessionKeeper,
)
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import (
    AuditLog,
    Authorization,
    ScopeConfig,
    ScopeError,
    ScopeManager,
    ScopeRule,
    host_of,
)
from scanner.smuggling import probe_smuggling
from scanner.tls_probe import probe_tls
from scanner.tls_probe import weaknesses as tls_weaknesses
from scanner.transport import Prober, ProbeRequest
from scanner.websocket import probe_origin_validation, unencrypted_ws
from scheduling import Schedule, ScheduleSpec
from storage import Database, Repository


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _env_int(name: str, default: int) -> int:
    """An int from the environment, falling back to ``default`` when it is unset,
    empty or not a number.

    Timeouts are surfaced as optional compose/.env overrides, so an unset variable
    arrives as an empty string rather than being absent. Treating that as a crash
    would take the whole worker down over a blank line in a client's .env.
    """
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def scan_timeout_seconds() -> int:
    """Wall-clock budget for a single scan's probing, in seconds."""
    return _env_int("DAST_SCAN_TIMEOUT_SECONDS", 1800)


def job_timeout_seconds() -> int:
    """How long the queue lets a scan job run before it cancels it.

    Arq's own default is 300s — far below a real scan — so the worker must override
    it. The value has to sit *above* the scan's internal hard backstop
    (``scan_timeout_seconds() + 120``), or the queue kills the job mid-pass and the
    scan never gets to write a terminal status. The extra headroom covers the crawl
    (which runs before the governed deadline starts) plus report assembly.

    Defined here rather than in the worker so the reaper below and the worker agree
    on one number.
    """
    return _env_int("DAST_JOB_TIMEOUT_SECONDS", scan_timeout_seconds() + 600)


def crawl_timeout_seconds() -> int:
    """Wall-clock budget for the crawl.

    The crawl runs *before* the governed prober exists, so until this it was the one
    unbounded stretch of a scan: ``max_pages`` caps pages, not time, and a target
    that eats the full per-request timeout on every page can spend far longer there
    than the whole probing budget. A third of the scan budget leaves the majority
    for actually testing what was found.
    """
    return _env_int("DAST_CRAWL_TIMEOUT_SECONDS", scan_timeout_seconds() // 3)


# How often a long phase may write its sub-progress to the DB. Matches the
# dashboard's poll interval — writing faster than the UI reads is pure cost.
_PROGRESS_INTERVAL_S = 1.5


def stale_scan_age_seconds() -> float:
    """Age past which a scan still marked running must be dead.

    Nothing can legitimately outlive the queue's job timeout, so anything older than
    that — plus slack for clock skew between the API and worker processes — is an
    orphan, not a slow scan.
    """
    return float(job_timeout_seconds() + 300)


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _notifier_from_env() -> Notifier:
    """Build the scan-completion notifier from environment configuration.

    ``DAST_NOTIFY_WEBHOOK`` / ``DAST_NOTIFY_SLACK`` are comma-separated URL lists;
    ``DAST_NOTIFY_MIN_SEVERITY`` optionally gates delivery (e.g. ``high``).
    """
    def _urls(name: str) -> list[str]:
        return [u.strip() for u in os.environ.get(name, "").split(",") if u.strip()]

    return Notifier(
        webhook_urls=_urls("DAST_NOTIFY_WEBHOOK"),
        slack_urls=_urls("DAST_NOTIFY_SLACK"),
        min_severity=os.environ.get("DAST_NOTIFY_MIN_SEVERITY") or None,
    )

# Cookie names that denote a session identifier — used by the session-fixation probe.
_SESSION_COOKIE_NAMES = re.compile(
    r"sess|sid|jsessionid|phpsessid|asp\.?net.?sessionid|connect\.sid|auth|token",
    re.IGNORECASE,
)
# A password field in a response marks a login page — used by the auth-coverage probe
# to tell "bounced to login" from "genuinely public".
_PASSWORD_FIELD_HTML = re.compile(r"""<input[^>]*type=['"]?password""", re.IGNORECASE)
TRIAGE_STATUSES = ("new", "confirmed", "false_positive", "accepted_risk", "fixed")

# Residual test categories that still need human judgement after the automated checks
# have run. The automatable slices ARE covered (OTP brute-force → otp-no-rate-limit;
# negative/zero price/qty → business-logic-numeric-tampering; live deser sink →
# insecure-deserialization-active); what remains below is genuinely manual. Declared on
# every scan so the report never implies full coverage of these. Consistent with the
# honest compliance vocabulary (gap / no_issues_observed, never "compliant").
_MANUAL_ONLY_COVERAGE = (
    "MFA bypass beyond brute-forceable OTP (which IS tested) — e.g. skipping the "
    "second-factor step, or backup-code/recovery-flow abuse — needs a manual tester "
    "driving the app's specific 2FA flow.",
    "Business-logic flaws beyond numeric money/quantity tampering (which IS tested) — "
    "e.g. multi-step workflow bypass or coupon stacking — depend on the app's intended "
    "rules and require a human tester who understands them.",
    "Insecure-deserialization gadget exploitation and JWT algorithm-confusion replay "
    "go only as far as confirming the sink/exposure; turning those into code execution "
    "needs a manual tester with the app's real tokens and dependency set.",
    "Vertical privilege escalation is tested with a privileged-path heuristic against a "
    "second (low-privilege) identity; confirming which functions are genuinely "
    "restricted to a higher role needs a human who knows the app's privilege model.",
)


def _passive_only() -> list:
    from detection.checks import SecurityHeadersCheck

    return [SecurityHeadersCheck()]


# A password field means we are looking at a login page — i.e. NOT authenticated.
_LOGIN_FORM_RE = re.compile(r"""<input[^>]*type=['"]?password""", re.IGNORECASE)


def _looks_authenticated(body: str, login) -> bool:  # type: ignore[no-untyped-def]
    """Judge whether a response body is an authenticated page.

    Prefer the login's explicit ``success_contains`` marker; otherwise fall back to
    'not showing a login form'. Used by the logout-invalidation probe to decide
    whether a replayed session cookie is still valid.
    """
    if login.success_contains:
        return login.success_contains in body
    return _LOGIN_FORM_RE.search(body) is None


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[str(f.severity)] = counts.get(str(f.severity), 0) + 1
    return counts


def rule_to_dict(r: ScopeRule) -> dict:
    return {
        "host": r.host,
        "schemes": sorted(r.schemes),
        "ports": sorted(r.ports) if r.ports is not None else None,
        "include_paths": list(r.include_paths),
        "exclude_paths": list(r.exclude_paths),
    }


def rule_from_dict(d: dict) -> ScopeRule:
    return ScopeRule(
        host=d["host"],
        schemes=frozenset(d["schemes"]),
        ports=frozenset(d["ports"]) if d.get("ports") else None,
        include_paths=tuple(d.get("include_paths", [])),
        exclude_paths=tuple(d.get("exclude_paths", [])),
    )


@dataclass
class ScanRecord:
    id: str
    seed_url: str
    target: str | None
    max_depth: int = 2
    max_pages: int = 50
    active: bool = True
    dynamic: bool = False
    allow_destructive: bool = False
    # Scan profile: "deep" (full catalog, default) or "light" (recon + config +
    # passive disclosure only — fast, non-intrusive). Maps to the evaluation
    # checklist's Light/Deep columns.
    profile: str = "deep"
    auth_headers: dict[str, str] | None = None  # static auth (bearer / API key / Basic)
    login: FormLoginConfig | None = None
    secondary_login: FormLoginConfig | None = None
    oauth: OAuth2Config | None = None  # OAuth2 machine-to-machine auth (fetched token)
    imported_inputs: list[InjectableInput] | None = None
    imported_endpoints: list[str] | None = None
    status: str = "queued"
    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    result: dict[str, Any] | None = None
    inputs: list[InjectableInput] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    # Set during the active pass when the authenticated session was lost and could
    # not be restored (a static token expired, or re-auth failed). Surfaced as a
    # coverage warning so a half-authenticated scan does not read as clean. Runtime
    # only — it describes this run, not persisted state.
    session_lost: bool = False
    # WebSocket endpoints the dynamic crawler observed the app open. Runtime only;
    # feeds the WebSocket security findings. Empty unless dynamic mode ran.
    discovered_websockets: list[str] = field(default_factory=list)


class AppState:
    def __init__(
        self,
        audit_path: str | None = None,
        db_url: str | None = None,
        oast_base_url: str = "http://localhost:48000/oast",
        auth_enabled: bool | None = None,
    ) -> None:
        self.audit = AuditLog(audit_path)
        self.repo = Repository(Database(db_url or "sqlite://"))
        # Shared (DB-backed) so OOB callbacks are visible across API/worker processes.
        self.oast_base_url = oast_base_url
        self.oast = DbCollaborator(oast_base_url, self.repo)
        # Control-plane auth is on unless explicitly disabled (DAST_AUTH_DISABLED).
        self.auth_enabled = (
            os.environ.get("DAST_AUTH_DISABLED") is None if auth_enabled is None else auth_enabled
        )
        self.scans: dict[str, ScanRecord] = {}
        self.scope = self._hydrate_scope()
        self._hydrate_scans()
        self._tasks: set[asyncio.Task[None]] = set()
        # Set by the API lifespan when DAST_REDIS_URL is configured; when present,
        # scans are enqueued to a real worker instead of an in-process task.
        self.queue_pool = None
        self.notifier = _notifier_from_env()
        # Recurring-scan schedules (in-memory; a persisted table is a later step).
        self.schedules: dict[str, Schedule] = {}

    # -------------------------------------------------------------- hydration
    def _hydrate_scope(self) -> ScopeManager:
        rules = tuple(rule_from_dict(d) for d in self.repo.load_scope())
        manager = ScopeManager(ScopeConfig(rules=rules), audit=self.audit)
        for a in self.repo.load_authorizations():
            manager.restore_authorization(
                Authorization(
                    target=a["target"],
                    authorized_by=a["authorized_by"],
                    authorized_at=a["authorized_at"],
                    method=a["method"],
                    note=a["note"],
                )
            )
        return manager

    def _record_from_dict(self, d: dict) -> ScanRecord:
        return ScanRecord(
            id=d["id"],
            seed_url=d["seed_url"],
            target=d["target"],
            max_depth=d["max_depth"],
            max_pages=d["max_pages"],
            active=d["active"],
            status=d["status"],
            created_at=d["created_at"],
            started_at=d["started_at"],
            finished_at=d["finished_at"],
            result=d["result"],
            error=d["error"],
            inputs=self.repo.get_inputs(d["id"]),
            findings=self.repo.get_findings(d["id"]),
        )

    def _hydrate_scans(self) -> None:
        for d in self.repo.list_scans():
            self.scans[d["id"]] = self._record_from_dict(d)

    # --------------------------------------------------------------- reaping
    def reap_stale_scans(self) -> list[str]:
        """Close out scans whose process died without writing a terminal status.

        A scan row only leaves "running" because the process running it said so. If
        that process is killed outright — a queue timeout, an OOM, a container
        restart, ``docker compose down`` mid-scan — nothing writes the row, and it
        sits at "running" forever while the dashboard polls it every 1.5s with the
        spinner up and the progress bar frozen at whatever phase it died in. That is
        indistinguishable, to the operator, from a scan that is merely slow.

        Sweeping on age (rather than blanket-failing every running scan at startup)
        keeps this safe with several workers: a scan another worker is legitimately
        still running is younger than the queue's own job timeout, so it is never
        touched.

        Returns the ids it closed.
        """
        cutoff = stale_scan_age_seconds()
        now = _utcnow()
        reaped: list[str] = []
        for d in self.repo.list_scans():
            if d.get("status") not in {"running", "cancelling"}:
                continue
            started = d.get("started_at") or d.get("created_at")
            if started is None:
                continue
            if started.tzinfo is None:  # older rows may be stored naive
                started = started.replace(tzinfo=UTC)
            if (now - started).total_seconds() < cutoff:
                continue
            error = "interrupted: the scan process stopped without finishing"
            result = {
                **(d.get("result") or {}),
                "stop_reason": (
                    "the scan process stopped without finishing (worker timeout, "
                    "restart or crash)"
                ),
            }
            self.repo.update_scan(
                d["id"], status="failed", finished_at=now, result=result, error=error
            )
            record = self.scans.get(d["id"])
            if record is not None:
                record.status = "failed"
                record.finished_at = now
                record.result = result
                record.error = error
            self.audit.record(
                "scan.reaped", scan_id=d["id"], target=d.get("target"), age_cutoff_s=cutoff
            )
            reaped.append(d["id"])
        return reaped

    # ------------------------------------------------------------- read (DB)
    def load_scan(self, scan_id: str) -> ScanRecord | None:
        """Read a scan from the DB — the source of truth, so a worker process's
        progress is visible to the API regardless of which process ran it."""
        d = self.repo.get_scan(scan_id)
        return self._record_from_dict(d) if d else None

    def load_scans(self) -> list[ScanRecord]:
        return [self._record_from_dict(d) for d in self.repo.list_scans()]

    # ----------------------------------------------------------- scope / auth
    def set_scope_config(self, config: ScopeConfig) -> None:
        self.scope.set_config(config)
        self.repo.save_scope([rule_to_dict(r) for r in config.rules])

    def authorize(
        self, target: str, authorized_by: str, method: str = "manual-attestation", note: str = ""
    ) -> Authorization:
        auth = self.scope.authorize(target, authorized_by, method=method, note=note)
        self.repo.save_authorization(
            auth.target, auth.authorized_by, auth.authorized_at, auth.method, auth.note
        )
        return auth

    # ------------------------------------------------------------- api tokens
    @staticmethod
    def _hash_token(secret: str) -> str:
        return hashlib.sha256(secret.encode("utf-8")).hexdigest()

    def create_token(
        self, name: str, role: str = "viewer", secret: str | None = None
    ) -> tuple[str, str, str]:
        """Create an API token with a role. Returns (id, plaintext_secret, prefix).
        The secret is returned only here and never stored (only its hash is)."""
        if not secret:
            secret = "dast_" + secrets.token_urlsafe(32)
        token_id = uuid.uuid4().hex
        prefix = secret[:12]
        self.repo.create_token(token_id, name, self._hash_token(secret), prefix, role, _utcnow())
        return token_id, secret, prefix

    def verify_token(self, secret: str) -> dict | None:
        if not secret:
            return None
        return self.repo.get_token_by_hash(self._hash_token(secret))

    def list_tokens(self) -> list[dict]:
        return self.repo.list_tokens()

    def revoke_token(self, token_id: str) -> bool:
        return self.repo.delete_token(token_id)

    # -------------------------------------------------------------- login users
    @staticmethod
    def _hash_password(password: str, salt: str) -> str:
        """Salted PBKDF2-HMAC-SHA256 (stdlib, no external dependency)."""
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), 200_000
        ).hex()

    def create_user(self, username: str, password: str, role: str = "operator") -> str:
        """Create a login account (username unique). Returns the user id."""
        username = username.strip().lower()
        if not username or not password:
            raise ValueError("username and password are required")
        if self.repo.get_user_by_username(username) is not None:
            raise ValueError("username already exists")
        salt = secrets.token_hex(16)
        user_id = uuid.uuid4().hex
        self.repo.create_user(
            user_id, username, self._hash_password(password, salt), salt, role, _utcnow()
        )
        return user_id

    def login(self, username: str, password: str) -> dict | None:
        """Verify credentials and, on success, mint a scoped API token for the
        session. Returns {token, role, username} or None. Constant-time compare."""
        user = self.repo.get_user_by_username((username or "").strip().lower())
        if user is None or user.get("disabled"):
            # Do the hash anyway so timing doesn't reveal whether the user exists.
            self._hash_password(password or "", secrets.token_hex(16))
            return None
        expected = user["password_hash"]
        got = self._hash_password(password or "", user["salt"])
        if not secrets.compare_digest(expected, got):
            return None
        _, secret, _ = self.create_token(f"login:{user['username']}", role=user["role"])
        return {"token": secret, "role": user["role"], "username": user["username"]}

    def list_users(self) -> list[dict]:
        return self.repo.list_users()

    def delete_user(self, user_id: str) -> bool:
        return self.repo.delete_user(user_id)

    def ensure_seed_user(self) -> tuple[str, str] | None:
        """Guarantee at least one admin login exists when auth is on. Uses
        DAST_ADMIN_USER / DAST_ADMIN_PASSWORD if set, else creates 'admin' with a
        generated password returned (username, password) for the operator to see."""
        if not self.auth_enabled or self.repo.count_users() > 0:
            return None
        username = os.environ.get("DAST_ADMIN_USER", "admin").strip().lower() or "admin"
        password = os.environ.get("DAST_ADMIN_PASSWORD", "")
        generated = not password
        if generated:
            password = secrets.token_urlsafe(12)
        self.create_user(username, password, role="admin")
        return (username, password) if generated else None

    def bootstrap_token(self) -> str | None:
        """Ensure at least one token exists when auth is on. Returns a generated
        secret to be logged, or None if none was generated (auth off, tokens exist,
        or the operator supplied DAST_BOOTSTRAP_TOKEN)."""
        if not self.auth_enabled or self.repo.count_tokens() > 0:
            return None
        env_secret = os.environ.get("DAST_BOOTSTRAP_TOKEN")
        if env_secret:
            self.create_token("bootstrap", role="admin", secret=env_secret)
            return None
        _, secret, _ = self.create_token("bootstrap", role="admin")
        return secret

    # ------------------------------------------------------------------ scans
    def create_scan(
        self,
        seed_url: str,
        *,
        max_depth: int = 2,
        max_pages: int = 50,
        active: bool = True,
        dynamic: bool = False,
        allow_destructive: bool = False,
        profile: str = "deep",
        auth_headers: dict[str, str] | None = None,
        login: FormLoginConfig | None = None,
        secondary_login: FormLoginConfig | None = None,
        oauth: OAuth2Config | None = None,
        imported_inputs: list[InjectableInput] | None = None,
        imported_endpoints: list[str] | None = None,
    ) -> ScanRecord:
        record = ScanRecord(
            id=uuid.uuid4().hex,
            seed_url=seed_url,
            target=host_of(seed_url),
            max_depth=max_depth,
            max_pages=max_pages,
            active=active,
            dynamic=dynamic,
            allow_destructive=allow_destructive,
            profile=profile,
            auth_headers=auth_headers or None,
            login=login,
            secondary_login=secondary_login,
            oauth=oauth,
            imported_inputs=imported_inputs,
            imported_endpoints=imported_endpoints,
            created_at=_utcnow(),
        )
        self.scans[record.id] = record
        self.repo.create_scan(
            {
                "id": record.id,
                "seed_url": record.seed_url,
                "target": record.target,
                "status": record.status,
                "max_depth": record.max_depth,
                "max_pages": record.max_pages,
                "active": record.active,
                "created_at": record.created_at,
            }
        )
        # Persist the login (encrypted) so this scan can be re-run / worker-resumed
        # authenticated, without re-entering credentials.
        if login is not None:
            self.repo.save_scan_login(record.id, asdict(login))
        return record

    # ----------------------------------------------------------------- triage
    def set_triage(
        self, fingerprint: str, status: str, note: str = "", updated_by: str = ""
    ) -> None:
        self.repo.set_triage(fingerprint, status, note, updated_by, _utcnow())

    def triage_for(self, fingerprints: list[str]) -> dict[str, dict]:
        return self.repo.get_triage_map(fingerprints)

    def list_issues(self) -> list[dict]:
        """Findings de-duplicated by fingerprint across all scans, each with its
        triage status and how many times it has been seen."""
        by_fp: dict[str, dict] = {}
        for f in self.repo.list_all_findings():
            entry = by_fp.setdefault(f.fingerprint, {"finding": f, "count": 0})
            entry["count"] += 1
            if _SEVERITY_ORDER.get(str(f.severity), 9) < _SEVERITY_ORDER.get(
                str(entry["finding"].severity), 9
            ):
                entry["finding"] = f  # keep the most severe representative
        triage = self.repo.get_triage_map(list(by_fp.keys()))
        issues = []
        for fp, entry in by_fp.items():
            f = entry["finding"]
            t = triage.get(fp, {})
            issues.append(
                {
                    "fingerprint": fp,
                    "check_id": f.check_id,
                    "title": f.title,
                    "severity": str(f.severity),
                    "cwe": f.cwe,
                    "target_url": f.target_url,
                    "param": f.param,
                    "occurrences": entry["count"],
                    "status": t.get("status", "new"),
                    "note": t.get("note", ""),
                }
            )
        issues.sort(key=lambda i: (_SEVERITY_ORDER.get(i["severity"], 9), -i["occurrences"]))
        return issues

    # --------------------------------------------------------- scheduling
    def add_schedule(
        self,
        seed_url: str,
        spec: ScheduleSpec,
        scan_config: dict | None = None,
        *,
        now: datetime | None = None,
    ) -> Schedule:
        """Register a recurring scan. Its first fire time is computed from ``now``."""
        sched = Schedule(
            id=uuid.uuid4().hex,
            seed_url=seed_url,
            spec=spec,
            scan_config=scan_config or {},
        )
        sched.schedule_from(now or _utcnow())
        self.schedules[sched.id] = sched
        self.audit.record(
            "schedule.created", schedule_id=sched.id, target=host_of(seed_url),
            next_run_at=sched.next_run_at.isoformat() if sched.next_run_at else None,
        )
        return sched

    def list_schedules(self) -> list[Schedule]:
        return list(self.schedules.values())

    def get_schedule(self, schedule_id: str) -> Schedule | None:
        return self.schedules.get(schedule_id)

    def remove_schedule(self, schedule_id: str) -> bool:
        existed = self.schedules.pop(schedule_id, None) is not None
        if existed:
            self.audit.record("schedule.deleted", schedule_id=schedule_id)
        return existed

    def run_due_schedules(self, now: datetime | None = None) -> list[str]:
        """Fire every due schedule as a scan and advance its next run. Returns the
        created scan ids. Called on a timer by the control plane."""
        now = now or _utcnow()
        fired: list[str] = []
        for sched in list(self.schedules.values()):
            if not sched.due(now):
                continue
            record = self.create_scan(sched.seed_url, **sched.scan_config)
            self.launch(record)
            sched.mark_fired(now)
            self.audit.record("schedule.fired", schedule_id=sched.id, scan_id=record.id)
            fired.append(record.id)
        return fired

    def stored_login(self, scan_id: str) -> dict | None:
        """The persisted (encrypted-at-rest) login config for a scan, as a dict.

        Scans loaded from the DB do not carry their login in memory; this is how the
        API re-reads it to summarise for the UI. Callers must not leak the secret
        fields — see ``_login_summary`` in the API layer.
        """
        try:
            return self.repo.get_scan_login(scan_id)
        except Exception:  # noqa: BLE001 — a decryption/config issue must not 500 the page
            return None

    def coverage_warnings(self, record: ScanRecord) -> list[str]:
        """Blind spots this scan's configuration creates, reported with the results.

        Silent partial coverage is the dangerous kind: a clean report that simply
        never ran a class of check reads identical to one that ran it and found
        nothing. These say which coverage was unavailable and why.
        """
        warnings: list[str] = []
        if not record.active:
            warnings.append(
                "Passive scan only — no payloads were sent, so injection classes "
                "(SQLi, XSS, command injection, traversal) were not tested."
            )
            return warnings

        if record.session_lost:
            warnings.append(
                "The authenticated session was lost during the scan and could not be "
                "restored (a token expired, or re-authentication failed). Requests "
                "sent after that point tested the application logged-out, so any "
                "findings behind authentication are incomplete. Re-run with valid, "
                "longer-lived credentials — or a form login the scanner can refresh."
            )

        target_host = (host_of(record.seed_url) or "").lower()
        oast_host = (host_of(self.oast_base_url) or "").lower()
        local = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}
        if target_host not in local and oast_host in local:
            warnings.append(
                "Out-of-band checks (blind SSRF, blind RCE, blind SQLi) could not run: "
                "the target is remote but the OAST collaborator is "
                f"'{self.oast_base_url}', which the target cannot reach. Set "
                "DAST_OAST_BASE_URL to a publicly reachable URL to enable them."
            )
        if not record.dynamic:
            warnings.append(
                "JavaScript rendering was off — routes and inputs that only exist "
                "after client-side rendering were not discovered. Enable JS/SPA "
                "rendering for single-page applications. WebSocket endpoints are only "
                "observed in this mode, so WebSocket security was not tested."
            )
        if record.login is None and record.auth_headers is None and record.oauth is None:
            warnings.append(
                "No credentials were provided — the authenticated-vs-unauthenticated "
                "coverage comparison was skipped, and anything behind a login was not "
                "reached. Provide a login or auth token to scan authenticated surface."
            )
        # Categories no automated DAST can prove on its own — stated explicitly so a
        # clean report is not mistaken for full coverage of them. These require manual,
        # human-driven testing.
        warnings.extend(_MANUAL_ONLY_COVERAGE)
        return warnings

    # -------------------------------------------------------------- campaigns
    def create_campaign(
        self, name: str, client: str, authorized_by: str, scan_ids: list[str]
    ) -> dict:
        """Group already-created scans into one named client engagement."""
        campaign_id = uuid.uuid4().hex
        self.repo.create_campaign(
            campaign_id, name, client, authorized_by, scan_ids, _utcnow()
        )
        self.audit.record(
            "campaign.created", target=client or None, campaign_id=campaign_id,
            name=name, scan_count=len(scan_ids), authorized_by=authorized_by,
        )
        return self.get_campaign(campaign_id) or {}

    def get_campaign(self, campaign_id: str) -> dict | None:
        campaign = self.repo.get_campaign(campaign_id)
        if campaign is None:
            return None
        return campaign | {"scans": self._campaign_scans(campaign["scan_ids"])}

    def list_campaigns(self) -> list[dict]:
        return [
            c | {"scans": self._campaign_scans(c["scan_ids"])}
            for c in self.repo.list_campaigns()
        ]

    def delete_campaign(self, campaign_id: str) -> bool:
        return self.repo.delete_campaign(campaign_id)

    def _campaign_scans(self, scan_ids: list[str]) -> list[ScanRecord]:
        """Load each member scan, skipping any that were deleted."""
        out: list[ScanRecord] = []
        for scan_id in scan_ids:
            record = self.load_scan(scan_id)
            if record is not None:
                out.append(record)
        return out

    @staticmethod
    def campaign_rollup(scans: list[ScanRecord]) -> dict:
        """Aggregate status and severity counts across a campaign's scans."""
        by_status: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        findings = 0
        for record in scans:
            by_status[record.status] = by_status.get(record.status, 0) + 1
            for finding in record.findings:
                sev = str(finding.severity)
                by_severity[sev] = by_severity.get(sev, 0) + 1
                findings += 1
        done = {"completed", "failed", "refused", "stopped", "cancelled"}
        finished = sum(n for s, n in by_status.items() if s in done)
        return {
            "targets": len(scans),
            "finished": finished,
            "running": len(scans) - finished,
            "findings": findings,
            "findings_by_severity": by_severity,
            "scans_by_status": by_status,
        }

    def compute_scan_diff(self, scan_id: str, baseline_id: str | None = None) -> ScanDiff | None:
        """Diff a scan's findings against a baseline scan (by stable fingerprint).

        ``baseline_id`` defaults to the most recent *earlier, completed* scan of the
        same target — so re-scanning a target automatically yields a since-last-scan
        view. Returns None if the scan is unknown.
        """
        current = self.repo.get_scan(scan_id)
        if current is None:
            return None
        if baseline_id is None:
            baseline_id = self._auto_baseline(current)
        baseline_findings = self.repo.get_findings(baseline_id) if baseline_id else []
        current_findings = self.repo.get_findings(scan_id)
        return compute_diff(
            baseline_findings,
            current_findings,
            current_scan_id=scan_id,
            baseline_scan_id=baseline_id,
        )

    def _auto_baseline(self, current: dict) -> str | None:
        """The most recent completed scan of the same target that finished before this
        one. Used as the default diff baseline."""
        target = current.get("target")
        cur_id = current["id"]
        cur_time = current.get("finished_at") or current.get("created_at")
        best_id: str | None = None
        best_time = None
        for s in self.repo.list_scans():
            if s["id"] == cur_id or s.get("target") != target or s.get("status") != "completed":
                continue
            t = s.get("finished_at") or s.get("created_at")
            if cur_time is not None and t is not None and t >= cur_time:
                continue  # only strictly-earlier scans
            if best_id is None or (t is not None and (best_time is None or t > best_time)):
                best_id, best_time = s["id"], t
        return best_id

    async def retest_finding(self, fingerprint: str) -> dict | None:
        """Re-run the exact check for a finding and update its status: 'fixed' if it
        no longer reproduces, 'confirmed' if it does. Returns None if unknown.

        Retest sends real traffic, so it goes through the same scope+authorization
        gate; if the target is no longer in scope/authorized it is refused, not run.
        """
        target = next(
            (f for f in self.repo.list_all_findings() if f.fingerprint == fingerprint), None
        )
        if target is None:
            return None
        host = host_of(target.target_url)
        if not self.scope.evaluate(target.target_url).allowed or not self.scope.is_authorized(
            host or ""
        ):
            return {"fingerprint": fingerprint, "retested": False,
                    "reason": "target out of scope or not authorized"}

        engine = build_default_engine(oast=self.oast)
        active_by_id = {c.check_id: c for c in engine.active_checks}
        results: list[Finding] = []
        try:
            async with GuardedHttpEngine(self.scope) as http:
                executor = Executor(http)
                if target.check_id in active_by_id:
                    inp = InjectableInput(
                        url=target.target_url,
                        method=target.method,
                        location=InputLocation(target.location or "query"),
                        name=target.param or "",
                        example_value="",
                    )
                    results = await active_by_id[target.check_id].run(inp, executor)
                else:
                    # passive finding (e.g. security-headers): refetch + re-inspect
                    probe = ProbeRequest("GET", target.target_url, marker="retest")
                    res = await executor.send(probe)
                    if res.ok and res.transaction is not None:
                        for check in engine.passive_checks:
                            results += check.inspect(res.transaction)
        except ScopeError as exc:
            return {"fingerprint": fingerprint, "retested": False, "reason": exc.reason}

        still_present = any(f.fingerprint == fingerprint for f in results)
        status = "confirmed" if still_present else "fixed"
        self.set_triage(fingerprint, status, note="auto-retest", updated_by="retest")
        return {
            "fingerprint": fingerprint,
            "retested": True,
            "still_present": still_present,
            "status": status,
        }

    def _set_phase(self, record: ScanRecord, phase: str, **extra: Any) -> None:
        """Persist coarse progress so the UI can show what a running scan is doing."""
        record.result = {"phase": phase, **extra}
        self.repo.update_scan(record.id, result=record.result)

    def _phase_reporter(
        self, record: ScanRecord, phase: str, **extra: Any
    ) -> Callable[[int, int], None]:
        """A throttled sub-phase progress callback.

        The crawl and the active pass are the two stretches that dominate a scan's
        runtime, and neither used to report anything while it ran — so the
        dashboard's progress bar sat on the phase's starting value for minutes and
        read as a hang. This writes counts as they arrive, rate-limited to the
        dashboard's own poll interval so a scan with thousands of work units doesn't
        become thousands of DB writes. The final tick always lands.
        """
        last = {"t": 0.0}

        def report(done: int, total: int) -> None:
            now = time.monotonic()
            if done < total and now - last["t"] < _PROGRESS_INTERVAL_S:
                return
            last["t"] = now
            self._set_phase(record, phase, phase_done=done, phase_total=total, **extra)

        return report

    def launch(self, record: ScanRecord) -> None:
        task = asyncio.create_task(self.run_scan(record))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def run_scan_by_id(self, scan_id: str) -> None:
        """Worker entry point: load a persisted scan and run it.

        Refreshes scope + authorizations from the DB first, since another process
        may have changed them since this worker started. (Login config is not
        persisted, so queued scans run unauthenticated — a documented limitation.)
        """
        d = self.repo.get_scan(scan_id)
        if d is None:
            return
        # Don't re-run a scan that already reached a terminal state (e.g. it was
        # cancelled, or the worker restarted after it finished). Arq can redeliver an
        # in-flight job on restart; this guard stops a cancelled/done scan resuming.
        if d.get("status") in {"completed", "failed", "refused", "stopped", "cancelled"}:
            return
        self.scope = self._hydrate_scope()
        record = self._record_from_dict(d)
        # Reattach the stored (encrypted) login so a worker runs it authenticated.
        login_dict = self.repo.get_scan_login(scan_id)
        if login_dict is not None:
            record.login = FormLoginConfig(**login_dict)
        await self.run_scan(record)

    def _make_cancel_check(self, scan_id: str) -> Callable[[], bool]:
        """A cheap 'was this scan cancelled?' probe for the governed prober. The
        cancel signal crosses processes (API sets status='cancelling' in the DB;
        the worker runs the scan), so we poll the DB — throttled to ~2s so we don't
        hammer it on every request."""
        cache = {"t": -1e9, "cancel": False}

        def check() -> bool:
            now = time.monotonic()
            if now - cache["t"] >= 2.0:
                cache["t"] = now
                rec = self.repo.get_scan(scan_id)
                cache["cancel"] = bool(rec and rec.get("status") == "cancelling")
            return bool(cache["cancel"])

        return check

    def delete_scan(self, scan_id: str) -> bool:
        ok = self.repo.delete_scan(scan_id)
        self.scans.pop(scan_id, None)
        if ok:
            self.audit.record("scan.deleted", scan_id=scan_id)
        return ok

    def clear_failed_scans(self) -> int:
        n = self.repo.delete_scans_by_status(["failed", "refused", "stopped", "cancelled"])
        if n:
            self.audit.record("scans.cleared_failed", count=n)
        return n

    def request_cancel(self, scan_id: str) -> str | None:
        """Flag a running/queued scan for cancellation. Returns the new status, or
        None if the scan is unknown. Terminal scans are left as-is."""
        rec = self.repo.get_scan(scan_id)
        if rec is None:
            return None
        if rec.get("status") in {"queued", "running"}:
            self.repo.update_scan(scan_id, status="cancelling")
            self.audit.record("scan.cancel_requested", target=rec.get("target"), scan_id=scan_id)
            return "cancelling"
        return rec.get("status")

    async def _secondary_identity(
        self, record: ScanRecord, stack: AsyncExitStack
    ) -> Prober | None:
        """A prober authenticated as a *second* identity, for the IDOR/BOLA check.
        Its engine is scoped to the same authorization gate as everything else."""
        if not record.active or record.secondary_login is None:
            return None
        engine = await stack.enter_async_context(GuardedHttpEngine(self.scope))
        auth = await FormLoginAuthenticator(record.secondary_login).authenticate(engine)
        if not auth.success:
            return None
        return SessionKeeper(Executor(engine), engine, record.secondary_login)

    async def _dom_renderer(
        self, record: ScanRecord, stack: AsyncExitStack
    ) -> PlaywrightDomRenderer | None:
        """A browser renderer for DOM XSS — only in dynamic mode and only when
        Playwright is installed (otherwise DOM XSS is skipped gracefully)."""
        if not record.active or not record.dynamic or not dom_available():
            return None
        renderer = PlaywrightDomRenderer(self.scope)
        stack.push_async_callback(renderer.aclose)
        return renderer

    async def _tls_finding(self, url: str) -> Finding | None:
        """Probe the target's certificate against the system trust store.

        The scan itself proceeds regardless of cert validity (the engine does not
        verify — test/staging targets routinely use self-signed certs), so an
        untrusted certificate must not fail the scan. But it *is* a real weakness,
        so we report it as a Low finding here instead of silently ignoring it.
        Returns None for plain-HTTP targets and for certs that verify cleanly.
        """
        if urlsplit(url).scheme != "https":
            return None
        reason: str | None = None
        try:
            async with GuardedHttpEngine(self.scope, verify_tls=True, timeout=8) as probe:
                await probe.get(url)
        except ScopeError:
            raise  # a scope/authorization violation must never be swallowed
        except Exception as exc:  # noqa: BLE001 — any TLS/connect error is classified below
            low = str(exc).lower()
            if not any(k in low for k in ("certificate", "ssl", "verify")):
                return None  # a plain reachability error — the crawl will report it
            if "self-signed" in low or "self signed" in low:
                reason = "the certificate is self-signed"
            elif "expired" in low:
                reason = "the certificate has expired"
            elif "hostname mismatch" in low or "does not match" in low:
                reason = "the certificate does not match the requested hostname"
            elif "unable to get local issuer" in low or "in certificate chain" in low:
                reason = "the certificate was issued by an untrusted authority"
            else:
                reason = "the certificate could not be validated against a trusted CA"
        if reason is None:
            return None
        return Finding(
            check_id="tls-untrusted-certificate",
            title="Untrusted TLS certificate",
            severity=Severity.LOW,
            confidence=0.95,
            cwe="CWE-295",
            cvss=cvss.WEAK_TRANSPORT,
            target_url=url,
            location="transport",
            method="GET",
            owasp="A02:2021 Cryptographic Failures",
            evidence={"reason": reason, "url": url},
            remediation=(
                "Serve a certificate issued by a trusted CA that matches the hostname "
                "and is within its validity period. Untrusted certificates train users "
                "to click through browser warnings and enable man-in-the-middle attacks."
            ),
        )

    @staticmethod
    def _session_cookie_values(cookies: Any) -> dict[str, str]:
        """Names→values of the jar's cookies that look like session identifiers."""
        return {
            c.name: c.value
            for c in cookies.jar
            if c.value and _SESSION_COOKIE_NAMES.search(c.name or "")
        }

    async def _logout_invalidation_finding(self, record: ScanRecord) -> Finding | None:
        """Logout does not invalidate the session server-side (CWE-613, WSTG-SESS-06).

        Authenticate, capture the session cookie, call logout, then **replay the old
        cookie value** (re-set into the jar even if logout cleared it client-side)
        against the protected page. If it still returns authenticated content, the
        server never invalidated the session — a stolen or cached cookie stays valid
        after the user "logs out".

        Needs a form login with a ``verify_url`` so authenticated-vs-not is judgeable,
        and a way to reach logout: the scan's ``login.logout_url`` if set, else common
        logout paths on the login host. Uses a fresh engine, same scope+auth gate.
        """
        if not record.active or record.login is None or not record.login.login_url:
            return None
        login = record.login
        if not login.verify_url:
            return None  # can't judge auth state without a protected page to check
        try:
            async with GuardedHttpEngine(self.scope) as engine:
                auth = await FormLoginAuthenticator(login).authenticate(engine)
                if not auth.success:
                    return None
                old_session = self._session_cookie_values(engine.cookies)
                if not old_session:
                    return None  # no session cookie to test
                # Confirm we are actually authenticated first (baseline).
                before = await engine.get(login.verify_url)
                if not _looks_authenticated(before.text, login):
                    return None  # not authenticated to begin with → inconclusive

                await self._invoke_logout(engine, login)

                # Replay the captured session value, overriding any client-side clear.
                host = urlsplit(login.verify_url).hostname or ""
                for name, value in old_session.items():
                    engine.cookies.set(name, value, domain=host, path="/")
                after = await engine.get(login.verify_url)
                if not _looks_authenticated(after.text, login):
                    return None  # session was invalidated → correct behaviour
        except ScopeError:
            raise
        except Exception:  # noqa: BLE001 — an auth/transport hiccup must not fail the scan
            return None

        return Finding(
            check_id="logout-not-invalidated",
            title="Logout does not invalidate the server-side session",
            severity=Severity.MEDIUM,
            confidence=0.85,
            cwe="CWE-613",
            cvss=cvss.BROKEN_ACCESS_CONTROL,
            target_url=login.verify_url,
            location="session",
            method="GET",
            owasp="A07:2021 Identification and Authentication Failures",
            evidence={
                "note": "The session cookie captured before logout still returned "
                "authenticated content after logout was called — the server did not "
                "invalidate the session. A stolen or cached cookie remains valid.",
                "session_cookies": sorted(old_session),
            },
            remediation=(
                "Invalidate the session server-side on logout (destroy the session "
                "record / rotate the identifier), not only by clearing the client "
                "cookie. Enforce absolute and idle timeouts as defence in depth."
            ),
        )

    async def _invoke_logout(self, engine: GuardedHttpEngine, login) -> None:  # type: ignore[no-untyped-def]
        """Trigger logout via a configured URL or common logout paths."""
        base = login.verify_url or login.login_url
        parts = urlsplit(base)
        root = f"{parts.scheme}://{parts.netloc}"
        candidates = [
            "/logout", "/logoff", "/signout", "/sign-out", "/log-out",
            "/account/logout", "/auth/logout", "/users/sign_out", "/api/logout",
            "/session/logout",
        ]
        for path in candidates:
            try:
                res = await engine.get(f"{root}{path}")
                # A logout endpoint typically 200s or redirects; a 404 is not it.
                if res.status_code < 400 or res.status_code in (301, 302, 303, 307, 308):
                    return
            except Exception:  # noqa: BLE001 — try the next candidate
                continue

    async def _session_fixation_finding(self, record: ScanRecord) -> Finding | None:
        """Session fixation (CWE-384): if a session identifier issued to an anonymous
        visitor survives a *successful* login unchanged, an attacker who fixes that
        identifier in a victim's browser beforehand then rides the victim's
        authenticated session.

        Needs valid credentials to cross the auth boundary, so it only runs for an
        authenticated scan. It uses a **fresh** engine/cookie-jar — not the scan's
        already-authenticated one — so the pre- vs post-login comparison is clean.
        Same scope+authorization gate as everything else.
        """
        # Needs a real login *form* (compares the session id before/after logging in).
        # Not applicable to session-cookie mode, which has no login_url to fetch.
        if not record.active or record.login is None or not record.login.login_url:
            return None
        login = record.login
        try:
            async with GuardedHttpEngine(self.scope) as engine:
                if login.cookies:
                    host = urlsplit(login.login_url).hostname or ""
                    for name, value in login.cookies.items():
                        engine.cookies.set(name, value, domain=host, path="/")
                await engine.get(login.login_url)
                pre = self._session_cookie_values(engine.cookies)
                if not pre:
                    return None  # no anonymous session cookie exists to fixate
                auth = await FormLoginAuthenticator(login).authenticate(engine)
                if not auth.success:
                    return None  # couldn't authenticate → inconclusive, stay silent
                post = self._session_cookie_values(engine.cookies)
                unchanged = sorted(n for n, v in pre.items() if post.get(n) == v)
                if not unchanged:
                    return None  # session id rotated on login → correct behaviour
        except ScopeError:
            raise  # a scope/authorization violation must never be swallowed
        except Exception:  # noqa: BLE001 — an auth/transport hiccup must not fail the scan
            return None
        return Finding(
            check_id="session-fixation",
            title="Session identifier not rotated after login",
            severity=Severity.MEDIUM,
            confidence=0.7,
            cwe="CWE-384",
            cvss=cvss.AUTH_BYPASS,
            target_url=login.login_url,
            location="cookie",
            method="POST",
            owasp="A07:2021 Identification and Authentication Failures",
            evidence={
                "unchanged_cookies": unchanged,
                "detail": (
                    "The session cookie(s) issued before authentication were still valid, "
                    "with the same value, after a successful login. An attacker who plants "
                    "a known session id in a victim's browser then rides the victim's "
                    "authenticated session."
                ),
            },
            remediation=(
                "Issue a fresh session identifier on every privilege change — above all at "
                "login — and invalidate the pre-login session. Most frameworks expose a "
                "'regenerate session id' call for exactly this."
            ),
        )

    async def _tls_config_findings(self, url: str) -> list[Finding]:
        """Weak TLS configuration (CWE-327): deprecated protocol versions or a weak
        negotiated cipher. Complements ``_tls_finding`` (which classifies cert trust).

        Uses the raw-socket TLS probe, which is scope-guarded like everything else.
        Never fatal — any probe failure yields no findings.
        """
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            return []
        try:
            info = await probe_tls(self.scope, parts.hostname, parts.port or 443)
        except ScopeError:
            raise  # a scope violation must never be swallowed
        except Exception:  # noqa: BLE001 — a TLS/connect hiccup must not fail the scan
            return []
        if info is None:
            return []
        findings: list[Finding] = []
        for w in tls_weaknesses(info):
            findings.append(
                Finding(
                    check_id="tls-configuration",
                    title=(
                        "Deprecated TLS/SSL protocol supported"
                        if w.kind == "weak-protocol"
                        else "Weak TLS cipher negotiated"
                    ),
                    severity=Severity.HIGH if w.severity == "high" else Severity.MEDIUM,
                    confidence=0.9,
                    cwe="CWE-327",
                    cvss=cvss.WEAK_TRANSPORT,
                    target_url=f"https://{parts.hostname}:{parts.port or 443}/",
                    location="transport",
                    method="GET",
                    owasp="A02:2021 Cryptographic Failures",
                    evidence={
                        "weakness": w.kind,
                        "detail": w.detail,
                        "negotiated_protocol": info.negotiated_protocol,
                        "negotiated_cipher": info.negotiated_cipher,
                        "weak_protocols": list(info.weak_protocols),
                    },
                    remediation=(
                        "Disable SSLv3, TLS 1.0 and TLS 1.1 and all weak/legacy ciphers "
                        "(RC4, 3DES, DES, EXPORT, NULL). Require TLS 1.2+ with modern AEAD "
                        "cipher suites, and enable HSTS."
                    ),
                )
            )
        return findings

    async def _smuggling_findings(self, record: ScanRecord) -> list[Finding]:
        """HTTP request smuggling (CWE-444) via safe CL.TE/TE.CL timing probes.

        DESTRUCTIVE — an abnormal request can disturb fragile intermediaries, so it
        runs only when the scan opts into destructive checks (audit-logged upstream).
        Uses the scope-guarded raw-socket sender. Never fatal.
        """
        if not record.active or not record.allow_destructive:
            return []
        parts = urlsplit(record.seed_url)
        if not parts.hostname:
            return []
        use_tls = parts.scheme == "https"
        port = parts.port or (443 if use_tls else 80)
        try:
            verdicts = await probe_smuggling(
                self.scope, parts.hostname, port, use_tls=use_tls, path=parts.path or "/"
            )
        except ScopeError:
            raise  # a scope violation must never be swallowed
        except Exception:  # noqa: BLE001 — a raw-socket hiccup must not fail the scan
            return []
        findings: list[Finding] = []
        for technique, reason in verdicts:
            findings.append(
                Finding(
                    check_id="http-request-smuggling",
                    title=f"Possible HTTP request smuggling ({technique})",
                    severity=Severity.HIGH,
                    confidence=0.6,  # timing-based — flag for manual confirmation
                    cwe="CWE-444",
                    cvss=cvss.REQUEST_DESYNC,
                    target_url=record.seed_url,
                    location="transport",
                    method="POST",
                    owasp="A05:2021 Security Misconfiguration",
                    evidence={
                        "technique": technique,
                        "signal": reason,
                        "note": (
                            "Timing-based indicator of a front-end/back-end framing desync. "
                            "Confirm manually before acting — timing can be noisy."
                        ),
                    },
                    remediation=(
                        "Make the front-end and back-end agree on request framing: reject "
                        "messages carrying both Content-Length and Transfer-Encoding, "
                        "normalise or drop ambiguous requests at the edge, and prefer HTTP/2 "
                        "end-to-end where possible."
                    ),
                )
            )
        return findings

    async def _email_security_findings(self, record: ScanRecord) -> list[Finding]:
        """SPF/DMARC posture (CWE-16) for the target's domain — the "verify domain
        sources" checklist item. A DNS-TXT concern, so it lives here in the scanner
        core, not in the network-free detection layer. Never fatal."""
        host = host_of(record.seed_url) or ""
        if not host:
            return []
        try:
            weaknesses = await probe_email_security(host)
        except Exception:  # noqa: BLE001 — a DNS hiccup must not fail the scan
            return []
        findings: list[Finding] = []
        for w in weaknesses:
            findings.append(
                Finding(
                    check_id=f"email-{w.kind}",
                    title=w.title,
                    severity=Severity.LOW,
                    confidence=0.9,
                    cwe="CWE-16",
                    cvss=cvss.REDIRECT_PHISHING,
                    target_url=record.seed_url,
                    location="dns",
                    method="GET",
                    owasp="A05:2021 Security Misconfiguration",
                    evidence={"weakness": w.kind, "detail": w.detail, "record": w.record},
                    remediation=(
                        "Publish an enforcing SPF record ending in '-all' and a DMARC "
                        "policy of p=quarantine or p=reject with reporting (rua). This "
                        "blocks attackers from spoofing email as this domain in phishing."
                    ),
                )
            )
        return findings

    async def _cloud_storage_findings(self, record: ScanRecord) -> list[Finding]:
        """Publicly-exposed cloud storage buckets (CWE-16) named after the target.

        Buckets live on provider hosts, not the target, so this uses the recon-layer
        prober (like CT/DNS discovery) rather than the web scope-guard. Candidate names
        derive only from the target's own domain label, so we probe the client's
        likely-owned buckets. Read-only and never fatal."""
        host = host_of(record.seed_url) or ""
        if not host:
            return []
        try:
            buckets = await probe_cloud_storage(host)
        except Exception:  # noqa: BLE001 — a cloud-probe hiccup must not fail the scan
            return []
        findings: list[Finding] = []
        for b in buckets:
            public = b.status == "public"
            findings.append(
                Finding(
                    check_id="cloud-storage-exposure",
                    title=(
                        "Publicly listable cloud storage bucket"
                        if public
                        else "Cloud storage bucket exists (access-controlled)"
                    ),
                    severity=Severity.HIGH if public else Severity.INFO,
                    confidence=0.9 if public else 0.5,
                    cwe="CWE-16",
                    cvss=cvss.REMOTE_FILE_READ if public else cvss.INFO_DISCLOSURE,
                    target_url=b.url,
                    location="cloud",
                    method="GET",
                    owasp="A05:2021 Security Misconfiguration",
                    evidence={"provider": b.provider, "bucket": b.bucket,
                              "status": b.status, "detail": b.detail},
                    remediation=(
                        "Disable public access on the bucket (block public ACLs and "
                        "policies), enable 'Block Public Access', and serve assets through "
                        "a signed-URL/CDN layer. Confirm the bucket belongs to you."
                    ),
                )
            )
        return findings

    async def _websocket_findings(self, record: ScanRecord) -> list[Finding]:
        """WebSocket security (CWE-319 / CWE-346) over endpoints the dynamic crawler
        observed. Unencrypted ws:// is judged from the URL; missing Origin validation
        is confirmed with a real cross-site handshake against authorized hosts only.
        Never fatal."""
        ws_urls = record.discovered_websockets
        if not ws_urls:
            return []
        findings: list[Finding] = []
        for w in unencrypted_ws(ws_urls):
            findings.append(
                Finding(
                    check_id="websocket-cleartext",
                    title="WebSocket uses cleartext transport (ws://)",
                    severity=Severity.MEDIUM,
                    confidence=0.95,
                    cwe="CWE-319",
                    cvss=cvss.WEAK_TRANSPORT,
                    target_url=w.url,
                    location="websocket",
                    method="GET",
                    owasp="A02:2021 Cryptographic Failures",
                    evidence={"url": w.url, "detail": w.detail},
                    remediation="Serve WebSockets over TLS (wss://) only; never carry "
                    "session tokens or data over plaintext ws://.",
                )
            )
        # Active Origin-validation probe (Cross-Site WebSocket Hijacking) — bounded,
        # authorized hosts only, and only when the optional client is installed.
        for url in ws_urls[:5]:
            host = (host_of(url) or "").lower()
            if not host or not self.scope.is_authorized(host):
                continue
            try:
                accepted = await probe_origin_validation(url)
            except Exception:  # noqa: BLE001 — never let a WS hiccup fail the scan
                accepted = None
            if accepted is True:
                findings.append(
                    Finding(
                        check_id="websocket-no-origin-validation",
                        title="WebSocket accepts cross-site Origin (CSWSH)",
                        severity=Severity.HIGH,
                        confidence=0.8,
                        cwe="CWE-346",
                        cvss=cvss.CORS_MISCONFIG,
                        target_url=url,
                        location="websocket",
                        method="GET",
                        owasp="A05:2021 Security Misconfiguration",
                        evidence={
                            "url": url,
                            "note": "The server completed the WebSocket handshake for a "
                            "foreign Origin — any site can open an authenticated socket "
                            "in a victim's browser (Cross-Site WebSocket Hijacking).",
                        },
                        remediation="Validate the Origin header on the WebSocket handshake "
                        "against an allow-list and require a per-session CSRF-style token.",
                    )
                )
        return findings

    async def _auth_coverage_finding(
        self, record: ScanRecord, endpoints: list[str]
    ) -> list[Finding]:
        """Authenticated-vs-unauthenticated coverage comparison (checklist item).

        Only meaningful for an authenticated scan. Re-probes a bounded sample of the
        discovered endpoints with a *fresh, unauthenticated* engine and reports how
        many were reachable only because credentials were supplied — the surface an
        unauthenticated scan would have missed. Informational; never fatal."""
        authenticated = bool(record.login or record.auth_headers or record.oauth)
        if not authenticated or not endpoints:
            return []
        sample = endpoints[:15]
        protected: list[str] = []
        public = 0
        try:
            async with GuardedHttpEngine(self.scope) as anon:  # no auth carried
                for url in sample:
                    try:
                        resp = await anon.get(url)
                    except ScopeError:
                        raise
                    except Exception:  # noqa: BLE001 — unreachable endpoint, skip
                        continue
                    body = resp.text or ""
                    needs_auth = (
                        resp.status_code in (401, 403)
                        or (resp.status_code in (301, 302, 307, 308)
                            and "login" in resp.headers.get("location", "").lower())
                        or (_PASSWORD_FIELD_HTML.search(body) is not None)
                    )
                    if needs_auth:
                        protected.append(url)
                    elif resp.status_code < 400:
                        public += 1
        except ScopeError:
            raise
        except Exception:  # noqa: BLE001 — coverage probing must not fail the scan
            return []
        if not protected:
            return []
        return [
            Finding(
                check_id="auth-coverage-differential",
                title="Authenticated scan reached surface an unauthenticated scan cannot",
                severity=Severity.INFO,
                confidence=0.9,
                cwe="CWE-200",
                cvss=cvss.INFO_DISCLOSURE,
                target_url=record.seed_url,
                location="coverage",
                method="GET",
                owasp="A01:2021 Broken Access Control",
                evidence={
                    "endpoints_sampled": len(sample),
                    "required_authentication": len(protected),
                    "reachable_unauthenticated": public,
                    "protected_sample": protected[:10],
                    "note": "These endpoints returned an auth challenge to an "
                    "unauthenticated client, so they are only covered because credentials "
                    "were provided. An unauthenticated scan would report nothing here.",
                },
                remediation=(
                    "This is a coverage note, not a vulnerability: it quantifies why "
                    "authenticated scanning matters. Ensure every engagement that has "
                    "credentials runs authenticated to avoid blind spots."
                ),
            )
        ]

    @staticmethod
    async def _verify_auth_headers(engine: GuardedHttpEngine, seed_url: str) -> str | None:
        """Check static auth actually gets us in. Returns None on success, else why not.

        Only 401/403 count as rejection: a 404 seed is a wrong URL, not a bad token,
        and a network error is reported by the crawl itself with a better message.
        """
        try:
            resp = await engine.get(seed_url)
        except Exception as exc:  # noqa: BLE001 — reachability is the crawl's story
            return f"could not reach {seed_url}: {type(exc).__name__}: {exc}"
        if resp.status_code in (401, 402, 403):
            return (
                f"target returned {resp.status_code} for {seed_url} — the token or API "
                "key was rejected. Check it has not expired, and that the header name "
                "matches what the app expects."
            )
        return None

    async def run_scan(self, record: ScanRecord) -> None:
        record.status = "running"
        record.started_at = _utcnow()
        self.repo.update_scan(record.id, status="running", started_at=record.started_at)
        self.audit.record("scan.started", target=record.target, scan_id=record.id,
                           seed_url=record.seed_url, allow_destructive=record.allow_destructive)
        try:
            # Classify the target's TLS cert up front (reported as a finding, never
            # fatal — the scan proceeds even against a self-signed/expired cert).
            tls_finding = await self._tls_finding(record.seed_url)
            # Why the crawl ended early, if it did — folded into the scan's stop
            # reason below so a truncated crawl reports as partial, not clean.
            crawl_stop: dict[str, str | None] = {"reason": None}
            async with GuardedHttpEngine(self.scope, headers=record.auth_headers or None) as engine:
                authenticated = None
                oauth_auth: OAuth2Authenticator | None = None
                if record.oauth is not None:
                    # OAuth2 machine-to-machine: exchange credentials for a bearer
                    # token at the identity provider (scope-gated like every request)
                    # and install it on the engine. Keep the authenticator to refresh
                    # the token when it expires mid-scan.
                    self._set_phase(record, "authenticating")
                    oauth_auth = OAuth2Authenticator(record.oauth)
                    auth = await oauth_auth.authenticate(engine)
                    authenticated = auth.success
                    if not auth.success:
                        record.status = "failed"
                        record.error = f"authentication_failed: {auth.detail}"
                        return
                elif record.login is not None:
                    self._set_phase(record, "authenticating")
                    auth = await FormLoginAuthenticator(record.login).authenticate(engine)
                    authenticated = auth.success
                    if not auth.success:
                        record.status = "failed"
                        record.error = f"authentication_failed: {auth.detail}"
                        return
                elif record.auth_headers:
                    # Static-token auth has no login step to fail, so without this a
                    # junk or expired token scans happily, gets 401/403 everywhere and
                    # still reports COMPLETED — a clean-looking result that only means
                    # "we were turned away at the door". Fail loudly instead.
                    self._set_phase(record, "authenticating")
                    detail = await self._verify_auth_headers(engine, record.seed_url)
                    authenticated = detail is None
                    if detail is not None:
                        record.status = "failed"
                        record.error = f"authentication_failed: {detail}"
                        return

                if record.imported_inputs is not None:
                    # API scan: inputs come from the spec, not the spider.
                    self._set_phase(record, "importing")
                    scan_inputs = record.imported_inputs
                    scan_endpoints = record.imported_endpoints or []
                    pages_seen, skipped = len(scan_endpoints), 0
                else:
                    self._set_phase(
                        record, "crawling", phase_done=0, phase_total=record.max_pages
                    )
                    crawl_config = CrawlConfig(
                        max_depth=record.max_depth, max_pages=record.max_pages
                    )
                    # The crawl predates the governed prober, so it needs its own
                    # deadline and cancel wiring — without them a slow target can
                    # crawl past the whole scan budget, and the dashboard's Cancel
                    # button does nothing until the crawl happens to finish.
                    crawl_cancelled = self._make_cancel_check(record.id)
                    crawl_deadline = (
                        asyncio.get_event_loop().time() + crawl_timeout_seconds()
                    )

                    def crawl_should_stop() -> bool:
                        if crawl_cancelled():
                            crawl_stop["reason"] = "cancelled by user"
                            return True
                        if asyncio.get_event_loop().time() >= crawl_deadline:
                            crawl_stop["reason"] = "crawl time limit reached"
                            return True
                        return False

                    on_page = self._phase_reporter(record, "crawling")
                    if record.dynamic:
                        # Hand the browser the same session the engine holds, or it
                        # crawls a logged-in app as a stranger and gets one page.
                        crawl = await DynamicCrawler(
                            self.scope,
                            crawl_config,
                            headers=record.auth_headers or None,
                            cookies=playwright_cookies(engine.cookies.jar, record.seed_url),
                            local_storage=storage_seed_from_headers(record.auth_headers),
                        ).crawl(
                            record.seed_url,
                            on_page=on_page,
                            should_stop=crawl_should_stop,
                        )
                    else:
                        crawl = await Crawler(engine, crawl_config).crawl(
                            record.seed_url,
                            on_page=on_page,
                            should_stop=crawl_should_stop,
                        )
                    scan_inputs = crawl.inputs
                    scan_endpoints = crawl.urls_visited
                    pages_seen, skipped = crawl.pages_crawled, crawl.skipped_out_of_scope
                    record.discovered_websockets = list(getattr(crawl, "websockets", []))
                record.inputs = scan_inputs

                testing_extra = {
                    "pages_crawled": pages_seen,
                    "injectable_inputs": len(scan_inputs),
                }
                # phase_total is filled in by the engine's first progress tick,
                # which knows how many checks are actually registered for this
                # profile; the engine isn't built until further down.
                self._set_phase(record, "testing", phase_done=0, **testing_extra)
                # The crawl may have aged out or dropped the session; re-authenticate
                # so the active pass tests behind the login wall, not the login page.
                if record.login is not None:
                    reauth = await FormLoginAuthenticator(record.login).authenticate(engine)
                    authenticated = reauth.success

                # Keep the session alive across the active pass. Form-login and OAuth2
                # scans can re-authenticate and retry when a probe comes back logged
                # out (a bounce to the login page, or a 401 from an expired token); a
                # static-token scan cannot refresh its credential, so the keeper runs
                # in detect-and-warn mode there — either way a lost session becomes a
                # coverage warning instead of a silently-empty result.
                prober: Prober = Executor(engine)
                session_keeper: SessionKeeper | None = None
                if record.oauth is not None and oauth_auth is not None:
                    session_keeper = SessionKeeper(prober, engine, oauth_auth)
                elif record.login is not None:
                    session_keeper = SessionKeeper(
                        prober, engine, FormLoginReauthenticator(record.login)
                    )
                elif record.auth_headers is not None:
                    session_keeper = SessionKeeper(prober, engine, reauthenticator=None)
                if session_keeper is not None:
                    prober = session_keeper

                # Governance: a scan can't run forever. Wrap the prober so a time
                # limit, request budget, or a user cancel stops it cleanly (partial
                # findings preserved).
                timeout_s = scan_timeout_seconds()
                budget = int(os.environ.get("DAST_SCAN_REQUEST_BUDGET", "25000"))
                governed = GovernedProber(
                    prober,
                    deadline=asyncio.get_event_loop().time() + timeout_s,
                    max_requests=budget,
                    is_cancelled=self._make_cancel_check(record.id),
                )

                async with AsyncExitStack() as extra:
                    idor_secondary = await self._secondary_identity(record, extra)
                    dom_renderer = await self._dom_renderer(record, extra)
                    engine_det = (
                        build_default_engine(
                            oast=self.oast,
                            idor_secondary=idor_secondary,
                            dom_renderer=dom_renderer,
                            allow_destructive=record.allow_destructive,
                            profile=record.profile,
                        )
                        if record.active
                        else LocalDetectionEngine(
                            active_checks=[], passive_checks=_passive_only()
                        )
                    )
                    try:
                        # Hard wall-clock backstop in case a single request hangs
                        # longer than the cooperative check can catch.
                        findings = await asyncio.wait_for(
                            engine_det.run(
                                governed, scan_inputs, scan_endpoints,
                                on_progress=self._phase_reporter(
                                    record, "testing", **testing_extra
                                ),
                            ),
                            timeout=timeout_s + 120,
                        )
                    except TimeoutError:
                        findings = []
                        governed.stopped_reason = "time limit reached (hard stop)"
                if tls_finding is not None:
                    findings = [tls_finding, *findings]
                fixation_finding = await self._session_fixation_finding(record)
                if fixation_finding is not None:
                    findings = [fixation_finding, *findings]
                logout_finding = await self._logout_invalidation_finding(record)
                if logout_finding is not None:
                    findings = [logout_finding, *findings]
                findings = [*await self._tls_config_findings(record.seed_url), *findings]
                findings = [*await self._smuggling_findings(record), *findings]
                findings = [*await self._email_security_findings(record), *findings]
                findings = [*await self._cloud_storage_findings(record), *findings]
                findings = [*await self._websocket_findings(record), *findings]
                findings = [
                    *await self._auth_coverage_finding(record, scan_endpoints),
                    *findings,
                ]
                record.findings = findings
                # If the authenticated session was lost mid-pass and could not be
                # restored, everything probed after that point tested a logged-out
                # app. Record it so the report warns instead of reading as clean.
                if session_keeper is not None and session_keeper.session_lost:
                    record.session_lost = True

            # A crawl that hit its deadline or was cancelled truncates the scan just
            # as a probing limit does, so it must surface the same way — otherwise a
            # half-crawled target reports as a clean, complete scan.
            stop_reason = governed.stopped_reason or crawl_stop["reason"]
            unreachable = (
                pages_seen == 0 and record.imported_inputs is None and stop_reason is None
            )
            record.result = {
                "authenticated": authenticated,
                "pages_crawled": pages_seen,
                "injectable_inputs": len(scan_inputs),
                "skipped_out_of_scope": skipped,
                "requests_sent": governed.requests_sent,
                "stop_reason": stop_reason,
                "note": (
                    "Target appears unreachable — 0 pages were crawled. Check the URL is "
                    "reachable from the scanner (inside Docker, localhost is the container; "
                    "use your host's address)." if unreachable else None
                ),
                "coverage_warnings": self.coverage_warnings(record),
                "findings": len(findings),
                "findings_by_severity": _severity_counts(findings),
            }
            if stop_reason is None:
                record.status = "completed"
            elif "cancel" in stop_reason:
                record.status = "cancelled"
            else:
                record.status = "stopped"
            self.repo.save_inputs(record.id, record.inputs)
            self.repo.save_findings(record.id, record.findings)
        except ScopeError as exc:
            record.status = "refused"
            record.error = f"{type(exc).__name__}: {exc.reason}"
        except Exception as exc:  # network/parse/other — recorded, not raised
            record.status = "failed"
            record.error = f"{type(exc).__name__}: {exc}"
        except BaseException as exc:  # noqa: BLE001 — see below; re-raised immediately
            # A queue-level kill (arq's job_timeout, a worker shutdown, a container
            # restart) cancels this task, and CancelledError is a BaseException — so
            # without this clause it slips past `except Exception`, the finally block
            # writes back the *untouched* status="running", and the scan is wedged as
            # running forever. The UI never sees a terminal status, so it polls with
            # the spinner up and the progress bar frozen at whatever phase it died
            # in. Land on a terminal status instead, then re-raise so the
            # cancellation still unwinds the task as asyncio requires.
            record.status = "stopped"
            record.error = f"interrupted: {type(exc).__name__}"
            record.result = {
                **(record.result or {}),
                "stop_reason": (
                    "the scan was interrupted before it finished (worker timeout, "
                    "restart or shutdown)"
                ),
            }
            raise
        finally:
            record.finished_at = _utcnow()
            self.repo.update_scan(
                record.id,
                status=record.status,
                finished_at=record.finished_at,
                result=record.result,
                error=record.error,
            )
            self.audit.record(
                "scan.finished",
                target=record.target,
                scan_id=record.id,
                status=record.status,
                error=record.error,
            )
            await self._notify_complete(record)

    async def _notify_complete(self, record: ScanRecord) -> None:
        """Best-effort scan-completion notification. Never affects scan outcome."""
        if not self.notifier.enabled:
            return
        try:
            scan = self.repo.get_scan(record.id) or {
                "id": record.id, "target": record.target, "seed_url": record.seed_url,
                "status": record.status, "finished_at": record.finished_at,
            }
            report = await self.notifier.notify_scan_complete(scan, record.findings)
            if report.get("errors"):
                self.audit.record(
                    "notify.errors", scan_id=record.id, errors=report["errors"]
                )
        except Exception:  # noqa: BLE001 — notification must never break a scan
            pass
