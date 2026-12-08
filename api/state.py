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
import time
import uuid
from collections.abc import Awaitable, Callable, Iterable
from contextlib import AsyncExitStack
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urljoin, urlsplit

from detection import Finding, cvss, reverify
from detection.aggregation import find_fingerprint, normalize
from detection.api_coverage import API_COVERAGE_LABELS, ApiCoverage
from detection.api_coverage import measure as measure_api_coverage
from detection.attack import LOCATIONS as _LOCATIONS
from detection.attack import SCAN_ATTACK, SCAN_UNCHANGED, Unchanged
from detection.attribution import attribute
from detection.catalog import ACTIVE as ACTIVE_STAGE
from detection.catalog import (
    NEEDS_BROWSER,
    NEEDS_DESTRUCTIVE,
    NEEDS_OAST,
    post_scan_step,
)
from detection.checks._browser import SCAN_BROWSER_CONCURRENCY, browser_concurrency
from detection.checks.dependencies import observed_components
from detection.engine import Severity
from detection.identities import SECOND_IDENTITY, Identity
from detection.intel import load_feed_from_repository, set_feed_provider
from detection.intel.advisories import default_lookup as default_advisory_lookup
from detection.intel.feed import default_feed
from detection.intel.update import _load_seed_records
from detection.login_required import mark_login_required, needs_login
from detection.orchestrator import LocalDetectionEngine, build_default_engine
from detection.provenance import gate_by_evidence
from detection.responder import CATCH_ALL_PROBE_PATH, is_application, same_page
from detection.retry import (
    UNANSWERED_GIVE_UP_AFTER,
    UNANSWERED_RESEND_TIMEOUT_S,
    RetryingProber,
    ThrottleStats,
)
from detection.signed_in import signed_in_view, views_differ
from detection.wire import SCAN_ACTIVE_CONCURRENCY, active_concurrency
from integrations import NotificationRule, Notifier, finding_to_dict
from oast import DbCollaborator
from recon.cloud_storage import probe_cloud_storage
from recon.dns_records import resolve_cname_chain
from recon.email_security import probe_email_security
from reports import ScanDiff, compute_diff
from reports.comparability import Retest, comparability
from reports.completeness import scan_completeness
from scanner.crawler import CrawlConfig, Crawler, DynamicCrawler, library_cdns
from scanner.crawler.dom_probe import PlaywrightDomRenderer
from scanner.crawler.dom_probe import available as dom_available
from scanner.crawler.dynamic import (
    SessionSeed,
    playwright_cookies,
    storage_seed_from_headers,
)
from scanner.executor import Executor, FreshSessionProber
from scanner.governor import GovernedProber
from scanner.http_engine import (
    DynamicTokenAuthenticator,
    DynamicTokenConfig,
    FormLoginAuthenticator,
    FormLoginConfig,
    FormLoginReauthenticator,
    GuardedHttpEngine,
    OAuth2Authenticator,
    OAuth2Config,
    SessionKeeper,
    jar_domain,
)
from scanner.http_engine.auth import DigestAuthenticator, DigestLoginConfig
from scanner.importers import (
    DefinitionError,
    ImportResult,
    Operation,
    fetch_definition,
    parse_definition,
    resolved_format,
    select_operations,
    summarize,
)
from scanner.importers.discover import (
    candidate_urls,
    discover_definition,
    in_scope,
    read_only,
)
from scanner.inputs import (
    InjectableInput,
    InputLocation,
    canonical_endpoint,
    canonical_url,
    framework_cache_buster,
    sets_password,
)
from scanner.personas import Persona, scan_personas
from scanner.scope import (
    AuditLog,
    Authorization,
    ScanScope,
    ScopeConfig,
    ScopeError,
    ScopeManager,
    ScopeRule,
    host_of,
    scan_origins,
)
from scanner.scope.blocked import how_to_allow, note_linked_origin
from scanner.scope.egress import pinned_address
from scanner.session_cookie import is_session_cookie
from scanner.session_ending import ends_session, input_ends_session
from scanner.smuggling import probe_smuggling
from scanner.storage_refs import bucket_refs
from scanner.tls_probe import probe_tls
from scanner.tls_probe import weaknesses as tls_weaknesses
from scanner.transport import HttpTransaction, Prober, ProbeRequest, ScanStopped
from scanner.websocket import (
    dev_server_socket,
    http_twin,
    probe_origin_validation,
    unencrypted_ws,
    ws_endpoint,
)
from scheduling import Schedule, ScheduleSpec
from scheduling.window import ScanWindow
from storage import Database, Repository

from . import library_cdn_setting, related_hosts
from . import policies as scan_policies
from .auth_identity import IdentityMixin

# Legacy home of dynamic / allow_destructive / profile: the scan's ``result`` JSON
# under this key. The ``scans`` table now has columns for them and nothing writes
# this key any more; it is read only as a fallback for rows whose columns are null
# (a database from before the columns, reconciled by create_all).
SCAN_CONFIG_KEY = "scan_config"

# How often the scheduler loop may run the SLA sweep and tracker sync (seconds).
_MAINTENANCE_INTERVAL_S = 3600.0

# Hosts a remote target cannot reach: an OAST collaborator here is useless to it.
_LOCAL_OAST_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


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

    The scan's own time is the crawl budget (spent before the probing deadline
    starts) plus the probing budget plus the 120 s hard stop, then the post-scan
    steps' shared budget and 300 s for login, the TLS probe and report assembly.
    It used to be scan + 600:
    a scan that spent its whole crawl budget (scan/3) ran past it, and the queue
    cancelled the job (scan-reproducibility V9). The default now covers every part.
    """
    return _env_int(
        "DAST_JOB_TIMEOUT_SECONDS",
        scan_timeout_seconds() + crawl_timeout_seconds() + 120
        + post_pass_timeout_seconds() + 300,
    )


def session_refresh_seconds() -> int:
    """Log in again this often during a form or browser-login scan, before the
    session expires; 0 turns it off. 25 minutes renews a common 30- or 60-minute
    session in time."""
    return _env_int("DAST_SESSION_REFRESH_SECONDS", 1500)


def browser_checks_enabled() -> bool:
    """Whether an active scan runs the checks that need a browser (DOM XSS, client
    storage, postMessage): when Playwright is installed, unless
    ``DAST_BROWSER_CHECKS=0``. They add about a second per page they render."""
    return os.environ.get("DAST_BROWSER_CHECKS", "1").strip() != "0" and dom_available()


_REQUEST_BUDGET_DEFAULT = 25000
#: Held back before a scan window closes, for re-verification and the result.
_WINDOW_RESERVE_S = 120.0


def scan_limits() -> dict[str, int]:
    """This deployment's defaults and ceilings for a scan's speed settings
    (api/schemas.py ScanSpeedIn). The time limit cannot exceed the deployment's: the
    queue's job timeout is set once per worker from it (``job_timeout_seconds``), so
    a longer scan would be killed mid-pass. The request budget may go up to
    ``DAST_SCAN_REQUEST_BUDGET_MAX`` (default ten times the default budget)."""
    from detection.wire import _MAX_ACTIVE_CONCURRENCY

    budget = max(1, _env_int("DAST_SCAN_REQUEST_BUDGET", _REQUEST_BUDGET_DEFAULT))
    minutes = max(5, scan_timeout_seconds() // 60)
    return {
        "concurrency_default": active_concurrency(),
        "browser_concurrency_default": browser_concurrency(),
        "concurrency_max": _MAX_ACTIVE_CONCURRENCY,
        "time_limit_minutes_default": minutes,
        "time_limit_minutes_max": minutes,
        "request_budget_default": budget,
        "request_budget_max": max(budget, _env_int("DAST_SCAN_REQUEST_BUDGET_MAX",
                                                   budget * 10)),
    }


def speed_problems(speed: dict | None) -> list[str]:
    """Why ``speed`` exceeds this deployment's ceilings, one sentence each."""
    if not speed:
        return []
    limits = scan_limits()
    out: list[str] = []
    minutes = speed.get("time_limit_minutes")
    if minutes is not None and minutes > limits["time_limit_minutes_max"]:
        out.append(f"time_limit_minutes is at most {limits['time_limit_minutes_max']} on this "
                   "deployment (DAST_SCAN_TIMEOUT_SECONDS sets it)")
    budget = speed.get("request_budget")
    if budget is not None and budget > limits["request_budget_max"]:
        out.append(f"request_budget is at most {limits['request_budget_max']} on this "
                   "deployment (DAST_SCAN_REQUEST_BUDGET_MAX sets it)")
    return out


def time_limit_seconds(speed: dict | None) -> int:
    """A scan's probing time limit: its own, never above the deployment's."""
    ceiling = scan_timeout_seconds()
    minutes = (speed or {}).get("time_limit_minutes")
    return min(ceiling, int(minutes) * 60) if minutes else ceiling


def crawl_seconds(speed: dict | None) -> int:
    """The crawl's share: a third of a scan's own time limit, when it has one."""
    if (speed or {}).get("time_limit_minutes"):
        return min(crawl_timeout_seconds(), max(60, time_limit_seconds(speed) // 3))
    return crawl_timeout_seconds()


def request_budget(speed: dict | None) -> int:
    """A scan's request budget: its own (capped at today's maximum, which may have
    been lowered since a schedule saved it), else the deployment's default."""
    limits = scan_limits()
    own = (speed or {}).get("request_budget")
    return min(int(own), limits["request_budget_max"]) if own else limits[
        "request_budget_default"]


def post_pass_timeout_seconds() -> int:
    """Wall-clock budget shared by the post-scan steps (TLS configuration, smuggling,
    mail DNS, cloud storage, WebSocket, session fixation, logout, auth coverage).
    They ran unbounded after the probing deadline."""
    return _env_int("DAST_POST_PASS_TIMEOUT_SECONDS", 480)


class _PostPassBudget:
    """The post-scan steps' shared deadline (loop clock)."""

    def __init__(self, seconds: int) -> None:
        self._until = asyncio.get_running_loop().time() + max(0, seconds)

    def remaining(self) -> float:
        return self._until - asyncio.get_running_loop().time()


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


def scope_rule_str(rule: ScopeRule) -> str:
    """One scope rule as a report prints it."""
    schemes = "/".join(sorted(rule.schemes))
    ports = ",".join(str(p) for p in sorted(rule.effective_ports()))
    s = f"{schemes}://{rule.host} (ports: {ports})"
    if rule.exclude_paths:
        s += f" excluding {list(rule.exclude_paths)}"
    return s


def covers(pattern: str, host: str) -> bool:
    """Does a scope/authorization host pattern apply to this scan's host?"""
    if not pattern or not host:
        return False
    if pattern == host:
        return True
    return pattern.startswith("*.") and (host == pattern[2:] or host.endswith(pattern[1:]))


def _verdict_from(rows: list[dict]) -> dict:
    """The triage state of an issue that has no row of its own, read from the rows of
    the fingerprints it replaces (detection/aggregation.py). The same rule as the
    repository's carry-over when a scan is saved: a verdict all of them agree on
    applies; when they disagree the issue is "new", so nobody's verdict is stretched
    over something it was not given for. Its first sighting is the earliest one."""
    if not rows:
        return {}
    firsts = [r["first_seen"] for r in rows if r.get("first_seen") is not None]
    lasts = [r["last_seen"] for r in rows if r.get("last_seen") is not None]
    dates = {"first_seen": min(firsts) if firsts else None,
             "last_seen": max(lasts) if lasts else None}
    if len({r.get("status") for r in rows}) != 1:
        return {"status": "new", **dates}
    latest = max(rows, key=lambda r: r.get("updated_at") or datetime.min.replace(tzinfo=UTC))
    return {**latest, **dates}


def _notifier_from_env() -> Notifier:
    """The environment-configured notifier (``DAST_NOTIFY_WEBHOOK`` / ``_SLACK`` /
    ``_TEAMS``, ``DAST_NOTIFY_MIN_SEVERITY``, ``DAST_NOTIFY_EVENTS`` …)."""
    return Notifier.from_env()


def channel_rule_from_integration(row: dict) -> NotificationRule:
    """A notification rule from an ``integration_settings`` row of a channel kind.

    ``rules`` holds the routing (``events``, ``min_severity``, ``workspace_id``);
    ``config`` holds the channel config. Raises ValueError for an invalid one."""
    rules = dict(row.get("rules") or {})
    return NotificationRule.from_dict({
        "channel": row["kind"],
        "config": dict(row.get("config") or {}),
        "events": rules.get("events") or ["scan.completed"],
        "min_severity": rules.get("min_severity"),
        "workspace_id": rules.get("workspace_id"),
        "name": row.get("name") or f"integration:{row.get('id', '')}",
        "enabled": bool(row.get("enabled", True)),
    })


def public_scan_url(scan_id: str) -> str | None:
    """``DAST_PUBLIC_URL`` + ``/scans/{id}``, or None when it is not set."""
    base = (os.environ.get("DAST_PUBLIC_URL") or "").strip().rstrip("/")
    return f"{base}/scans/{scan_id}" if base else None


def url_host(url: str | None) -> str | None:
    return urlsplit(url).hostname if url else None

# A password field in a response marks a login page — used by the auth-coverage probe
# to tell "bounced to login" from "genuinely public".


def _carries_credentials(record: ScanRecord) -> bool:
    """The scan was configured to sign in or send credentials of some kind."""
    return bool(
        record.login
        or record.auth_headers
        or record.auth_query
        or record.auth_cookies
        or record.oauth
        or record.dynamic_token
        or record.digest
    )


#: What happened, and what to do about it, for each way the session keeper gives up.
_SESSION_LOST_BECAUSE = {
    "relogin_failed": (
        "The authenticated session ended during the scan and logging in again failed",
        "Check that the credentials and the login form still work, then re-run.",
    ),
    "refresh_failed": (
        "The authenticated session was due for its scheduled renewal and logging in "
        "again failed",
        "Check that the credentials and the login form still work, then re-run.",
    ),
    "signed_out_repeatedly": (
        "The scan was signed out again soon after each of several re-logins, so the "
        "scanner stopped logging in: something the scan requests keeps ending the "
        "session",
        "Look at the requests named below, exclude the one that signs out (scope "
        "exclusions), and re-run.",
    ),
    "login_limit": (
        "The scanner reached its limit of logins for one scan",
        "Look at the requests named below for what keeps signing the scan out, "
        "exclude it, and re-run.",
    ),
    "cannot_renew": (
        "The scan's credential (a token, cookie or saved session) stopped working "
        "during the scan, and the scanner cannot renew it",
        "Re-run with a fresh credential, or use a form login (or API token → Dynamic) "
        "the scanner can renew.",
    ),
}


def drop_session_ending(
    inputs: list[InjectableInput], endpoints: list[str]
) -> tuple[list[InjectableInput], list[str], list[str]]:
    """The active pass's inputs and endpoints without sign-out URLs, and the
    ``"METHOD /path"`` of each input left out.

    Whatever found it — a form, an endpoint mined from a script, an API definition —
    one baseline probe of a sign-out URL ends the session the scan is testing with
    (scanner.session_ending); on a Laravel app that probe was Laravel's
    ``POST /logout`` with the page's real ``_token``."""
    skipped = list(dict.fromkeys(
        f"{i.method} {urlsplit(i.url).path or '/'}" for i in inputs if input_ends_session(i)))
    return ([i for i in inputs if not input_ends_session(i)],
            [u for u in endpoints if not ends_session(u)],
            skipped)


def _token_seconds_left(token: str) -> int | None:
    """Seconds until a bearer JWT's exp, or None when it is not a JWT with one."""
    import base64
    import json as _json
    import time as _time

    raw = token.split(" ", 1)[-1]
    parts = raw.split(".")
    if len(parts) != 3:
        return None
    try:
        claims = _json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        left = int(claims["exp"]) - int(_time.time())
    except Exception:  # noqa: BLE001 — not a readable JWT
        return None
    return left if left > 0 else None


def _session_lost_warning(record: ScanRecord) -> str:
    """The coverage warning for a lost session, saying which way it was lost (a scan
    whose every re-login worked was told "re-authentication failed") and where the
    sign-outs were noticed."""
    what, advice = _SESSION_LOST_BECAUSE.get(
        record.session_lost_reason or "",
        ("The authenticated session was lost during the scan and could not be restored",
         "Re-run with valid, longer-lived credentials, or a form login the scanner "
         "can renew."),
    )
    text = (f"{what}. Requests sent after that point tested the application signed "
            "out, so findings behind authentication are incomplete.")
    if record.session_sign_outs:
        seen = "; ".join(
            f"{s['noticed_on']} answered {s['answer']}"
            + (f" (the request before it: {s['after']})" if s.get("after") else "")
            for s in record.session_sign_outs
        )
        text += f" Sign-outs were noticed on: {seen}."
    return f"{text} {advice}"


TRIAGE_STATUSES =("new", "confirmed", "false_positive", "accepted_risk", "fixed")

# Residual test categories that still need human judgement after the automated checks
# have run. The automatable slices ARE covered (OTP brute-force → otp-no-rate-limit;
# negative/zero price/qty → business-logic-numeric-tampering; a recorded single-use code
# redeemed twice → business-logic-single-use-reuse; live deser sink →
# insecure-deserialization-active); what remains below is genuinely manual. Declared on
# every scan so the report never implies full coverage of these. Consistent with the
# honest compliance vocabulary (gap / no_issues_observed, never "compliant").
_MANUAL_ONLY_COVERAGE = (
    "MFA bypass beyond brute-forceable OTP (tested only with destructive checks on) — "
    "e.g. skipping the "
    "second-factor step, or backup-code/recovery-flow abuse — needs a manual tester "
    "driving the app's specific 2FA flow.",
    "Business-logic flaws beyond numeric money/quantity tampering and sequential reuse "
    "of a recorded single-use code (which ARE tested, with destructive checks on) — e.g. "
    "multi-step workflow bypass, coupon stacking, or concurrent (race-condition) "
    "redemption — depend on the app's intended rules and require a human tester who "
    "understands them.",
    "Insecure-deserialization gadget exploitation and JWT algorithm-confusion replay "
    "go only as far as confirming the sink/exposure; turning those into code execution "
    "needs a manual tester with the app's real tokens and dependency set.",
    "Vertical privilege escalation is tested with a privileged-path heuristic against a "
    "second (low-privilege) identity; confirming which functions are genuinely "
    "restricted to a higher role needs a human who knows the app's privilege model.",
)


def _manual_only_scope() -> tuple[frozenset[str], ...]:
    """The catalog checks each ``_MANUAL_ONLY_COVERAGE`` entry is the manual half of,
    in the same order: a scan whose policy includes none of them was never meant to
    test that category, so the reminder would only be noise."""
    from detection.catalog import entries

    every = entries()
    return (
        frozenset(e.id for e in every if e.owasp_category == "A07"),
        frozenset(e.id for e in every if e.owasp_category == "A04"),
        frozenset(e.id for e in every if {"CWE-502", "CWE-347"} & set(e.cwes)),
        frozenset({"vertical-privilege-escalation"}),
    )


def _passive_only() -> list:
    from detection.checks import SecurityHeadersCheck

    return [SecurityHeadersCheck()]


def _id_paths(urls: list[str]) -> list[str]:
    """The page paths with an identifier in them, as templates ("/posts/{id}"), first
    seen first: the object pages the IDOR check asks other accounts for."""
    from scanner.inputs import ID_SEGMENT

    out: dict[str, None] = {}
    for url in urls:
        parts = urlsplit(str(url)).path.split("/")
        if any(ID_SEGMENT.match(p) for p in parts if p):
            out["/".join("{id}" if p and ID_SEGMENT.match(p) else p for p in parts)] = None
    return list(out)


def _as_tx(resp: Any, url: str) -> HttpTransaction:
    """An engine response as a transaction the shared response judgements read. The
    request headers are left out: they carry the session cookie."""
    try:
        elapsed_ms = resp.elapsed.total_seconds() * 1000
    except Exception:  # noqa: BLE001 — a stubbed response has no timing
        elapsed_ms = 0.0
    return HttpTransaction("GET", url, resp.status_code, dict(resp.headers), resp.text,
                           elapsed_ms)


#: The estimate waits for this share of the work and this much time: the first units
#: (passive pages, cheap site checks) say little about how long the rest will take.
_ESTIMATE_MIN_SHARE = 0.05
_ESTIMATE_MIN_SECONDS = 30.0


def _estimate(record: ScanRecord, done: int, total: int, elapsed: float) -> dict[str, Any]:
    """Time left in a phase, for the progress display: extrapolated from the units
    done so far, and never past the scan's own deadline, which is exact. Before
    there is enough to extrapolate from, only the deadline is given."""
    out: dict[str, Any] = {}
    deadline = record.deadline_at
    if deadline is not None:
        out["deadline_at"] = deadline.isoformat()
    if total <= 0 or done <= 0 or done >= total:
        return out
    if done / total < _ESTIMATE_MIN_SHARE or elapsed < _ESTIMATE_MIN_SECONDS:
        return out
    left = elapsed / done * (total - done)
    if deadline is not None:
        left = min(left, max(0.0, (deadline - _utcnow()).total_seconds()))
    out["eta_seconds"] = round(left)
    return out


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
class SignIn:
    """How signing in went (``AppState._sign_in``). ``authenticated`` is None when the
    scan carries no credentials at all."""

    authenticated: bool | None
    detail: str | None
    oauth: Any = None
    dynamic: Any = None
    digest: Any = None

    @property
    def failed(self) -> bool:
        return self.authenticated is False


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
    # The scan policy's id (api/policies.py): "deep" (full catalog, default),
    # "light" (recon + config + passive disclosure only), another built-in, or a
    # custom policy. The field keeps its old name so every stored scan stays valid.
    profile: str = "deep"
    #: The policy ``profile`` named, resolved when the scan starts (runtime only).
    policy: scan_policies.Policy | None = None
    #: Speed and limit settings this scan was started with (ScanSpeedIn fields that
    #: were set: concurrency, browser_concurrency, time_limit_minutes, request_budget).
    speed: dict | None = None
    #: When the probing deadline falls (runtime only): the progress estimate's bound.
    deadline_at: datetime | None = None
    #: A retest: the scan whose open findings this one re-runs (``_retest_plan``).
    retest_of: str | None = None
    #: What the retest set out to do, for its result (runtime only).
    retest_summary: dict | None = None
    #: Inputs the active pass left out, by reason (runtime only; the engine's counts).
    inputs_left_out: dict[str, int] = field(default_factory=dict)
    #: When the target may be scanned (scheduling/window.py ScanWindow fields + the
    #: ``continue_next`` flag), or None for any time.
    window: dict | None = None
    #: A continuation: the stopped scan whose untested work this one carries on.
    continues: str | None = None
    #: A changed-pages-only scan: the scan whose pages it compares with
    #: (``_incremental_plan``); its page signatures, and what the comparison found.
    incremental_of: str | None = None
    incremental_baseline: dict[str, str] | None = None
    incremental_summary: dict | None = None
    #: Runtime only: the inputs the compared scan found but never attacked (attacked
    #: now even on an unchanged page), or why it cannot say (then no page is unchanged).
    incremental_unattacked: frozenset[tuple[str, str, str]] = frozenset()
    incremental_untrusted: str = ""
    #: Runtime only: when the window this run started in closes (it bounds the
    #: deadline), whether the run was cut by it, and what a continuation set out to do.
    window_closes_at: datetime | None = None
    window_cut: bool = False
    continue_summary: dict | None = None
    auth_headers: dict[str, str] | None = None  # static auth (bearer / API key / Basic)
    # The same fixed credential carried elsewhere: an API key in the URL
    # (``?api_key=…``) or in a cookie, which is how a fair number of APIs do it.
    auth_query: dict[str, str] | None = None
    auth_cookies: dict[str, str] | None = None
    login: FormLoginConfig | None = None
    secondary_login: FormLoginConfig | None = None
    # Other accounts the access-control checks compare with this one (scanner/personas.py).
    personas: list[Persona] | None = None
    # How each of them signed in: [{"label", "level", "signed_in", "detail"}].
    identity_outcomes: list[dict] | None = None
    # What the access-control checks found to test with them (orchestrator
    # ``access_tested``): {"objects": n, "privileged_pages": n}.
    access_tested: dict | None = None
    oauth: OAuth2Config | None = None  # OAuth2 machine-to-machine auth (fetched token)
    # A token minted from a bespoke endpoint and refreshed on an interval — the
    # non-OAuth case, which is most real APIs.
    dynamic_token: DynamicTokenConfig | None = None
    digest: DigestLoginConfig | None = None  # HTTP Digest auth (challenge-response)
    imported_inputs: list[InjectableInput] | None = None
    imported_endpoints: list[str] | None = None
    # Operations the API definition declares, for checks that reason about the
    # contract rather than the traffic (which endpoints claim to require auth).
    # Runtime only: re-derived from the stored definition on every load.
    imported_operations: list[Operation] | None = None
    #: For a GraphQL definition: the flattened schema the depth check needs.
    graphql_schema: dict | None = None
    # Which of those endpoints the scan could actually reach and test. Runtime
    # during the scan; persisted into the result so the report can say what was
    # covered rather than leaving "no findings" to be read as "no problems".
    api_coverage: ApiCoverage | None = None
    #: SHA-256 of the definition document this run actually parsed. Compared with the
    #: previous run's to report that the API's contract changed — the drift that
    #: makes an old scan's "clean" untrue (OWASP API9, inventory management).
    definition_digest: str | None = None
    #: Operations gained/lost since the previous scan of this target, or None.
    api_drift: dict | None = None

    @property
    def definition_source_url(self) -> str:
        """The URL this scan's definition is fetched from, or "" when it was uploaded."""
        return str((self.api_definition or {}).get("source_url") or "").strip()
    # "web" (crawl) or "api" (the definition is the attack surface). Drives the
    # check profile and whether the crawler runs at all.
    site_type: str = "web"
    # Operations the operator ticked, as [{"method", "path"}]; empty = all of them.
    endpoint_filter: list[dict] | None = None
    status: str = "queued"
    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    result: dict[str, Any] | None = None
    #: The scope rules and authorizations in force when the scan started, recorded
    #: then. A report's "audit attestation" prints these, not whatever is on file when
    #: the report is rendered: a later re-grant overwrites the record, and printed
    #: live it could post-date the test (report-claims R32). None for a scan from
    #: before this was recorded.
    attestation: dict[str, Any] | None = None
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
    # API origins the app called and the scope gate refused (browser crawl).
    blocked_api_origins: list[str] = field(default_factory=list)
    # Other origins of the same site the pages linked to, not this scan's (runtime).
    linked_origins_skipped: list[str] = field(default_factory=list)
    # Same, for the operations a discovered API definition declares (runtime).
    declared_origins_skipped: list[str] = field(default_factory=list)
    # The app's own API calls the browser crawl saw (JSON, not pages), runtime only:
    # the browser checks skip them, since there is no page script to test there.
    api_calls: list[str] = field(default_factory=list)
    # Origins the pages redirected to and the scope gate refused (browser crawl).
    blocked_redirect_origins: list[str] = field(default_factory=list)
    #: Cloud buckets the crawled pages and scripts refer to (``provider:bucket``).
    storage_refs: list[str] = field(default_factory=list)
    # Seed-page signals from the crawl (runtime only): the target looked like a
    # client-rendered SPA fetched without a browser, and/or a WAF served its bot
    # challenge instead of the application. Both make a one-page crawl explainable.
    spa_suspected: bool = False
    waf_challenge: str | None = None
    links_found: int = 0
    pages_crawled: int = 0
    # Crawl fetches the rate limiter still refused after a retry (runtime only).
    pages_refused: int = 0
    # DNS names whose SPF/DMARC lookup failed, so that policy was not assessed.
    dns_unresolved: list[str] = field(default_factory=list)
    # host -> the IP address the scan's requests connected to (runtime only).
    pinned_addresses: dict[str, str] = field(default_factory=dict)
    # How often the session keeper renewed the login (runtime only).
    session_renewals: dict[str, int] = field(default_factory=dict)
    # Why the session was given up (SessionKeeper.lost_reason), the first sign-outs
    # (where noticed, the answer, the request before), and the endpoints that refused
    # even a freshly verified session. Runtime only; they word the coverage warning.
    session_lost_reason: str | None = None
    session_sign_outs: list[dict[str, str]] = field(default_factory=list)
    session_refusing_endpoints: dict[str, str] = field(default_factory=dict)
    # Inputs and endpoints left out of the active pass because requesting them would
    # sign the scan out (scanner.session_ending). Runtime only.
    session_ending_skipped: list[str] = field(default_factory=list)
    # Sign-out operations a discovered API definition declares. Its write operations
    # are held back from the scan, but the token-revocation check needs to call this
    # one on its own throwaway session. Runtime only.
    api_signouts: list[Operation] = field(default_factory=list)
    # Post-scan steps (TLS configuration, smuggling, mail DNS, …) that errored or ran
    # out of time, as "name: why" (runtime only). Each was not assessed.
    post_pass_errors: list[str] = field(default_factory=list)
    # Crawl pages that failed to load, and in-scope pages left queued when the page
    # budget ran out (runtime only).
    pages_failed: int = 0
    pages_left_unvisited: int = 0
    # HTTP-derived findings dropped because the seed was a WAF challenge page.
    withheld_findings: int = 0
    # Tenancy: who created the scan (caller id) and the workspace it belongs to.
    owner: str | None = None
    workspace_id: str | None = None
    # The registered asset this scan's host matched at creation, if any.
    asset_id: str | None = None
    # Per-scan request-rate ceiling, applied by the HTTP engine (None = default).
    rate_limit_rps: float | None = None
    # Regex path exclusions merged into the host's scope rule; persisted so a
    # re-run or a scheduled scan reapplies them.
    exclude_paths: list[str] | None = None
    # Origins beyond the seed's this scan may reach (an SPA's API on another port or
    # subdomain). With the seed and its auth endpoints these are the scan's whole
    # reach: ``run_scan`` holds it to them (ScanScope). Persisted, so a re-run or a
    # scheduled scan reaches the same API.
    additional_origins: list[str] | None = None
    # Rate-limit backoffs the engine recorded this run (runtime only).
    backoff_events: dict[str, int] = field(default_factory=dict)
    # Probes the CDN answered with its own origin-error page (runtime only).
    edge_error_events: dict[str, int] = field(default_factory=dict)
    # Probes a rate limiter refused: retried, recovered, and still lost per check
    # (``ThrottleStats.to_dict()``; runtime only).
    throttle_stats: dict = field(default_factory=dict)
    # The saved target this scan was started from, if any.
    saved_target_id: str | None = None
    # The API definition this scan imports: {"format", "content", "environment"?,
    # "filename"?}. Loaded for a run only (encrypted at rest, never listed).
    api_definition: dict | None = None
    # Non-secret summary of it (format, filename, endpoint/input counts), persisted.
    api_summary: dict | None = None
    # Set when a stored API definition could not be loaded for a run (a rotated
    # encryption key, a corrupt row): the scan fails rather than silently crawling.
    definition_error: str | None = None
    # Fingerprints a suppression rule triaged when this scan finished, mapped to the
    # rule's id (runtime only). New-finding alerts skip them: a known non-issue
    # recurring on a new page is exactly what the rule exists to keep quiet.
    auto_suppressed: dict[str, str] = field(default_factory=dict)
    # Technology stack signals the crawl collected (``DetectedTech.to_dict`` rows),
    # refined at the end of the scan and stored in the result as ``stack``.
    stack: list[dict] = field(default_factory=list)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


class _DigestReauthenticator:
    """Adapts :class:`DigestAuthenticator` to the SessionKeeper reauthenticator
    protocol: re-run the Digest handshake and re-install the (seed-line) credential.

    Digest is per-request — the ``response`` is bound to the nonce, method and URI —
    but the guarded engine exposes only ``set_default_header`` (no per-request header
    hook), so the installed ``Authorization`` is computed for a GET of the seed URL.
    That authenticates request lines the server accepts under nonce reuse (``qop=auth``);
    where a server binds strictly per-URI, this reauth restores the session on a
    logged-out signal rather than pre-signing every probe. See the wiring note in
    ``run_scan`` and docs/TECHNICAL_DOCUMENTATION.md §6.
    """

    def __init__(self, authenticator: DigestAuthenticator, seed_url: str) -> None:
        self._auth = authenticator
        self._seed_url = seed_url

    async def reauthenticate(self, engine: GuardedHttpEngine) -> bool:
        result = await self._auth.authenticate(engine)
        if result.success:
            header = self._auth.authorization_for("GET", self._seed_url)
            if header:
                engine.set_default_header("Authorization", header)
        return result.success


#: The scope of the scan running in this task, if any. Set by ``run_scan`` for its
#: own task tree (asyncio copies the context into every task it creates), so a
#: scan's crawler, engines, browser and checks all see ``AppState.scope`` narrowed to
#: that scan's origins while API handlers and other scans see their own.
_SCAN_SCOPE: ContextVar[ScanScope | None] = ContextVar("dast_scan_scope", default=None)


class AppState(IdentityMixin):
    @property
    def scope(self) -> ScopeManager:
        """The scope gate. Inside a running scan, that scan's :class:`ScanScope`."""
        return _SCAN_SCOPE.get() or self._global_scope

    @scope.setter
    def scope(self, manager: ScopeManager) -> None:
        self._global_scope = manager

    async def _follow_own_redirect(self, record: ScanRecord) -> None:
        """When the target redirects to its own address, follow it into this scan:
        ``http://`` to ``https://`` on the same host, and the bare domain to its
        ``www.`` twin (or back), up to three hops (``http://site`` → ``https://site``
        → ``https://www.site``).

        These are one site behind one owner, and moving between them is routine: a
        client site that switched to a 301 to ``www.`` overnight left every rescan at
        0 pages, and a subdomain scanned from ``http://`` stopped at its own upgrade to
        ``https://``, each asking the operator to add the address by hand. Only those
        hops are followed, and never a downgrade to ``http``; anything else — another
        subdomain, another domain — still needs its own authorization. A twin is
        authorized in the target's name and audited, so the scan's attestation names
        it. Not done when ownership verification is required
        (DAST_REQUIRE_TARGET_VERIFICATION): the twin then needs its own proof. Never
        fails a scan."""
        from recon.psl import registrable_domain
        from scanner.scope.blocked import origin_of
        from scanner.scope.egress import egress_refusal

        from . import origins as origins_scope

        try:
            if os.environ.get("DAST_REQUIRE_TARGET_VERIFICATION", "").strip().lower() in {
                    "1", "true", "yes", "on"}:
                return
            seed = urlsplit(record.seed_url)
            host = (seed.hostname or "").lower()
            if not host:
                return
            apex = registrable_domain(host)
            twin = None
            if apex and host in {apex, f"www.{apex}"}:
                twin = apex if host != apex else f"www.{apex}"
            own_hosts = {host} | ({twin} if twin else set())
            known = {origin_of(o) for o in self.scan_origins(record)}
            granted = next((a for a in self.scope.authorizations() if a.target == host), None)
            authorized_by = granted.authorized_by if granted else "unknown"

            def admit(origin: str) -> bool:
                """Bring one followed origin into this scan; False when policy refuses."""
                target = (host_of(origin) or "").lower()
                if egress_refusal(target) or origins_scope.restriction(self.scope.config, origin):
                    return False
                config = origins_scope.with_origin(self.scope.config, origin)
                if config is not self.scope.config:
                    self.set_scope_config(config)
                if record.exclude_paths:
                    self.apply_exclusions(origin, list(record.exclude_paths))
                if not self.scope.is_authorized(target):
                    self.authorize(
                        target, authorized_by=authorized_by, method="www-alias",
                        note=(f"the site's own address: {origin_of(record.seed_url)} "
                              "redirects to it"),
                    )
                record.additional_origins = [*(record.additional_origins or []), origin]
                known.add(origin)
                self.audit.record(
                    "scope.own_redirect_followed", target=target, origin=origin,
                    scan_id=record.id, of=origin_of(record.seed_url),
                    authorized_by=authorized_by,
                )
                return True

            added = False
            url, scheme = record.seed_url, seed.scheme
            async with self._engine_for(record, headers=record.auth_headers or None) as engine:
                for _hop in range(3):
                    response = await engine.get(url)
                    if not 300 <= response.status_code < 400:
                        break
                    location = urljoin(url, response.headers.get("location", ""))
                    parts = urlsplit(location)
                    if ((parts.hostname or "").lower() not in own_hosts
                            or parts.scheme not in {scheme, "https"}):
                        break  # elsewhere, or a downgrade: not ours to follow
                    origin = origin_of(location)
                    if origin not in known:
                        # In scope before the next hop is requested: the scan's own
                        # gate refuses an address that is not.
                        if not admit(origin):
                            break
                        added = True
                    url, scheme = location, parts.scheme
            if added:
                self.repo.update_scan(record.id, additional_origins=record.additional_origins)
        except Exception as exc:  # noqa: BLE001 — the scan reports the redirect as before
            self.audit.record("scope.own_redirect_failed", scan_id=record.id,
                              error=f"{type(exc).__name__}: {exc}")

    async def _related_hosts(self, record: ScanRecord, lookup: asyncio.Task) -> dict:
        """The related-hosts listing for ``record``'s result: the lookup started with
        the scan, joined with the same-site origins its pages linked to."""
        try:
            looked_up = await lookup
        except BaseException as exc:  # noqa: BLE001 — a listing never fails a scan
            if isinstance(exc, asyncio.CancelledError) and not lookup.cancelled():
                raise  # the scan itself is being cancelled
            looked_up = {"root": related_hosts.lookup_root(record.seed_url),
                         "status": f"failed: {type(exc).__name__}", "hosts": []}
        return related_hosts.assemble(
            self._scan_hosts(record), record.linked_origins_skipped, looked_up)

    def _scan_hosts(self, record: ScanRecord) -> list[str]:
        """The hosts this scan may reach: what its audit attestation covers."""
        hosts = [record.target or host_of(record.seed_url) or ""]
        for origin in self.scan_origins(record):
            host = host_of(origin) or ""
            if host and host not in hosts:
                hosts.append(host)
        return hosts

    @staticmethod
    def scan_origins(record: ScanRecord) -> list[str]:
        """The origins ``record`` may reach: its seed and additional origins, the
        addresses its own authentication uses, and what the operator imported."""
        auth: list[str | None] = []
        persona_logins = [p.login for p in record.personas or []]
        for login in (record.login, record.secondary_login, *persona_logins):
            if login is not None:
                auth += [login.login_url, login.verify_url]
        if record.digest is not None:
            auth.append(record.digest.login_url)
        if record.oauth is not None:
            auth.append(record.oauth.token_url)
        if record.dynamic_token is not None:
            auth.append(record.dynamic_token.token_url)
        imported: list[str | None] = [
            *(record.imported_endpoints or []),
            *(i.url for i in record.imported_inputs or []),
            *(o.url for o in record.imported_operations or []),
            (record.api_definition or {}).get("source_url"),
            (record.api_summary or {}).get("source_url"),
        ]
        return scan_origins(record.seed_url, record.additional_origins, auth, imported)

    def __init__(
        self,
        audit_path: str | None = None,
        db_url: str | None = None,
        oast_base_url: str = "http://localhost:27311/oast",
        auth_enabled: bool | None = None,
    ) -> None:
        self.audit = AuditLog(audit_path)
        self.repo = Repository(Database(db_url or "sqlite://"))
        # Shared (DB-backed) so OOB callbacks are visible across API/worker processes.
        self.oast_base_url = oast_base_url
        self.oast = DbCollaborator(oast_base_url, self.repo)
        # Control-plane auth is on unless explicitly disabled (DAST_AUTH_DISABLED=1).
        # Only a truthy value disables it: compose passes the variable through from
        # .env, so an unset/empty value must keep auth ON.
        self.auth_enabled = (
            not _env_flag("DAST_AUTH_DISABLED") if auth_enabled is None else auth_enabled
        )
        self.scans: dict[str, ScanRecord] = {}
        self.scope = self._hydrate_scope()
        self._hydrate_scans()
        self._tasks: set[asyncio.Task[None]] = set()
        # Set by the API lifespan when DAST_REDIS_URL is configured; when present,
        # scans are enqueued to a real worker instead of an in-process task.
        self.queue_pool = None
        # Env rules + enabled channel integrations; rebuilt when the integrations
        # change (see current_notifier) so a worker picks up API-side edits too.
        self._notifier_signature: tuple | None = None
        self.notifier = self.rebuild_notifier()
        # SIEM destinations (integrations of a SIEM kind), rebuilt the same way.
        self._siem_signature: tuple | None = None
        self.siem_targets: list[tuple[dict, Any]] = self.rebuild_siem_sinks()
        self._siem_tasks: set[asyncio.Task[None]] = set()
        self._last_maintenance: datetime | None = None
        self._last_intel_refresh: datetime | None = None
        # Schedules live in the ``schedules`` table. This maps ids to the Schedule
        # objects *this process* handed out, so a caller holding one sees its
        # next/last run advance when the schedule fires; the DB stays the truth.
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
        config = (d.get("result") or {}).get(SCAN_CONFIG_KEY) or {}

        def pick(key: str, default: Any) -> Any:
            value = d.get(key)
            if value is None:  # pre-column row: fall back to the legacy JSON
                value = config.get(key)
            return default if value is None else value

        return ScanRecord(
            id=d["id"],
            seed_url=d["seed_url"],
            target=d["target"],
            max_depth=d["max_depth"],
            max_pages=d["max_pages"],
            active=d["active"],
            dynamic=bool(pick("dynamic", False)),
            allow_destructive=bool(pick("allow_destructive", False)),
            profile=str(pick("profile", "deep") or "deep"),
            exclude_paths=d.get("exclude_paths"),
            additional_origins=d.get("additional_origins") or None,
            speed=d.get("speed") or None,
            retest_of=d.get("retest_of"),
            window=d.get("window") or None,
            continues=d.get("continues"),
            incremental_of=d.get("incremental_of"),
            owner=d.get("owner"),
            workspace_id=d.get("workspace_id"),
            asset_id=d.get("asset_id"),
            rate_limit_rps=d.get("rate_limit_rps"),
            saved_target_id=d.get("saved_target_id"),
            api_summary=d.get("api_definition"),
            site_type=str(d.get("site_type") or "web"),
            endpoint_filter=d.get("endpoint_filter"),
            status=d["status"],
            created_at=d["created_at"],
            started_at=d["started_at"],
            finished_at=d["finished_at"],
            result=d["result"],
            attestation=d.get("attestation"),
            error=d["error"],
            inputs=self.repo.get_inputs(d["id"]),
            findings=self.repo.get_findings(d["id"]),
        )

    # ------------------------------------------------------------ attestation
    def attestation_for(self, hosts: list[str]) -> dict[str, list]:
        """The scope rules and authorizations that cover any of ``hosts``, as they
        stand now. A report attests only to its own targets, never the whole shared
        scope or every other target's grants."""
        return {
            "scope_rules": [
                scope_rule_str(r) for r in self.scope.config.rules
                if any(covers(r.host, h) for h in hosts)
            ],
            "authorizations": [
                {
                    "target": a.target,
                    "authorized_by": a.authorized_by,
                    "authorized_at": a.authorized_at.isoformat(),
                    "method": a.method,
                }
                for a in self.scope.authorizations()
                if any(covers(a.target, h) for h in hosts)
            ],
        }

    def report_attestation(
        self, records: list[ScanRecord]
    ) -> tuple[list[str], list[dict], str | None]:
        """``(scope_rules, authorizations, recorded_at)`` for a report over
        ``records``: each scan's own record from when it started. A scan from before
        that was recorded contributes what is on file now, and ``recorded_at`` is then
        None so the report says the attestation was not recorded at scan time."""
        rules: list[str] = []
        grants: list[dict] = []
        times: list[str] = []
        complete = True
        for r in records:
            att = r.attestation
            if not att:
                complete = False
                att = self.attestation_for([r.target or host_of(r.seed_url) or ""])
            elif att.get("recorded_at"):
                times.append(str(att["recorded_at"]))
            rules += [x for x in att.get("scope_rules", []) if x not in rules]
            grants += [g for g in att.get("authorizations", []) if g not in grants]
        return rules, grants, (min(times) if complete and times else None)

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

    # Tokens, sessions, users, MFA and SSO mapping live in IdentityMixin
    # (api/auth_identity.py).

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
        auth_query: dict[str, str] | None = None,
        auth_cookies: dict[str, str] | None = None,
        login: FormLoginConfig | None = None,
        secondary_login: FormLoginConfig | None = None,
        personas: list[Persona] | None = None,
        oauth: OAuth2Config | None = None,
        dynamic_token: DynamicTokenConfig | None = None,
        digest: DigestLoginConfig | None = None,
        imported_inputs: list[InjectableInput] | None = None,
        imported_endpoints: list[str] | None = None,
        owner: str | None = None,
        workspace_id: str | None = None,
        rate_limit_rps: float | None = None,
        exclude_paths: list[str] | None = None,
        api_definition: dict | None = None,
        saved_target_id: str | None = None,
        site_type: str = "web",
        endpoint_filter: list[dict] | None = None,
        additional_origins: list[str] | None = None,
        speed: dict | None = None,
        retest_of: str | None = None,
        window: dict | None = None,
        continues: str | None = None,
        incremental_of: str | None = None,
    ) -> ScanRecord:
        """Create (and persist) a queued scan.

        ``api_definition`` ({"format", "content"|"source_url", "environment"?,
        "filename"?}) makes it an API scan: the definition is parsed here — raising
        :class:`DefinitionError` before anything is written when it is unusable —
        and stored encrypted so a worker, a re-run or a schedule re-parses it.

        A definition given as ``source_url`` is *not* fetched here. It is fetched when
        the scan runs, which is the whole point: a scheduled scan must test the API as
        it is at that moment, not as it was when the schedule was created. Creation
        therefore cannot validate it, and an unreachable or unusable document fails
        the run with ``definition_error`` instead.
        """
        # One spelling per target: "https://host" and "https://HOST:443/" gave the
        # seed's findings different fingerprints, so triage did not carry over (V21).
        seed_url = canonical_url(seed_url)
        api_summary = None
        endpoint_filter = endpoint_filter or None
        imported_operations = None
        graphql_schema = None
        if api_definition is not None and (api_definition.get("source_url") or "").strip():
            api_summary = {
                "format": api_definition.get("format") or "auto",
                "source_url": api_definition["source_url"],
                "endpoints": 0, "inputs": 0, "operations": 0, "selected": 0,
                "auth_schemes": [], "warnings": [],
                "filename": api_definition.get("filename"),
            }
        elif api_definition is not None and imported_inputs is None:
            parsed, api_summary = self.parse_api_definition(
                api_definition, seed_url, endpoint_filter
            )
            imported_inputs = parsed.inputs
            imported_endpoints = parsed.endpoints
            imported_operations = parsed.operations
            graphql_schema = parsed.graphql_schema
        target = host_of(seed_url)
        exclude_paths = list(dict.fromkeys(exclude_paths or [])) or None
        if exclude_paths:
            self.apply_exclusions(seed_url, exclude_paths)
        # Auto-link to a registered asset: the scan's workspace inventory, or the
        # global (workspace-less) inventory when the scan has no workspace.
        asset = self.repo.find_asset(target, workspace_id) if target else None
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
            auth_query=auth_query or None,
            auth_cookies=auth_cookies or None,
            login=login,
            secondary_login=secondary_login,
            personas=list(personas) if personas else None,
            oauth=oauth,
            dynamic_token=dynamic_token,
            digest=digest,
            imported_inputs=imported_inputs,
            imported_endpoints=imported_endpoints,
            imported_operations=imported_operations,
            graphql_schema=graphql_schema,
            created_at=_utcnow(),
            owner=owner,
            workspace_id=workspace_id,
            asset_id=asset["id"] if asset else None,
            rate_limit_rps=rate_limit_rps,
            exclude_paths=exclude_paths,
            additional_origins=list(dict.fromkeys(additional_origins or [])) or None,
            speed={k: v for k, v in (speed or {}).items() if v is not None} or None,
            retest_of=retest_of,
            window=dict(window) if window else None,
            continues=continues,
            incremental_of=incremental_of,
            saved_target_id=saved_target_id,
            api_definition=api_definition,
            api_summary=api_summary,
            site_type=site_type,
            endpoint_filter=endpoint_filter,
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
                "result": record.result,
                "owner": owner,
                "workspace_id": workspace_id,
                "asset_id": record.asset_id,
                "rate_limit_rps": rate_limit_rps,
                "dynamic": record.dynamic,
                "allow_destructive": record.allow_destructive,
                "profile": record.profile,
                "exclude_paths": exclude_paths,
                "additional_origins": record.additional_origins,
                "speed": record.speed,
                "retest_of": record.retest_of,
                "window": record.window,
                "continues": record.continues,
                "incremental_of": record.incremental_of,
                "saved_target_id": saved_target_id,
                "api_definition": api_summary,
                "site_type": site_type,
                "endpoint_filter": endpoint_filter,
            }
        )
        if api_definition is not None and api_summary is not None:
            self.repo.save_scan_api_definition(
                record.id, api_summary["format"],
                {k: v for k, v in api_definition.items() if k != "format"},
            )
        # Persist the login and any static/OAuth credentials (encrypted) so this
        # scan can be re-run, or picked up by a worker, authenticated — without
        # re-entering or queueing secrets.
        if login is not None:
            self.repo.save_scan_login(record.id, asdict(login))
        elif digest is not None:
            # Digest shares the per-scan (encrypted) login store — a scan uses form
            # OR digest, never both — tagged with a ``mode`` discriminator so
            # ``load_scan_for_run`` rebuilds the right config. The password is
            # encrypted at rest exactly like a form password and never returned.
            self.repo.save_scan_login(record.id, {"mode": "digest", **asdict(digest)})
        if (
            record.auth_headers
            or record.auth_query
            or record.auth_cookies
            or oauth is not None
            or dynamic_token is not None
            or secondary_login is not None
            or personas
        ):
            payload: dict[str, Any] = {}
            if record.auth_headers:
                payload["auth_headers"] = dict(record.auth_headers)
            if record.auth_query:
                payload["auth_query"] = dict(record.auth_query)
            if record.auth_cookies:
                payload["auth_cookies"] = dict(record.auth_cookies)
            if oauth is not None:
                payload["oauth"] = asdict(oauth)
            if dynamic_token is not None:
                # Encrypted at rest like every other credential: the body routinely
                # carries the username and password the token is minted from.
                payload["dynamic_token"] = asdict(dynamic_token)
            if secondary_login is not None:
                # The IDOR check's second identity; without it a worker-run scan
                # silently skips the authorization-matrix checks.
                payload["secondary_login"] = asdict(secondary_login)
            if personas:
                payload["personas"] = [p.to_dict() for p in personas]
            kind = (
                "oauth" if oauth is not None
                else "dynamic_token" if dynamic_token is not None
                else "auth_headers"
                if (record.auth_headers or record.auth_query or record.auth_cookies)
                else "identities"
            )
            self.repo.save_scan_credentials(record.id, kind, payload)
        return record

    @staticmethod
    def parse_api_definition(
        definition: dict, seed_url: str, endpoint_filter: list[dict] | None = None
    ) -> tuple[ImportResult, dict]:
        """Parse an API definition against the scan's seed URL.

        ``endpoint_filter`` narrows the result to the operations the operator ticked;
        the summary still reports the document's full size so the difference between
        "the API has 18 endpoints" and "we are testing 15" stays visible.

        Returns the selected :class:`ImportResult` (inputs, seed endpoints and the
        operations they came from) and the non-secret summary. The operations travel
        with the scan because checks reason about them — which endpoints the document
        says require authentication is knowledge no crawl can recover.

        Raises :class:`DefinitionError` with a message fit for the operator when the
        document is unusable."""
        content = definition.get("content")
        if not isinstance(content, str) or not content.strip():
            raise DefinitionError("the API definition is empty")
        fmt = resolved_format(definition.get("format"), content)
        result = parse_definition(
            fmt, content, base_url=seed_url, environment=definition.get("environment"),
        )
        selected = select_operations(result, endpoint_filter)
        if endpoint_filter and not selected.inputs and not selected.endpoints:
            raise DefinitionError(
                "none of the selected endpoints are in this API definition — "
                "review the endpoint selection"
            )
        summary = summarize(
            fmt, result, definition.get("filename"), selected=len(selected.operations),
        ).to_dict()
        return selected, summary

    def apply_exclusions(self, url: str, patterns: list[str]) -> bool:
        """Merge regex path exclusions into the scope rule(s) covering ``url``'s host,
        scheme and port. Scope is global per host, so the exclusions apply to every
        later scan of that host too (exclusions always win over inclusions). Returns
        True if the scope changed. Raises ValueError for a pattern that does not
        compile (ScopeRule validates)."""
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host or not patterns:
            return False
        port = parts.port or (443 if parts.scheme == "https" else 80)
        changed = False
        rules: list[ScopeRule] = []
        for rule in self.scope.config.rules:
            if (
                rule.host_matches(host)
                and parts.scheme in rule.schemes
                and port in rule.effective_ports()
            ):
                merged = tuple(dict.fromkeys((*rule.exclude_paths, *patterns)))
                if merged != tuple(rule.exclude_paths):
                    rule = ScopeRule(
                        host=rule.host, schemes=rule.schemes, ports=rule.ports,
                        include_paths=rule.include_paths, exclude_paths=merged,
                    )
                    changed = True
            rules.append(rule)
        if changed:
            self.set_scope_config(ScopeConfig(rules=tuple(rules)))
            self.audit.record("scope.exclusions_added", target=host, patterns=list(patterns))
        return changed

    def load_scan_for_run(self, scan_id: str) -> ScanRecord | None:
        """A persisted scan with its encrypted credentials reattached — the form
        login, static auth headers and OAuth client — exactly as the API accepted it.
        What a worker (or any fresh process) needs to run the scan authenticated."""
        d = self.repo.get_scan(scan_id)
        if d is None:
            return None
        record = self._record_from_dict(d)
        login_dict = self.stored_login(scan_id)
        if login_dict is not None:
            if login_dict.get("mode") == "digest":
                record.digest = DigestLoginConfig(
                    **{k: v for k, v in login_dict.items() if k != "mode"}
                )
            else:
                record.login = FormLoginConfig(**login_dict)
        creds = self.repo.get_scan_credentials(scan_id)
        if creds is not None:
            payload = creds.get("payload") or {}
            if payload.get("auth_headers"):
                record.auth_headers = dict(payload["auth_headers"])
            if payload.get("auth_query"):
                record.auth_query = dict(payload["auth_query"])
            if payload.get("auth_cookies"):
                record.auth_cookies = dict(payload["auth_cookies"])
            if payload.get("oauth"):
                record.oauth = OAuth2Config(**payload["oauth"])
            if payload.get("dynamic_token"):
                record.dynamic_token = DynamicTokenConfig(**payload["dynamic_token"])
            if payload.get("secondary_login"):
                record.secondary_login = FormLoginConfig(**payload["secondary_login"])
            if payload.get("personas"):
                record.personas = [Persona.from_dict(p) for p in payload["personas"]]
        if record.api_summary:
            definition = self.repo.get_scan_api_definition(scan_id)
            if definition is None:
                record.definition_error = (
                    "the scan's API definition could not be loaded (the encryption key "
                    "may have changed); re-upload it and start a new scan"
                )
            elif (definition.get("source_url") or "").strip():
                # Fetched when the scan runs, not now: ``run_scan`` does it through
                # the scoped engine. Leaving the inputs unset is what tells it to.
                record.api_definition = definition
            else:
                record.api_definition = definition
                try:
                    parsed, _ = self.parse_api_definition(
                        definition, record.seed_url, record.endpoint_filter
                    )
                except DefinitionError as exc:
                    record.definition_error = str(exc)
                else:
                    record.imported_inputs = parsed.inputs
                    record.imported_endpoints = parsed.endpoints
                    record.imported_operations = parsed.operations
                    record.graphql_schema = parsed.graphql_schema
        return record

    # ------------------------------------------------------------ saved targets
    @staticmethod
    def target_credentials(
        login: FormLoginConfig | None = None,
        digest: DigestLoginConfig | None = None,
        auth_headers: dict[str, str] | None = None,
        oauth: OAuth2Config | None = None,
        dynamic_token: DynamicTokenConfig | None = None,
        secondary_login: FormLoginConfig | None = None,
        personas: list[Persona] | None = None,
    ) -> dict:
        """The credential set a saved target stores (encrypted), from configs."""
        creds: dict[str, Any] = {}
        if login is not None:
            creds["login"] = asdict(login)
        elif digest is not None:
            creds["login"] = {"mode": "digest", **asdict(digest)}
        if auth_headers:
            creds["auth_headers"] = dict(auth_headers)
        if oauth is not None:
            creds["oauth"] = asdict(oauth)
        if dynamic_token is not None:
            creds["dynamic_token"] = asdict(dynamic_token)
        if secondary_login is not None:
            creds["secondary_login"] = asdict(secondary_login)
        if personas:
            creds["personas"] = [p.to_dict() for p in personas]
        return creds

    @staticmethod
    def credentials_kwargs(creds: dict) -> dict[str, Any]:
        """``create_scan`` credential arguments from a stored credential set (a saved
        target's or a sign-in profile's, decrypted)."""
        login = digest = None
        login_dict = creds.get("login")
        if login_dict:
            if login_dict.get("mode") == "digest":
                digest = DigestLoginConfig(**{k: v for k, v in login_dict.items() if k != "mode"})
            else:
                login = FormLoginConfig(**login_dict)
        secondary = creds.get("secondary_login")
        oauth = creds.get("oauth")
        dynamic = creds.get("dynamic_token")
        return {
            "auth_headers": dict(creds["auth_headers"]) if creds.get("auth_headers") else None,
            "login": login,
            "digest": digest,
            "oauth": OAuth2Config(**oauth) if oauth else None,
            "dynamic_token": DynamicTokenConfig(**dynamic) if dynamic else None,
            "secondary_login": FormLoginConfig(**secondary) if secondary else None,
            "personas": [Persona.from_dict(p) for p in creds.get("personas") or []] or None,
        }

    def profile_scan_kwargs(self, profile_id: str, seed_url: str) -> dict[str, Any]:
        """The credentials of sign-in profile ``profile_id`` for a scan of ``seed_url``.
        Raises KeyError for an unknown profile and ValueError when the target's host
        is not one the profile may be used for."""
        import fnmatch

        profile = self.repo.get_sign_in_profile(profile_id)
        if profile is None:
            raise KeyError(profile_id)
        host = (host_of(seed_url) or "").lower()
        if not any(fnmatch.fnmatch(host, p.lower()) for p in profile["hosts"]):
            raise ValueError(f"sign-in profile {profile['name']!r} may not be used for {host} "
                             f"(it is for {', '.join(profile['hosts'])})")
        return self.credentials_kwargs(self.repo.get_sign_in_profile_credentials(profile_id))

    def target_scan_kwargs(self, target: dict) -> dict[str, Any]:
        """``create_scan`` keyword arguments that reproduce a saved target: its scan
        settings, decrypted credentials (or its sign-in profile's) and API definition."""
        if target.get("sign_in_profile_id"):
            creds_kwargs = self.profile_scan_kwargs(target["sign_in_profile_id"],
                                                    target["seed_url"])
            # The target's own other accounts (authorization checks) still apply.
            own = self.credentials_kwargs(self.repo.get_target_credentials(target["id"]))
            creds_kwargs["secondary_login"] = own["secondary_login"]
            creds_kwargs["personas"] = own["personas"]
        else:
            creds_kwargs = self.credentials_kwargs(
                self.repo.get_target_credentials(target["id"]))
        return {
            "max_depth": target["max_depth"],
            "max_pages": target["max_pages"],
            "active": target["active"],
            "dynamic": target["dynamic"],
            "profile": target["profile"],
            "allow_destructive": target["allow_destructive"],
            "rate_limit_rps": target["rate_limit_rps"],
            "exclude_paths": list(target.get("exclude_paths") or []) or None,
            "workspace_id": target.get("workspace_id"),
            **creds_kwargs,
            "api_definition": self.repo.get_target_api_definition(target["id"]),
            "site_type": target.get("site_type") or "web",
            "endpoint_filter": list(target.get("endpoint_filter") or []) or None,
            "additional_origins": list(target.get("additional_origins") or []) or None,
            "speed": dict(target.get("speed") or {}) or None,
            "window": dict(target.get("window") or {}) or None,
            "saved_target_id": target["id"],
        }

    def create_scan_from_target(
        self,
        target: dict,
        *,
        owner: str | None = None,
        overrides: dict[str, Any] | None = None,
    ) -> ScanRecord:
        """Start (create) a scan from a saved target. ``overrides`` replaces any of
        the target's settings for this one scan — e.g. a CI job supplying the API
        definition from the commit it is testing. Raises DefinitionError when the
        definition cannot be parsed."""
        kwargs = self.target_scan_kwargs(target)
        for key, value in (overrides or {}).items():
            if key == "speed" and value:
                # This run's speed fields over the target's: overriding the time
                # limit keeps the target's concurrency.
                kwargs["speed"] = {**(kwargs.get("speed") or {}), **value}
            elif value is not None:
                kwargs[key] = value
        record = self.create_scan(target["seed_url"], owner=owner, **kwargs)
        self.audit.record(
            "target.scanned", target=record.target, target_id=target["id"],
            scan_id=record.id, actor=owner,
        )
        return record

    # ----------------------------------------------------- intelligence feed
    def install_intel_feed(self) -> int:
        """Register this process's DB-backed vulnerability-intelligence provider and
        seed an empty feed table from the bundled JSON.

        After this, ``detection.intel.default_feed()`` — and therefore every
        component-version check — reads the persisted feed for this repository. Called
        at API and worker startup. Returns the number of seed rows written (0 when the
        table already has data). Best-effort: a failure never blocks startup."""
        try:
            set_feed_provider(lambda: load_feed_from_repository(self.repo))
            seeded = self.repo.seed_intel_if_empty(_load_seed_records())
            default_feed.cache_clear()
            return seeded
        except Exception as exc:  # noqa: BLE001 — intel must never block boot
            self.audit.record("intel.install_failed", error=f"{type(exc).__name__}: {exc}")
            return 0

    def create_mobile_scan(
        self,
        result: Any,
        *,
        owner: str | None = None,
        workspace_id: str | None = None,
        authorized_by: str = "",
        backend_scan_id: str | None = None,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
    ) -> ScanRecord:
        """Persist a completed mobile static analysis as a scan of kind ``mobile``.

        The findings go through the normal findings path (``save_findings``) so they
        appear in ``/scans/{id}/findings``, the issue list and the reports. The result
        JSON carries the mobile view (platform, package_ref, MASVS summary and the
        auto-launched backend scan id, if any). Marked ``completed`` immediately —
        there is nothing to run, the analysis already happened on the uploaded file.
        """
        from reports.mobile_report import masvs_summary

        # The analysis ran before this record exists, so the caller passes when it
        # began and ended; stamping both with "now" showed every APK scan as 0s.
        now = _utcnow()
        started_at = started_at or now
        finished_at = finished_at or now
        target = host_of(result.package_ref)
        masvs = masvs_summary(result)
        record = ScanRecord(
            id=uuid.uuid4().hex,
            seed_url=result.package_ref,
            target=target,
            active=False,
            dynamic=False,
            profile="mobile",
            status="completed",
            created_at=started_at,
            started_at=started_at,
            finished_at=finished_at,
            owner=owner,
            workspace_id=workspace_id,
            findings=list(result.findings),
        )
        record.result = {
            "kind": "mobile",
            "platform": result.platform,
            "package_ref": result.package_ref,
            "has_backend_endpoints": bool(result.has_backend_endpoints),
            "backend_endpoint_count": len(result.scan_seeds.endpoints),
            "backend_scan_id": backend_scan_id,
            "authorized_by": authorized_by,
            "masvs": masvs,
            "findings": len(result.findings),
            "findings_by_severity": _severity_counts(list(result.findings)),
        }
        self.scans[record.id] = record
        self.repo.create_scan({
            "id": record.id,
            "seed_url": record.seed_url,
            "target": record.target,
            "status": record.status,
            "max_depth": record.max_depth,
            "max_pages": record.max_pages,
            "active": record.active,
            "created_at": record.created_at,
            "result": record.result,
            "owner": owner,
            "workspace_id": workspace_id,
            "asset_id": None,
            "rate_limit_rps": None,
            "dynamic": record.dynamic,
            "allow_destructive": False,
            "profile": record.profile,
            "exclude_paths": None,
        })
        self.repo.update_scan(
            record.id, status="completed", started_at=started_at, finished_at=finished_at,
            result=record.result,
        )
        self.repo.save_findings(record.id, record.findings)
        record.auto_suppressed = self.apply_suppression_rules(record)
        self.audit.record(
            "mobile.scanned", scan_id=record.id, target=result.package_ref,
            platform=result.platform, findings=len(record.findings),
            authorized_by=authorized_by, backend_scan_id=backend_scan_id,
        )
        return record

    # ----------------------------------------------------------------- triage
    def set_triage(
        self,
        fingerprint: str,
        status: str,
        note: str = "",
        updated_by: str = "",
        assignee: str | None = None,
        due_at: datetime | None = None,
    ) -> None:
        self.repo.set_triage(
            fingerprint, status, note, updated_by, _utcnow(), assignee=assignee, due_at=due_at
        )

    def triage_for(self, fingerprints: list[str]) -> dict[str, dict]:
        return self.repo.get_triage_map(fingerprints)

    # ------------------------------------------------------- suppression rules
    #: ``updated_by`` prefix on triage written by a rule, so history shows which
    #: verdicts a person made and which a rule applied on their behalf.
    RULE_ACTOR_PREFIX = "rule:"

    @staticmethod
    def _rule_eligible(t: dict | None) -> bool:
        """A rule may only triage a finding nobody has made a decision about: still
        "new", and that status written by scan bookkeeping, not by a person (a
        finding someone deliberately reopened to "new" keeps their decision)."""
        t = t or {}
        return t.get("status", "new") == "new" and not (t.get("updated_by") or "")

    def _rule_note(self, rule: dict) -> str:
        from reports.suppression import describe

        note = f"Auto-triaged by suppression rule {rule['id'][:8]} ({describe(rule)})."
        return f"{note} {rule['note']}".strip() if rule.get("note") else note

    def suppression_matches(
        self, rule: dict, scans: list[dict], exclude: set[str] | None = None
    ) -> list[str]:
        """Fingerprints in ``scans`` (same workspace as the rule) that the rule covers
        and is allowed to triage, excluding ``exclude``. Read-only."""
        from reports.suppression import matches

        exclude = exclude or set()
        candidates: dict[str, Finding] = {}
        for scan in scans:
            if scan.get("workspace_id") != rule.get("workspace_id"):
                continue
            for f in self.repo.get_findings(scan["id"]):
                if f.fingerprint not in exclude and matches(rule, f):
                    candidates.setdefault(f.fingerprint, f)
        if not candidates:
            return []
        triage = self.repo.get_triage_map(list(candidates))
        return sorted(fp for fp in candidates if self._rule_eligible(triage.get(fp)))

    def create_suppression_rule(
        self,
        fingerprint: str,
        *,
        scans: list[dict],
        scope: str,
        status: str,
        note: str,
        actor: str,
        apply_existing: bool = True,
        dry_run: bool = False,
    ) -> tuple[dict, list[str]] | None:
        """Generalise a verdict on ``fingerprint`` into a rule.

        ``scans`` are the scan rows the caller can see; the finding is looked up in
        them and the rule takes the workspace of the newest scan that holds it.
        Returns ``(rule, fingerprints)`` — the fingerprints the rule triaged now (or,
        with ``dry_run``, *would* triage; nothing is written then) — or None when
        the fingerprint is not in ``scans``. The source finding itself is triaged
        as ``actor``'s own verdict, not as the rule's.
        """
        from reports.suppression import shape_for

        source: Finding | None = None
        workspace_id: str | None = None
        for scan in sorted(
            scans,
            key=lambda d: d.get("created_at") or datetime.min.replace(tzinfo=UTC),
            reverse=True,
        ):
            hit = find_fingerprint(self.repo.get_findings(scan["id"]), fingerprint)
            if hit is not None:
                source, workspace_id = hit, scan.get("workspace_id")
                break
        if source is None:
            return None
        shape = shape_for(
            source.check_id, source.target_url, source.param, source.location, scope
        )
        rule = {
            "id": uuid.uuid4().hex,
            **shape.to_dict(),
            "status": status,
            "note": note,
            "source_fingerprint": fingerprint,
            "owner": actor or None,
            "workspace_id": workspace_id,
            "created_at": _utcnow(),
        }
        targets = (
            self.suppression_matches(rule, scans, exclude={fingerprint})
            if apply_existing
            else []
        )
        if dry_run:
            return {**rule, "hits": 0, "last_matched_at": None}, targets
        stored = self.repo.create_suppression_rule(rule)
        current = self.repo.get_triage_map([fingerprint]).get(fingerprint, {})
        if current.get("status") != status or (current.get("note") or "") != note:
            self.set_triage(fingerprint, status, note, actor)
        self._apply_rule(stored, targets)
        self.audit.record(
            "suppression_rule.created", actor=actor, rule_id=stored["id"],
            check_id=stored["check_id"], host=stored["host"],
            path_pattern=stored["path_pattern"], param=stored["param"],
            status=status, scope=scope, source=fingerprint, applied=len(targets),
        )
        return stored, targets

    def _apply_rule(self, rule: dict, fingerprints: list[str]) -> None:
        now = _utcnow()
        note = self._rule_note(rule)
        for fp in fingerprints:
            self.repo.set_triage(
                fp, rule["status"], note, f"{self.RULE_ACTOR_PREFIX}{rule['id']}", now
            )
        if fingerprints:
            self.repo.record_suppression_hits({rule["id"]: len(fingerprints)}, now)

    def apply_suppression_rules(self, record: ScanRecord) -> dict[str, str]:
        """Triage this scan's eligible findings with the first matching rule of its
        workspace (oldest rule wins). Returns ``{fingerprint: rule_id}``. Called
        after the scan's findings are saved, so lifecycle rows exist."""
        from reports.suppression import matches

        rules = [
            r for r in self.repo.list_suppression_rules()
            if r.get("workspace_id") == record.workspace_id
        ]
        if not rules or not record.findings:
            return {}
        fps = list({f.fingerprint for f in record.findings})
        triage = self.repo.get_triage_map(fps)
        applied: dict[str, str] = {}
        by_rule: dict[str, list[str]] = {}
        for f in record.findings:
            fp = f.fingerprint
            if fp in applied or not self._rule_eligible(triage.get(fp)):
                continue
            rule = next((r for r in rules if matches(r, f)), None)
            if rule is None:
                continue
            applied[fp] = rule["id"]
            by_rule.setdefault(rule["id"], []).append(fp)
        rules_by_id = {r["id"]: r for r in rules}
        for rule_id, matched in by_rule.items():
            self._apply_rule(rules_by_id[rule_id], matched)
        if applied:
            self.audit.record(
                "suppression_rule.applied", scan_id=record.id, target=record.target,
                count=len(applied), rules=sorted(by_rule),
            )
        return applied

    def delete_suppression_rule(self, rule_id: str, actor: str) -> bool:
        """Remove a rule. Findings it already triaged keep their verdict (and the
        note naming the rule) — deleting a rule stops future matches, it does not
        rewrite history. Reopen those findings explicitly if that is wanted."""
        if not self.repo.delete_suppression_rule(rule_id):
            return False
        self.audit.record("suppression_rule.deleted", actor=actor, rule_id=rule_id)
        return True

    # ------------------------------------------------------------ scan policies
    def resolve_policy(self, policy_id: str | None) -> scan_policies.Policy | None:
        """The built-in or custom policy with this id, or None. An empty id is the
        default (full) policy, as an empty ``profile`` always was."""
        policy_id = (policy_id or scan_policies.FULL).strip()
        found = scan_policies.builtin(policy_id)
        if found is not None or not scan_policies.is_custom_id(policy_id):
            return found
        row = self.repo.get_policy(policy_id)
        return scan_policies.custom_from_row(row) if row is not None else None

    def list_policies(self) -> list[scan_policies.Policy]:
        """Built-in policies in their fixed order, then custom ones by name."""
        return [*scan_policies.builtin_policies(),
                *(scan_policies.custom_from_row(r) for r in self.repo.list_policies())]

    def policy_name(self, policy_id: str | None) -> str:
        policy = self.resolve_policy(policy_id)
        return policy.name if policy is not None else str(policy_id or "")

    @staticmethod
    def _policy_runs(record: ScanRecord, check_id: str) -> bool:
        """Whether the scan's policy lets ``check_id`` (a catalog id) run. A record
        whose policy was never resolved (a test driving a step directly) runs it."""
        policy = record.policy
        return policy is None or check_id in policy.enabled()

    @staticmethod
    def _policy_includes(
        record: ScanRecord, *, ids: tuple[str, ...] = (), needs: str | None = None,
        stages: tuple[str, ...] = (),
    ) -> bool:
        """Whether the scan's policy includes any of ``ids``, any check that needs
        ``needs``, or any check in ``stages``. A full or unresolved policy includes
        everything, so a full scan words its warnings exactly as before."""
        policy = record.policy
        if policy is None or policy.is_full:
            return True
        from detection.catalog import catalog

        cat = catalog()
        for check_id in policy.enabled():
            entry = cat.get(check_id)
            if check_id in ids or (entry is not None and (
                    (needs is not None and needs in entry.needs)
                    or any(s in entry.stages for s in stages))):
                return True
        return False

    @staticmethod
    def _policy_checks(record: ScanRecord) -> frozenset[str] | None:
        """The engine's check filter: None for a full policy, so a full scan builds
        exactly the catalog it always did."""
        policy = record.policy
        if policy is None or policy.is_full:
            return None
        return policy.enabled()

    def _policy_name_taken(self, name: str, except_id: str | None = None) -> bool:
        wanted = name.strip().casefold()
        return any(p.name.strip().casefold() == wanted and p.id != except_id
                   for p in self.list_policies())

    def create_policy(
        self, *, name: str, description: str, checks: list[str], include_new: bool,
        base: str | None, actor: str, attack: dict | None = None,
    ) -> scan_policies.Policy:
        """Save a custom policy. The caller has validated the check ids and name."""
        row = self.repo.create_policy({
            "id": scan_policies.new_custom_id(), "name": name.strip(),
            "description": description.strip(), "base": base,
            "checks": sorted(set(checks)), "known": sorted(scan_policies.catalog_ids()),
            "include_new": include_new, "attack": attack or None, "created_by": actor,
        })
        self.audit.record("policy.created", actor=actor, policy_id=row["id"],
                          name=row["name"], checks=len(row["checks"]))
        return scan_policies.custom_from_row(row)

    def update_policy(
        self, policy_id: str, *, actor: str, name: str | None = None,
        description: str | None = None, checks: list[str] | None = None,
        include_new: bool | None = None, attack: dict | None = None,
        set_attack: bool = False,
    ) -> scan_policies.Policy | None:
        changes: dict[str, Any] = {}
        if set_attack:
            changes["attack"] = attack or None
        if name is not None:
            changes["name"] = name.strip()
        if description is not None:
            changes["description"] = description.strip()
        if checks is not None:
            # Re-saving the ticks is a decision about today's catalog: a check that
            # was new and unticked is now one the author turned off.
            changes["checks"] = sorted(set(checks))
            changes["known"] = sorted(scan_policies.catalog_ids())
        if include_new is not None:
            changes["include_new"] = include_new
        row = self.repo.update_policy(policy_id, **changes)
        if row is None:
            return None
        self.audit.record("policy.updated", actor=actor, policy_id=policy_id,
                          fields=sorted(changes))
        return scan_policies.custom_from_row(row)

    def delete_policy(self, policy_id: str, actor: str) -> bool:
        if not self.repo.delete_policy(policy_id):
            return False
        self.audit.record("policy.deleted", actor=actor, policy_id=policy_id)
        return True

    def finding_history(self, fingerprint: str) -> list[dict]:
        """Triage verdicts and retest outcomes for one fingerprint, merged newest
        first. Each entry carries ``kind`` = "triage" | "retest"."""
        entries: list[dict] = []
        for h in self.repo.triage_history(fingerprint):
            entries.append({
                "kind": "triage", "at": h["at"], "status": h["status"], "note": h["note"],
                "assignee": h["assignee"], "actor": h["actor"] or "",
            })
        for r in self.repo.list_retest_outcomes(fingerprint):
            entries.append({
                "kind": "retest", "at": r["at"], "outcome": r["outcome"],
                "detail": r["detail"] or "", "scan_id": r["scan_id"],
            })
        entries.sort(key=lambda e: e["at"] or datetime.min.replace(tzinfo=UTC), reverse=True)
        return entries

    def list_issues(
        self,
        scans: list[dict] | None = None,
        *,
        now: datetime | None = None,
    ) -> list[dict]:
        """Findings de-duplicated by fingerprint across ``scans`` (all scans when
        None), each with its triage state, lifecycle dates, age and SLA state.

        Filtering is the caller's job (see the API's ``GET /findings``); this
        returns every issue so the filters compose in one place.
        """
        from integrations.sla import due_date, is_breached
        from reports.prioritize import prioritize

        now = now or _utcnow()
        by_fp: dict[str, dict] = {}
        scan_rows = scans if scans is not None else self.repo.list_scans()
        for scan in scan_rows:
            # In the current shape: a scan stored before host-level reporting listed a
            # site-wide condition once per page, which would otherwise show here as
            # dozens of open issues beside the one that replaced them.
            for f in normalize(self.repo.get_findings(scan["id"])):
                entry = by_fp.setdefault(
                    f.fingerprint,
                    {
                        "finding": f, "count": 0, "scan_ids": [],
                        "workspaces": set(), "any_anonymous": False, "legacy": set(),
                    },
                )
                entry["legacy"] |= f.legacy_fingerprints
                entry["count"] += 1
                if scan["id"] not in entry["scan_ids"]:
                    entry["scan_ids"].append(scan["id"])
                if scan.get("workspace_id"):
                    entry["workspaces"].add(scan["workspace_id"])
                # Exposure signal for prioritisation: a scan with no authenticated
                # session reached this finding as an anonymous visitor would, so it
                # is reachable without a login. ``authenticated`` is None for a scan
                # with no credentials configured, True once a login succeeded.
                if not (scan.get("result") or {}).get("authenticated"):
                    entry["any_anonymous"] = True
                if _SEVERITY_ORDER.get(str(f.severity), 9) < _SEVERITY_ORDER.get(
                    str(entry["finding"].severity), 9
                ):
                    entry["finding"] = f  # keep the most severe representative
        wanted = set(by_fp) | {fp for e in by_fp.values() for fp in e["legacy"]}
        triage = self.repo.get_triage_map(list(wanted)) if wanted else {}
        issues = []
        for fp, entry in by_fp.items():
            f = entry["finding"]
            t = triage.get(fp) or _verdict_from(
                [triage[o] for o in entry["legacy"] if o in triage]
            )
            status = t.get("status", "new")
            first_seen = t.get("first_seen")
            due = t.get("due_at") or (
                due_date(str(f.severity), first_seen) if first_seen else None
            )
            # Closed verdicts are not "overdue": the SLA only runs while it is open.
            open_ = status in {"new", "confirmed"}
            issue = {
                "fingerprint": fp,
                "check_id": f.check_id,
                "title": f.title,
                "severity": str(f.severity),
                "kind": f.kind,
                "provenance": f.provenance,
                "observed_at": f.observed_at,
                "cvss_score": f.cvss_score,
                "verified": f.verified,
                # Measured per finding when the scan signed in (login_required.py);
                # otherwise read off whether any scan reached it anonymously.
                "requires_auth": (f.evidence or {}).get(
                    "login_required", not entry["any_anonymous"]),
                "cwe": f.cwe,
                "target_url": f.target_url,
                "param": f.param,
                "occurrences": entry["count"],
                "status": status,
                "note": t.get("note", ""),
                "assignee": t.get("assignee"),
                "due_at": t.get("due_at"),
                "first_seen": first_seen,
                "last_seen": t.get("last_seen"),
                "age_days": (now - first_seen).days if first_seen else None,
                "sla_due": due,
                "sla_breached": bool(open_ and is_breached(due, now)),
                "updated_by": t.get("updated_by") or "",
                "updated_at": t.get("updated_at"),
                "scan_ids": entry["scan_ids"],
                "workspace_ids": sorted(entry["workspaces"]),
                "ticket_url": t.get("ticket_url"),
                "ticket_key": t.get("ticket_key"),
            }
            # Deterministic triage priority (0–100 + band + reasons), computed from
            # the signals just assembled. No model, no network — see reports.prioritize.
            issue["priority"] = prioritize(issue).to_dict()
            issues.append(issue)
        # Highest priority first; severity then recurrence breaks a tie so the order
        # is stable and matches what the score already ranks on.
        issues.sort(
            key=lambda i: (
                -i["priority"]["score"],
                _SEVERITY_ORDER.get(i["severity"], 9),
                -i["occurrences"],
            )
        )
        return issues

    # --------------------------------------------------------- scheduling
    @staticmethod
    def _spec_to_row(spec: ScheduleSpec) -> tuple[str, str]:
        if spec.cron:
            return spec.cron, "cron"
        return str(spec.interval_seconds), "interval"

    @staticmethod
    def spec_from_row(d: dict) -> ScheduleSpec:
        if d.get("kind") == "interval":
            return ScheduleSpec(interval_seconds=int(d["spec"]))
        return ScheduleSpec(cron=d["spec"])

    def _schedule_from_row(self, d: dict) -> Schedule:
        sched = Schedule(
            id=d["id"],
            seed_url=d["seed_url"],
            spec=self.spec_from_row(d),
            scan_config={
                "max_depth": d["max_depth"],
                "max_pages": d["max_pages"],
                "active": d["active"],
                "dynamic": d["dynamic"],
                "profile": d.get("profile") or "deep",
                "allow_destructive": bool(d.get("allow_destructive")),
                "rate_limit_rps": d.get("rate_limit_rps"),
                "exclude_paths": list(d.get("exclude_paths") or []),
                "additional_origins": list(d.get("additional_origins") or []),
                "speed": dict(d.get("speed") or {}) or None,
                "window": dict(d.get("window") or {}) or None,
            },
            enabled=d["enabled"],
            next_run_at=d["next_run_at"],
            last_run_at=d["last_run_at"],
        )
        # Row-only attributes the API exposes; not part of the engine dataclass.
        sched.owner = d.get("owner")  # type: ignore[attr-defined]
        sched.workspace_id = d.get("workspace_id")  # type: ignore[attr-defined]
        sched.authorized_by = d.get("authorized_by") or ""  # type: ignore[attr-defined]
        sched.created_at = d.get("created_at")  # type: ignore[attr-defined]
        sched.target_id = d.get("target_id")  # type: ignore[attr-defined]
        return sched

    def add_schedule(
        self,
        seed_url: str,
        spec: ScheduleSpec,
        scan_config: dict | None = None,
        *,
        now: datetime | None = None,
        owner: str | None = None,
        workspace_id: str | None = None,
        authorized_by: str = "",
        target_id: str | None = None,
    ) -> Schedule:
        """Register (persist) a recurring scan. Its first fire time is computed from
        ``now``. With ``target_id`` each fired scan is built from that saved target
        (credentials and API definition included); ``scan_config`` is then ignored."""
        cfg = dict(scan_config or {})
        spec_str, kind = self._spec_to_row(spec)
        row = self.repo.create_schedule(
            uuid.uuid4().hex,
            seed_url,
            spec_str,
            kind=kind,
            max_depth=int(cfg.get("max_depth", 2)),
            max_pages=int(cfg.get("max_pages", 50)),
            active=bool(cfg.get("active", True)),
            dynamic=bool(cfg.get("dynamic", False)),
            profile=str(cfg.get("profile") or "deep"),
            authorized_by=authorized_by,
            next_run_at=spec.next_after(now or _utcnow()),
            owner=owner,
            workspace_id=workspace_id,
            allow_destructive=bool(cfg.get("allow_destructive", False)),
            rate_limit_rps=cfg.get("rate_limit_rps"),
            exclude_paths=list(cfg.get("exclude_paths") or []) or None,
            target_id=target_id,
            additional_origins=list(cfg.get("additional_origins") or []) or None,
            speed=dict(cfg.get("speed") or {}) or None,
            window=dict(cfg.get("window") or {}) or None,
        )
        sched = self._schedule_from_row(self.repo.get_schedule(row["id"]) or row)
        self.schedules[sched.id] = sched
        self.audit.record(
            "schedule.created", schedule_id=sched.id, target=host_of(seed_url),
            next_run_at=sched.next_run_at.isoformat() if sched.next_run_at else None,
            actor=owner, allow_destructive=bool(cfg.get("allow_destructive", False)),
        )
        if cfg.get("allow_destructive"):
            # An unattended destructive scan is a deliberate, recorded decision.
            self.audit.record(
                "schedule.destructive_enabled", schedule_id=sched.id,
                target=host_of(seed_url), actor=owner,
            )
        return sched

    def list_schedules(self) -> list[Schedule]:
        return [self._schedule_from_row(d) for d in self.repo.list_schedules()]

    def get_schedule(self, schedule_id: str) -> Schedule | None:
        d = self.repo.get_schedule(schedule_id)
        return self._schedule_from_row(d) if d else None

    def update_schedule(
        self, schedule_id: str, *, now: datetime | None = None, **fields: Any
    ) -> Schedule | None:
        """Partial update. ``spec`` (a ScheduleSpec) replaces the cron/interval and
        recomputes the next run from ``now``; so does re-enabling, so a schedule
        switched off for a week does not fire the moment it is switched back on."""
        d = self.repo.get_schedule(schedule_id)
        if d is None:
            return None
        now = now or _utcnow()
        updates: dict[str, Any] = {}
        spec: ScheduleSpec | None = fields.pop("spec", None)
        if spec is not None:
            updates["spec"], updates["kind"] = self._spec_to_row(spec)
            updates["next_run_at"] = spec.next_after(now)
        enabled = fields.pop("enabled", None)
        if enabled is not None:
            updates["enabled"] = bool(enabled)
            if enabled and not d["enabled"] and "next_run_at" not in updates:
                updates["next_run_at"] = (spec or self.spec_from_row(d)).next_after(now)
        for key in (
            "max_depth", "max_pages", "active", "dynamic", "profile", "workspace_id",
            "allow_destructive",
        ):
            if key in fields and fields[key] is not None:
                updates[key] = fields[key]
        # Nullable settings: an explicit null clears them.
        if "rate_limit_rps" in fields:
            updates["rate_limit_rps"] = fields["rate_limit_rps"]
        if "exclude_paths" in fields:
            updates["exclude_paths"] = list(fields["exclude_paths"] or []) or None
        if "speed" in fields:
            updates["speed"] = dict(fields["speed"] or {}) or None
        if "window" in fields:
            updates["window"] = dict(fields["window"] or {}) or None
        if updates:
            self.repo.update_schedule(schedule_id, **updates)
            self.audit.record(
                "schedule.updated", schedule_id=schedule_id, target=host_of(d["seed_url"]),
                fields=sorted(updates), actor=fields.get("actor"),
            )
            if updates.get("allow_destructive") and not d.get("allow_destructive"):
                self.audit.record(
                    "schedule.destructive_enabled", schedule_id=schedule_id,
                    target=host_of(d["seed_url"]), actor=fields.get("actor"),
                )
        return self.get_schedule(schedule_id)

    def remove_schedule(self, schedule_id: str, actor: str | None = None) -> bool:
        existed = self.repo.delete_schedule(schedule_id)
        self.schedules.pop(schedule_id, None)
        if existed:
            self.audit.record("schedule.deleted", schedule_id=schedule_id, actor=actor)
        return existed

    def run_due_schedules(
        self,
        now: datetime | None = None,
        dispatch: Callable[[ScanRecord], None] | None = None,
    ) -> list[str]:
        """Fire every due schedule as a scan and advance its next run. Returns the
        created scan ids.

        ``dispatch`` receives each created scan (default: run it in-process). The
        API passes a collector and then enqueues them, since enqueueing is async.
        Multi-replica safety is the caller's: see :meth:`scheduler_tick`.
        """
        now = now or _utcnow()
        run = dispatch or self.launch
        fired: list[str] = []
        for d in self.repo.due_schedules(now):
            spec = self.spec_from_row(d)
            next_run = spec.next_after(now)
            # Advance first: if creating the scan fails, the schedule still moves on
            # instead of retrying (and failing) on every tick.
            self.repo.update_schedule(d["id"], last_run_at=now, next_run_at=next_run)
            cached = self.schedules.get(d["id"])
            if cached is not None:
                cached.last_run_at, cached.next_run_at = now, next_run
            if d.get("target_id"):
                record = self._fire_target_schedule(d)
                if record is None:
                    continue
            else:
                record = self.create_scan(
                    d["seed_url"],
                    max_depth=d["max_depth"],
                    max_pages=d["max_pages"],
                    active=d["active"],
                    dynamic=d["dynamic"],
                    profile=d.get("profile") or "deep",
                    allow_destructive=bool(d.get("allow_destructive")),
                    rate_limit_rps=d.get("rate_limit_rps"),
                    exclude_paths=d.get("exclude_paths") or None,
                    additional_origins=d.get("additional_origins") or None,
                    speed=d.get("speed") or None,
                    window=d.get("window") or None,
                    owner=d.get("owner"),
                    workspace_id=d.get("workspace_id"),
                )
            if self.hold_for_window(record):
                fired.append(record.id)
                continue  # the scheduler tick releases it when the window opens
            run(record)
            self.audit.record(
                "schedule.fired", schedule_id=d["id"], scan_id=record.id,
                target=record.target,
            )
            fired.append(record.id)
        return fired

    def _fire_target_schedule(self, d: dict) -> ScanRecord | None:
        """Create the scan a target-backed schedule fires, or None when it cannot:
        the target is gone (the schedule is disabled), no longer authorized, or its
        API definition no longer parses. Each case is audit-logged."""
        target = self.repo.get_target(d["target_id"])
        if target is None:
            self.repo.update_schedule(d["id"], enabled=False)
            self.audit.record(
                "schedule.disabled", schedule_id=d["id"], reason="saved target deleted",
            )
            return None
        host = host_of(target["seed_url"]) or ""
        if not self.scope.is_authorized(host):
            self.audit.record(
                "schedule.skipped", schedule_id=d["id"], target=host,
                reason="target no longer authorized",
            )
            return None
        try:
            return self.create_scan_from_target(target, owner=d.get("owner"))
        except DefinitionError as exc:
            self.audit.record(
                "schedule.skipped", schedule_id=d["id"], target=host,
                reason=f"API definition unusable: {exc}",
            )
            return None

    def scheduler_tick(
        self,
        holder: str,
        now: datetime | None = None,
        dispatch: Callable[[ScanRecord], None] | None = None,
        ttl_seconds: float = 60.0,
    ) -> list[str] | None:
        """One scheduler tick, guarded by the DB lease "scheduler".

        With several API replicas on one database only the lease holder fires
        schedules; the rest return None (skipped). The holder renews on each tick;
        if it dies the lease lapses after ``ttl_seconds`` and another takes over.
        """
        now = now or _utcnow()
        if not self.repo.acquire_lease("scheduler", holder, ttl_seconds, now):
            return None
        fired = self.run_due_schedules(now=now, dispatch=dispatch)
        run = dispatch or self.launch
        for record in self.release_waiting_scans(now):
            run(record)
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
        dev = sorted({f"{server} ({ws_endpoint(u)})"
                      for u in (record.discovered_websockets or [])
                      if (server := dev_server_socket(u))})
        if dev:
            warnings.append(
                "The pages opened a development server's live-reload socket: "
                + ", ".join(dev) + ". The target is running a development build, which "
                "production should not serve. The socket carries file-change notices, not "
                "application data, so it was not tested as part of the application."
            )
        if record.blocked_redirect_origins:
            named = record.blocked_redirect_origins[:5]
            warnings.append(
                f"The target redirected to {', '.join(named)}, which is outside the scan's "
                "scope, so the browser did not follow and what is there was not tested. "
                f"To include it, {how_to_allow(named, record.seed_url)}."
            )
        if record.declared_origins_skipped:
            named = record.declared_origins_skipped[:5]
            warnings.append(
                f"The app's API definition declares endpoints on {', '.join(named)}, which "
                "is outside this scan's scope, so they were not tested. A scan reaches only "
                "its target and the addresses named for it. If it is this app's API, "
                f"{how_to_allow(named, record.seed_url)}."
            )
        if record.linked_origins_skipped:
            named = record.linked_origins_skipped[:5]
            warnings.append(
                f"The pages link to {', '.join(named)}, which is outside this scan's "
                "scope, so nothing there was tested. A scan reaches only its target and "
                "the addresses named for it. If it is part of this app, "
                f"{how_to_allow(named, record.seed_url)}."
            )
        if record.blocked_api_origins:
            named = record.blocked_api_origins[:5]
            warnings.append(
                f"The app's API calls to {', '.join(named)} were blocked by scope, so "
                "that API was not tested and pages that depend on it may have been "
                f"empty. To include it, {how_to_allow(named, record.seed_url)}."
            )
        backoffs = sum(int(n) for n in (record.backoff_events or {}).values())
        throttle = record.throttle_stats or {}
        lost = int(throttle.get("lost") or 0)
        recovered = int(throttle.get("recovered") or 0)
        if record.dns_unresolved:
            warnings.append(
                "SPF/DMARC was not assessed for " + ", ".join(record.dns_unresolved)
                + ": the DNS lookup failed (timeout or no reachable nameserver), which "
                "says nothing about whether the record exists. No email-spoofing finding "
                "was reported for it either way."
            )
        if record.pages_refused:
            warnings.append(
                f"{record.pages_refused} page(s) the crawler fetched were still refused by "
                "the target's rate limiter (429/503) after a retry. Links on those pages "
                "were never seen, so the crawl, and every check after it, covered less of "
                "the site than it reached. Lower the scan's rate limit and re-run."
            )
        if record.pages_failed:
            warnings.append(
                f"{record.pages_failed} page(s) failed to load during the crawl (timeout, "
                "connection error or a navigation failure). Their links were never seen, "
                "so the crawl covered less of the site than it reached."
            )
        if record.pages_left_unvisited:
            warnings.append(
                f"The crawl reached its page limit ({record.max_pages}) with "
                f"{record.pages_left_unvisited} in-scope page(s) still queued. Those pages, "
                "and anything only they link to, were not tested; raise the page limit "
                "to cover them."
            )
        if record.post_pass_errors:
            warnings.append(
                "Not assessed because the step failed or ran out of time: "
                + "; ".join(record.post_pass_errors)
                + ". No finding from these steps means 'not tested', not 'secure'."
            )
        if lost:
            by_check = throttle.get("lost_by_check") or {}
            worst = sorted(by_check.items(), key=lambda kv: (-int(kv[1]), kv[0]))
            named = ", ".join(f"{name} ({n})" for name, n in worst[:6])
            more = f" and {len(worst) - 6} more" if len(worst) > 6 else ""
            warnings.append(
                f"{lost} probe(s) were still refused by the target's rate limiter (429/503) "
                f"after a retry, so the inputs they belonged to were not fully tested. "
                f"Lost by: {named}{more}. Lower the scan's rate limit and re-run; until "
                "then, no finding from these checks means 'not tested', not 'secure'."
            )
        elif backoffs:
            warnings.append(
                f"The target rate-limited the scanner {backoffs} times (429/503). "
                + (
                    f"All {recovered} refused probe(s) went through on a retry, so "
                    "coverage is complete, but the scan ran slower."
                    if recovered
                    else "The checks' own probes were not refused; the refusals fell on "
                    "the crawl, the login, or the lockout and rate-limit checks, which "
                    "look for them."
                )
            )
        unanswered = int(throttle.get("unanswered_lost") or 0)
        if unanswered:
            by_check = throttle.get("unanswered_by_check") or {}
            worst = sorted(by_check.items(), key=lambda kv: (-int(kv[1]), kv[0]))
            named = ", ".join(f"{name} ({n})" for name, n in worst[:6])
            more = f" and {len(worst) - 6} more" if len(worst) > 6 else ""
            not_resent = int(throttle.get("unanswered_not_resent") or 0)
            gave_up = (
                f" {not_resent} of them were not sent again: after "
                f"{UNANSWERED_GIVE_UP_AFTER} resends in a row got no answer either, the "
                "target looked to have stopped answering (a firewall dropping the "
                "scanner's traffic, or the site down); re-sending resumed once it "
                "answered again." if not_resent else "")
            warnings.append(
                f"{unanswered} probe(s) got no answer even when sent again with a "
                f"{UNANSWERED_RESEND_TIMEOUT_S:.0f}-second wait (time-outs, dropped or "
                f"refused connections), so the tests they belonged to ended "
                f"without a verdict. Lost by: {named}{more}.{gave_up} The target may be "
                "slow or overloaded: lower the scan's tests at once or rate limit and "
                "re-run; until then, no finding from these checks means 'not tested', not "
                "'secure'.")
        edge_errors = sum(int(n) for n in (record.edge_error_events or {}).values())
        if edge_errors:
            warnings.append(
                f"{edge_errors} probe(s) were answered by the CDN's own error page "
                "(e.g. Cloudflare 520: the origin dropped or refused the request) instead "
                "of the application. Those probes tested the CDN, not the app."
            )
        policy = record.policy
        if policy is not None and not policy.is_full:
            ran = len(policy.enabled())
            total = len(scan_policies.catalog_ids())
            warnings.append(
                f"The scan policy “{policy.name}” includes {ran} of the {total} checks. "
                f"The other {total - ran} were left out by the policy, so the issue types "
                "they test were not looked for: a clean result covers only what the "
                "policy includes."
                if ran else
                f"The scan policy “{policy.name}” runs no checks: the target was "
                "crawled and mapped, and nothing was tested for vulnerabilities."
            )
        attack = policy.attack if policy is not None else None
        if attack is not None and attack.narrows:
            left = record.inputs_left_out or {}
            parts = []
            if left.get("inputs_location_skipped"):
                parts.append(f"{left['inputs_location_skipped']} in locations it does not "
                             "attack (" + ", ".join(sorted(
                                 set(_LOCATIONS) - set(attack.locations or _LOCATIONS)))
                             + ")")
            if left.get("inputs_page_capped"):
                parts.append(f"{left['inputs_page_capped']} over its limit of "
                             f"{attack.max_inputs_per_page} inputs per page")
            if attack.route_samples and left.get("inputs_route_repeats"):
                parts.append(f"{left['inputs_route_repeats']} further instances of routes "
                             f"it samples {attack.route_samples} of")
            if attack.header_endpoints is not None and left.get("inputs_capped"):
                parts.append(f"{left['inputs_capped']} header inputs past its "
                             f"{attack.header_endpoints} endpoints")
            if parts:
                warnings.append(
                    f"The scan policy “{policy.name}” attacks fewer inputs than were "
                    "found: " + "; ".join(parts) + ". Those inputs were not tested, so a "
                    "clean result says nothing about them."
                )
            if attack.payload_limit:
                warnings.append(
                    f"The scan policy “{policy.name}” tries only the first "
                    f"{attack.payload_limit} payload(s) of each injection technique on an "
                    "input. Injection that only a later payload reaches was not tested, and "
                    "this scan calls no earlier injection finding fixed.")
        if not record.active:
            warnings.append(
                "Passive scan only — no payloads were sent, so injection classes "
                "(SQLi, XSS, command injection, traversal) were not tested."
            )
            return warnings

        # The API-scan equivalent of a lost session: the definition named endpoints
        # the scan could not actually reach, so "no findings" for those is an absence
        # of testing, not an absence of problems.
        drift = record.api_drift
        if drift and drift.get("added"):
            added = drift["added"]
            shown = ", ".join(added[:5]) + (f" and {len(added) - 5} more" if len(added) > 5 else "")
            warnings.append(
                f"The API's definition has changed since the last scan of this target: "
                f"{len(added)} endpoint(s) are new ({shown}). Earlier scans say nothing "
                "about those routes — a clean result from before they existed is not "
                "evidence that they are sound."
            )

        coverage = record.api_coverage
        if coverage is not None and coverage.untested:
            by_status: dict[str, int] = {}
            for endpoint in coverage.untested:
                by_status[endpoint.status] = by_status.get(endpoint.status, 0) + 1
            summary = ", ".join(
                f"{count} {API_COVERAGE_LABELS.get(status, status)}"
                for status, count in sorted(by_status.items())
            )
            warnings.append(
                f"{len(coverage.untested)} of {coverage.total} API endpoints could not "
                f"be tested ({summary}). Findings — and the absence of findings — for "
                "those endpoints mean nothing; see the API coverage table for each one "
                "and what the endpoint answered."
            )

        summary = record.api_summary or {}
        if summary.get("discovered"):
            held = int(summary.get("writes_held_back") or 0)
            warnings.append(
                f"The application publishes an API definition at {summary.get('source_url')}; "
                f"its {summary.get('selected', 0)} operation(s) were tested from it, as an "
                "uploaded definition would be."
                + (f" {held} write operation(s) it declares were not (destructive checks "
                   "off): they create, change or delete data, so they wait for an opt-in."
                   if held else "")
            )
        if record.session_lost:
            warnings.append(_session_lost_warning(record))
        if record.session_refusing_endpoints:
            refusing = record.session_refusing_endpoints
            shown = "; ".join(f"{e} ({a})" for e, a in list(refusing.items())[:5])
            more = f" and {len(refusing) - 5} more" if len(refusing) > 5 else ""
            warnings.append(
                f"{len(refusing)} endpoint(s) answered as if signed out even straight "
                f"after a verified login: {shown}{more}. They refuse this kind of "
                "session — typically an API that wants a token rather than the login "
                "cookie — so they were tested only as a signed-out caller. To test "
                "them signed in, give the scan that credential (API token → Dynamic)."
            )
        if record.session_ending_skipped:
            skipped = record.session_ending_skipped
            warnings.append(
                f"{len(skipped)} input(s) on sign-out URLs were not tested ("
                + ", ".join(skipped[:3]) + (" …" if len(skipped) > 3 else "")
                + "): requesting them ends the session the scan is testing with. Test "
                "them with a separate scan that is not signed in."
            )

        # Signed in, rendered with a browser, and still found no links: the crawl read
        # the app's loading shell (or a dead end) rather than its navigation. The same
        # target gave 26 pages one run and 2 the next this way; without this note the
        # 2-page run reads as a complete, clean scan of a two-page site.
        if (
            record.imported_inputs is None
            and record.dynamic
            and record.login is not None
            and not record.waf_challenge
            and record.links_found == 0
            and record.pages_crawled <= 2
        ):
            warnings.append(
                f"The crawl signed in but found no links on the {record.pages_crawled} "
                "page(s) it rendered, so almost none of the authenticated application was "
                "tested. Usually the app was still loading its navigation (a slow API) or "
                "the landing page is a dead end. Re-run; if it repeats, compare 'Pages "
                "crawled' with an earlier scan of this target before trusting this one, "
                "or give the scan an API definition so the endpoints need no crawl."
            )

        if record.waf_challenge:
            withheld = (
                f" {record.withheld_findings} finding(s) about that interstitial were "
                "withheld; only transport and DNS-layer findings are reported."
                if record.withheld_findings
                else ""
            )
            warnings.append(
                f"The target answered with a {record.waf_challenge} bot-challenge page "
                "instead of the application — the crawl and every check ran against "
                f"that interstitial, so HTTP results would describe the WAF, not the "
                f"target.{withheld} Allow-list the scanner's address at the WAF (or "
                "supply a bypass cookie/header) and re-run."
            )

        # A warning that names checks applies only when the scan's policy includes
        # them: a focused policy that left them out was never going to run them.
        if not record.allow_destructive and self._policy_includes(
                record, needs=NEEDS_DESTRUCTIVE):
            warnings.append(
                "Checks that send logins or change data were not run (destructive checks "
                "off): default credentials, user enumeration, account lockout, OTP rate "
                "limiting, registration and password policy, password-reset abuse, "
                "API rate limiting, and the fields of forms that set a password "
                "(change-password, sign-up). Enable destructive checks against a test "
                "account to cover them."
            )
        elif not record.allow_destructive and self._policy_includes(
                record, stages=(ACTIVE_STAGE,)):
            warnings.append(
                "The fields of forms that set a password (change-password, sign-up) were "
                "not tested (destructive checks off): testing them changes the account. "
                "Enable destructive checks against a test account to cover them."
            )

        if not self.oast_status(record)["reachable_by_target"] and self._policy_includes(
                record, needs=NEEDS_OAST, ids=("xxe",)):
            warnings.append(
                "Out-of-band checks (blind SSRF, blind RCE, blind SQLi, remote file "
                "inclusion, blind XXE) were not run: "
                "the target is remote but the OAST collaborator is "
                f"'{self.oast_base_url}', which the target cannot reach. Set "
                "DAST_OAST_BASE_URL to a publicly reachable URL to enable them."
            )
        if record.imported_inputs is not None:
            pass  # API scan: the surface came from the definition, not a crawl
        elif not record.dynamic and record.spa_suspected:
            warnings.append(
                "The target looks like a single-page application (a JavaScript mount "
                f"point and only {record.links_found} link(s) in the raw HTML) and "
                "JavaScript rendering was off — the crawl stopped at the seed page, so "
                "no routes, forms or inputs were discovered and active checks had "
                "nothing to test. Enable JS/SPA rendering and re-run."
            )
        elif not record.dynamic:
            warnings.append(
                "JavaScript rendering was off — routes and inputs that only exist "
                "after client-side rendering were not discovered. Enable JS/SPA "
                "rendering for single-page applications. WebSocket endpoints are only "
                "observed in this mode, so WebSocket security was not tested."
            )
        if (record.active and not record.imported_inputs and not browser_checks_enabled()
                and self._policy_includes(record, needs=NEEDS_BROWSER)):
            warnings.append(
                "No browser was available to the scan (Playwright is not installed, or "
                "DAST_BROWSER_CHECKS=0), so the checks that run the page's own script "
                "were not run: DOM-based XSS, secrets in browser storage, and "
                "postMessage origin validation."
            )
        if not (
            record.login
            or record.auth_headers
            or record.auth_query
            or record.auth_cookies
            or record.oauth
            or record.dynamic_token
            or record.digest
        ):
            warnings.append(
                "No credentials were provided — the authenticated-vs-unauthenticated "
                "coverage comparison was skipped, and anything behind a login was not "
                "reached. Provide a login or auth token to scan authenticated surface."
            )
        inc = record.incremental_summary
        if inc:
            counts = inc.get("counts") or {}
            left = int((record.inputs_left_out or {}).get("inputs_unchanged") or 0)
            carried = len(inc.get("carried_findings") or [])
            again = int((record.inputs_left_out or {}).get("inputs_unchanged_untested") or 0)
            if inc.get("untrusted"):
                warnings.append(
                    f"Changed pages only, compared with scan {inc.get('of')}: every page "
                    f"was attacked, because {inc['untrusted']}, so it cannot say which of "
                    "its pages' inputs it tested.")
            else:
                warnings.append(
                    f"Changed pages only, compared with scan {inc.get('of')}: "
                    f"{counts.get('new', 0)} new and {counts.get('changed', 0)} changed "
                    f"page(s) were attacked; {inc.get('unchanged_pages', 0)} unchanged "
                    f"page(s) were crawled and passively checked but their {left} input(s) "
                    "were not attacked."
                    + (f" {again} input(s) on unchanged pages were attacked anyway: scan "
                       f"{inc.get('of')} never tested them (it stopped first, or its policy "
                       "left them out)." if again else "")
                    + (f" {carried} open finding(s) of scan {inc.get('of')} on those pages "
                       "are carried, not re-tested, and are never called fixed by this scan."
                       if carried else "")
                    + " A page counts as unchanged when its inputs are: code that changed "
                    "behind the same inputs is not re-tested, so run a full scan regularly.")
        access_checks = ("idor-bola", "vertical-privilege-escalation")
        tested = record.access_tested or {}
        signed_in = [o for o in record.identity_outcomes or [] if o.get("signed_in")]
        includes_idor = self._policy_includes(record, ids=("idor-bola",))
        if signed_in and includes_idor and all(o.get("shares_data") for o in signed_in):
            warnings.append(
                "Every other account is marked as sharing the main account's data, so the "
                "IDOR/BOLA check asked none of them for its objects. Add an account that "
                "should not see them (another customer or tenant) to test it.")
        elif signed_in and tested.get("objects") == 0 and includes_idor:
            several = [p for p in tested.get("id_paths") or [] if p.count("{id}") > 1]
            warnings.append(
                "Other accounts signed in, but the IDOR/BOLA check found no object "
                "reference to ask them for: none in a query string, a form or JSON field, "
                "an API definition's path, or a page path with one identifier in it."
                + (f" Pages with several identifiers in their path ({', '.join(several[:3])})"
                   " are not tested: which one names the object is a guess."
                   if several else ""))
        if any(o.get("level") == "lower" for o in signed_in) and tested.get(
                "privileged_pages") == 0 and self._policy_includes(
                record, ids=("vertical-privilege-escalation",)):
            warnings.append(
                "The privilege-escalation check found no page the app offers the main "
                "account and hides from the less-privileged accounts, so it asked them "
                "for none. If they see the same menus and are refused inside the page, "
                "that refusal was not tested.")
        failed = [o for o in record.identity_outcomes or [] if not o.get("signed_in")]
        if failed and self._policy_includes(record, ids=access_checks):
            from detection.identities import joined

            names = joined([o["label"] for o in failed])
            reasons = (failed[0]["detail"] if len(failed) == 1 else
                       "; ".join(f"{o['label']}: {o['detail']}" for o in failed if o["detail"]))
            signed = [o for o in record.identity_outcomes or [] if o.get("signed_in")]
            warnings.append(
                f"The other account{'s' if len(failed) > 1 else ''} {names} could not sign in"
                + (f" ({reasons})" if reasons else "") + ", so "
                + ("the IDOR and privilege-escalation checks ran without "
                   + ("them" if len(failed) > 1 else "it") + "."
                   if signed else
                   "the IDOR and privilege-escalation checks did not run at all.")
            )
        # Categories no automated DAST can prove on its own — stated explicitly so a
        # clean report is not mistaken for full coverage of them. These require manual,
        # human-driven testing.
        warnings.extend(
            text for text, scope in zip(_MANUAL_ONLY_COVERAGE, _manual_only_scope(), strict=True)
            if self._policy_includes(record, ids=tuple(scope))
        )
        return warnings

    def oast_status(self, record: ScanRecord) -> dict[str, Any]:
        """Whether out-of-band checks can work for this scan: a collaborator is
        configured, and the target can reach it (a remote target cannot call back
        to a localhost collaborator)."""
        target_host = (host_of(record.seed_url) or "").lower()
        oast_host = (host_of(self.oast_base_url) or "").lower()
        configured = bool(self.oast_base_url and oast_host)
        reachable = configured and not (
            target_host not in _LOCAL_OAST_HOSTS and oast_host in _LOCAL_OAST_HOSTS
        )
        return {
            "configured": configured,
            "reachable_by_target": reachable,
            "base_url_host": oast_host,
        }

    # -------------------------------------------------------------- campaigns
    def create_campaign(
        self, name: str, client: str, authorized_by: str, scan_ids: list[str],
        owner: str | None = None, workspace_id: str | None = None,
    ) -> dict:
        """Group already-created scans into one named client engagement."""
        campaign_id = uuid.uuid4().hex
        self.repo.create_campaign(
            campaign_id, name, client, authorized_by, scan_ids, _utcnow(),
            owner=owner, workspace_id=workspace_id,
        )
        self.audit.record(
            "campaign.created", target=client or None, campaign_id=campaign_id,
            name=name, scan_count=len(scan_ids), authorized_by=authorized_by, actor=owner,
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
        baseline_partial = False
        carried_on = (current.get("retest_of") or current.get("continues")
                      or current.get("incremental_of"))
        if baseline_id is None and carried_on:
            # A retest, a continuation or a changed-pages-only scan is judged against
            # the scan it carries on.
            baseline_id = carried_on
        if baseline_id is None:
            baseline_id = self._auto_baseline(current)
            if baseline_id is None:
                # No finished scan of the target before this one: the latest that
                # stopped early still says what was seen before (unchanged, not new and
                # not "regressed"), and is labelled as unfinished.
                baseline_id = self._auto_baseline(current, statuses=("stopped",))
                baseline_partial = baseline_id is not None
        baseline_findings = self.repo.get_findings(baseline_id) if baseline_id else []
        current_findings = self.repo.get_findings(scan_id)
        current_fps = list({f.fingerprint for f in current_findings})
        # A fingerprint closed as fixed *before this scan ran* that shows up again
        # has regressed. A verdict written after the scan says nothing about it.
        cur_time = current.get("started_at") or current.get("created_at")
        previously_fixed: set[str] = set()
        for fp, t in (self.repo.get_triage_map(current_fps) if current_fps else {}).items():
            if t.get("status") != "fixed":
                continue
            updated = t.get("updated_at")
            if cur_time is None or updated is None or updated <= cur_time:
                previously_fixed.add(fp)
        # Fingerprints seen in any earlier scan of this target (other than the
        # baseline): one missing from the baseline but known before came back.
        known: set[str] = set()
        created = current.get("created_at")
        for s in self.repo.list_scans():
            if s["id"] in {scan_id, baseline_id} or s.get("target") != current.get("target"):
                continue
            t = s.get("created_at")
            if created is not None and t is not None and t >= created:
                continue
            # In the current shape: an older scan listed host-wide conditions once per
            # page, under fingerprints no current finding has.
            known.update(f.fingerprint for f in normalize(self.repo.get_findings(s["id"])))
        # A scan that did not finish (time limit, a stop, a budget, a lost session)
        # can't say a baseline finding is fixed — only that it didn't get to it. The
        # same test every report's completeness reads.
        complete = scan_completeness(current.get("status"), current.get("result")).complete
        # A scan that finished but tested less than the baseline (a narrower
        # configuration, or it never reached the finding's page or input) can't call
        # a baseline finding fixed either (reports/comparability.py).
        baseline_row = self.repo.get_scan(baseline_id) if baseline_id else None
        compare = comparability(current, baseline_row)
        retest = Retest.of(current, self.repo.get_inputs(scan_id),
                           self.repo.get_inputs(baseline_id) if baseline_id else [])
        return compute_diff(
            baseline_findings,
            current_findings,
            current_scan_id=scan_id,
            baseline_scan_id=baseline_id,
            previously_fixed=previously_fixed,
            known_fingerprints=known,
            current_complete=complete,
            retested=retest.reached,
            not_comparable=compare["not_comparable"],
            coverage_collapsed=compare["collapsed"],
            baseline_partial=baseline_partial,
        )

    def api_contract_drift(self, record: ScanRecord) -> dict | None:
        """Which operations the API gained or lost since the last scan of this target.

        OWASP API9 is about inventory: the endpoints nobody remembers deploying are
        the ones nobody reviews. A scan that knows the contract changed can say which
        routes are new — and a "clean" result from before those routes existed is not
        evidence about them.

        Read from the previous scan's coverage table rather than a stored operation
        list, because the coverage table already records exactly one row per declared
        operation. Returns None when there is nothing to compare against.
        """
        if not record.imported_operations:
            return None
        current = self.repo.get_scan(record.id)
        baseline_id = self._auto_baseline(current) if current is not None else None
        if baseline_id is None:
            return None
        previous = self.repo.get_scan(baseline_id) or {}
        previous_coverage = ((previous.get("result") or {}).get("api_coverage")) or {}
        previous_ops = {
            str(e.get("operation"))
            for e in previous_coverage.get("endpoints") or []
            if e.get("operation")
        }
        if not previous_ops:
            return None  # the baseline was not an API scan; nothing to compare
        current_ops = {op.key for op in record.imported_operations}
        added = sorted(current_ops - previous_ops)
        removed = sorted(previous_ops - current_ops)
        if not added and not removed:
            return None
        previous_summary = (previous.get("result") or {}).get("api_definition") or {}
        return {
            "baseline_scan_id": baseline_id,
            "previous_digest": previous_summary.get("digest"),
            "current_digest": record.definition_digest,
            "added": added,
            "removed": removed,
        }

    def _auto_baseline(
        self, current: dict, statuses: tuple[str, ...] = ("completed",)
    ) -> str | None:
        """The most recent completed scan of the same target that finished before this
        one (or, with ``statuses``, one in those states). Used as the default diff
        baseline."""
        target = current.get("target")
        cur_id = current["id"]
        cur_time = current.get("finished_at") or current.get("created_at")
        best_id: str | None = None
        best_time = None
        for s in self.repo.list_scans():
            if s["id"] == cur_id or s.get("target") != target or s.get("status") not in statuses:
                continue
            if s.get("retest_of") or s.get("continues") or s.get("incremental_of"):
                continue  # it re-ran part of a scan: no baseline for a whole one
            t = s.get("finished_at") or s.get("created_at")
            if cur_time is not None and t is not None and t >= cur_time:
                continue  # only strictly-earlier scans
            if best_id is None or (t is not None and (best_time is None or t > best_time)):
                best_id, best_time = s["id"], t
        return best_id

    # ------------------------------------------------------- scan windows
    def hold_for_window(self, record: ScanRecord, now: datetime | None = None) -> bool:
        """Park a scan whose window is closed: status "waiting" until it opens, when
        the scheduler tick releases it (``release_waiting_scans``). False when it may
        run now."""
        window = ScanWindow.from_dict(record.window)
        now = now or _utcnow()
        if window is None or window.is_open(now):
            return False
        opens = window.next_open(now)
        record.status = "waiting"
        record.result = {"phase": "waiting", "not_before": opens.isoformat(),
                         "window": window.describe()}
        self.repo.update_scan(record.id, status="waiting", result=record.result)
        self.audit.record("scan.waiting", scan_id=record.id, target=record.target,
                          not_before=opens.isoformat())
        return True

    def release_waiting_scans(self, now: datetime | None = None) -> list[ScanRecord]:
        """Waiting scans whose window has opened, marked queued, to be dispatched."""
        now = now or _utcnow()
        released: list[ScanRecord] = []
        for d in self.repo.list_scans():
            if d.get("status") != "waiting":
                continue
            raw = (d.get("result") or {}).get("not_before")
            try:
                due = raw is None or datetime.fromisoformat(str(raw)) <= now
            except ValueError:
                due = True
            if not due:
                continue
            self.repo.update_scan(d["id"], status="queued")
            record = self.load_scan_for_run(d["id"])
            if record is not None:
                record.status = "queued"
                released.append(record)
        return released

    def _window_left(self, record: ScanRecord, reserve: float = _WINDOW_RESERVE_S) -> float:
        """Seconds until the scan's window closes, less ``reserve`` for re-verification
        and the result; infinity when it has no window. Records when it closes."""
        window = ScanWindow.from_dict(record.window)
        now = _utcnow()
        closes = window.closes_at(now) if window is not None else None
        if closes is None:
            return float("inf")
        record.window_closes_at = closes
        return max(0.0, (closes - now).total_seconds() - reserve)

    def same_scan_kwargs(self, old: ScanRecord, owner: str | None) -> dict[str, Any]:
        """What a rerun, retest or continuation of ``old`` starts with: its target,
        settings and credentials. Destructive checks are not carried over by a rerun
        or retest (opted into again); a continuation keeps them (it is the same scan)."""
        return {
            "max_depth": old.max_depth, "max_pages": old.max_pages, "active": old.active,
            "dynamic": old.dynamic, "profile": old.profile,
            "auth_headers": old.auth_headers, "auth_query": old.auth_query,
            "auth_cookies": old.auth_cookies, "login": old.login, "digest": old.digest,
            "oauth": old.oauth, "dynamic_token": old.dynamic_token,
            "secondary_login": old.secondary_login, "personas": old.personas,
            "api_definition": old.api_definition,
            "saved_target_id": old.saved_target_id, "owner": owner,
            "workspace_id": old.workspace_id, "rate_limit_rps": old.rate_limit_rps,
            "speed": old.speed, "window": old.window, "exclude_paths": old.exclude_paths,
            "additional_origins": old.additional_origins,
        }

    def has_work_left(self, scan: dict) -> bool:
        """Whether a stopped scan left inputs or passes unfinished."""
        result = scan.get("result") or {}
        if result.get("inputs_untested"):
            return True
        return any(p.get("state") != "done" for p in result.get("passes") or [])

    def create_continuation(self, scan_id: str, owner: str | None) -> ScanRecord:
        """A scan that carries on what ``scan_id`` did not finish (``_continue_plan``):
        same target, settings, login and window. Waits for its window if closed."""
        old = self.load_scan_for_run(scan_id)
        if old is None:
            raise KeyError(scan_id)
        kwargs = self.same_scan_kwargs(old, owner)
        record = self.create_scan(old.seed_url, **kwargs, continues=scan_id,
                                  allow_destructive=old.allow_destructive)
        self.audit.record("scan.continued", scan_id=record.id, continues=scan_id,
                          target=record.target, actor=owner)
        return record

    def _continue_in_next_window(self, record: ScanRecord) -> None:
        """A scan its window closed on, with ``continue_next``: queue a continuation
        for the next opening. Never fails the scan."""
        if not record.window_cut or record.status != "stopped":
            return
        if not (record.window or {}).get("continue_next", True):
            return
        try:
            if not self.has_work_left(self.repo.get_scan(record.id) or {}):
                return
            follow = self.create_continuation(record.id, record.owner)
            self.hold_for_window(follow)
        except Exception as exc:  # noqa: BLE001 — the stopped scan is saved and done
            self.audit.record("scan.continue_failed", scan_id=record.id,
                              error=f"{type(exc).__name__}: {exc}")

    def _continue_plan(self, record: ScanRecord) -> bool:
        """Turn a continuation into a scan of what its source did not finish: the
        inputs its active pass did not reach, on the pages it found, with no crawl.
        A source stopped during the crawl (no pages recorded) is scanned in full
        again. False when nothing is left."""
        source_id = record.continues or ""
        source = self.repo.get_scan(source_id) or {}
        result = source.get("result") or {}
        endpoints = [str(u) for u in result.get("endpoints_tested") or []]
        unfinished = [str(p.get("pass")) for p in result.get("passes") or []
                      if p.get("state") != "done"]
        if not endpoints:
            record.continue_summary = {"of": source_id, "mode": "full",
                                       "reason": "it stopped before its crawl finished"}
            return True
        untested = {tuple(k) for k in result.get("inputs_untested") or []
                    if isinstance(k, list | tuple) and len(k) == 3}
        inputs = [i for i in self.repo.get_inputs(source_id)
                  if (canonical_endpoint(i.url), str(i.location), i.name) in untested]
        if not inputs and not (set(unfinished) - {"active"}):
            return False
        record.imported_inputs = inputs
        record.imported_endpoints = endpoints
        record.continue_summary = {"of": source_id, "mode": "rest", "inputs": len(inputs),
                                   "pages": len(endpoints), "unfinished_passes": unfinished}
        return True

    # ------------------------------------------------- changed pages only
    @staticmethod
    def page_signatures(endpoints: Iterable[str],
                        inputs: Iterable[InjectableInput]) -> dict[str, str]:
        """Each page's input signature: a hash of the (method, location, name) of the
        inputs found on it, by canonical endpoint. Two scans' signatures differing is
        what "this page changed" means to a changed-pages-only scan. A page whose code
        changed behind the same inputs keeps its signature: the report says so."""
        by_page: dict[str, set[str]] = {canonical_endpoint(str(u)): set() for u in endpoints}
        for inp in inputs:
            by_page.setdefault(canonical_endpoint(inp.url), set()).add(
                f"{(inp.method or 'GET').upper()}|{inp.location}|{inp.name}")
        return {page: hashlib.sha256("\n".join(sorted(keys)).encode()).hexdigest()[:16]
                for page, keys in by_page.items()}

    def _incremental_plan(self, record: ScanRecord) -> bool:
        """Load the page signatures of the scan a changed-pages-only scan compares with,
        and the inputs that scan never attacked. False when it recorded no pages
        (stopped before its crawl, or a retest)."""
        source_id = record.incremental_of or ""
        source = self.repo.get_scan(source_id) or {}
        result = source.get("result") or {}
        endpoints = result.get("endpoints_tested") or []
        if not endpoints:
            return False
        record.incremental_baseline = self.page_signatures(
            endpoints, self.repo.get_inputs(source_id))
        record.incremental_unattacked, record.incremental_untrusted = (
            self._unattacked(source) if record.active else (frozenset(), ""))
        return True

    @staticmethod
    def _unattacked(source: dict) -> tuple[frozenset[tuple[str, str, str]], str]:
        """The inputs ``source`` found but did not attack: the ones its active pass did
        not reach (it was stopped, or ran out of time) and the ones its policy left out.
        A page whose inputs are the same is still not "unchanged" for these: nothing
        tested them. Returns ``(keys, "")``, or ``(∅, reason)`` when the scan cannot
        say which inputs it attacked — then every page is attacked again."""
        result = source.get("result") or {}
        if source.get("incremental_of") or result.get("inputs_unchanged_pages"):
            return frozenset(), "it was itself a changed-pages scan"
        if result.get("inputs_left_out_overflow"):
            return frozenset(), "it left out more inputs than it recorded"
        if result.get("inputs_untested_overflow"):
            return frozenset(), "it stopped with more inputs untested than it recorded"

        def keys(name: str) -> set[tuple[str, str, str]]:
            return {(str(k[0]), str(k[1]), str(k[2])) for k in result.get(name) or []
                    if isinstance(k, list | tuple) and len(k) == 3}

        untested = keys("inputs_untested")
        active = next((p for p in result.get("passes") or []
                       if isinstance(p, dict) and p.get("pass") == "active"), None)
        if active is None:
            return frozenset(), "it recorded no active pass"
        if active.get("state") != "done" and not untested:
            return frozenset(), "its active pass did not finish and recorded no untested inputs"
        return frozenset(untested | keys("inputs_left_out")), ""

    def _unchanged_pages(self, record: ScanRecord, inputs: list[InjectableInput],
                         endpoints: list[str]) -> Unchanged:
        """The pages whose inputs are the same as in the scan this one compares with,
        less the inputs that scan never attacked (``_unattacked``); records what changed
        and which open findings are carried, not re-tested."""
        base = record.incremental_baseline or {}
        now = self.page_signatures(endpoints, inputs)
        same = frozenset(p for p, sig in now.items() if base.get(p) == sig)
        unchanged = frozenset() if record.incremental_untrusted else same
        unattacked = record.incremental_unattacked
        again = [i for i in inputs if canonical_endpoint(i.url) in unchanged
                 and (canonical_endpoint(i.url), str(i.location), i.name) in unattacked]
        changed = sorted(p for p, sig in now.items() if p in base and base[p] != sig)
        new = sorted(p for p in now if p not in base)
        gone = sorted(p for p in base if p not in now)
        source_id = record.incremental_of or ""
        carried = [f for f in self.open_findings(source_id)
                   if f.param and canonical_endpoint(f.target_url) in unchanged
                   and (canonical_endpoint(f.target_url), str(f.location or ""), f.param)
                   not in unattacked]
        record.incremental_summary = {
            "of": source_id, "pages": len(now), "unchanged_pages": len(unchanged),
            "counts": {"changed": len(changed), "new": len(new), "gone": len(gone)},
            "changed_pages": changed[:50], "new_pages": new[:50], "gone_pages": gone[:50],
            # Inputs on unchanged pages that the compared scan never attacked, so this
            # one did; and, when it could not tell, why every page was attacked.
            "untested_before": {"inputs": len(again),
                                "pages": len({canonical_endpoint(i.url) for i in again})},
            "untrusted": record.incremental_untrusted,
            "carried_findings": [
                {"fingerprint": f.fingerprint, "check_id": f.check_id, "title": f.title,
                 "severity": str(f.severity), "url": f.target_url, "param": f.param}
                for f in carried[:200]],
        }
        return Unchanged(pages=unchanged, attack_anyway=unattacked)

    # --------------------------------------------------------------- retests
    def open_findings(self, scan_id: str) -> list[Finding]:
        """The scan's findings that triage has not closed (new or confirmed), in the
        current fingerprint shape."""
        from reports.trends import OPEN_STATUSES

        findings = normalize(self.repo.get_findings(scan_id))
        triage = self.repo.get_triage_map([f.fingerprint for f in findings]) if findings else {}
        return [f for f in findings
                if str((triage.get(f.fingerprint) or {}).get("status", "new")) in OPEN_STATUSES]

    def _retest_plan(self, record: ScanRecord) -> bool:
        """Turn a retest record into a scan of only its open findings: their checks
        (a policy of just those), their inputs and pages (no crawl). Returns False when
        nothing is left to retest.

        A retest is an ordinary scan in every other way: the same target, login and
        session keeping, verification and evidence gate. Its diff against the scan it
        retests then says which findings did not reproduce, and only where their check
        ran and their page and input were tested (reports/comparability.py)."""
        from detection.catalog import entry_for_finding
        from scanner.inputs import InputLocation as _Loc

        source = record.retest_of or ""
        open_ = self.open_findings(source)
        if not open_:
            return False
        checks: set[str] = set()
        cannot: list[dict[str, str]] = []
        saved = {(canonical_endpoint(i.url), str(i.location), i.name): i
                 for i in self.repo.get_inputs(source)}
        inputs: dict[tuple[str, str, str], InjectableInput] = {}
        endpoints: list[str] = [record.seed_url]
        for f in open_:
            entry = entry_for_finding(f.check_id)
            if entry is None:
                cannot.append({"fingerprint": f.fingerprint, "check_id": f.check_id,
                               "reason": "no scan check reports this kind of finding"})
                continue
            checks.add(entry.id)
            pages = [f.target_url, *((f.evidence or {}).get("affected_urls") or [])]
            if f.transaction is not None:
                pages.append(f.transaction.url)
            endpoints.extend(str(u) for u in pages if u)
            if not (f.param and f.location):
                continue
            key = (canonical_endpoint(f.target_url), str(f.location), f.param)
            if key in inputs:
                continue
            found = saved.get(key)
            if found is None:
                try:
                    location = _Loc(str(f.location))
                except ValueError:
                    continue  # dns, tls, cloud: not an input
                found = InjectableInput(url=f.target_url, method=f.method or "GET",
                                        location=location, name=f.param, example_value="")
            inputs[key] = found
        record.policy = scan_policies.Policy(
            id="retest", name="Retest of open findings",
            description=f"The checks of scan {source}'s open findings, on their pages "
            "and inputs only.",
            group=scan_policies.GENERAL, checks=frozenset(checks),
        )
        record.imported_inputs = list(inputs.values())
        record.imported_endpoints = list(dict.fromkeys(endpoints))
        record.retest_summary = {
            "of": source, "open_findings": len(open_), "checks": sorted(checks),
            "inputs": len(inputs), "pages": len(record.imported_endpoints),
            "cannot_retest": cannot,
        }
        return True

    def _apply_retest_outcomes(self, record: ScanRecord) -> None:
        """After a completed retest: a finding that did not reproduce, where the retest
        really tested it, is fixed; one that did is confirmed. Anything the retest
        could not reach keeps its verdict. Recorded in each finding's history as a
        retest outcome. Never fails the scan."""
        if not record.retest_of or record.status != "completed":
            return
        try:
            diff = self.compute_scan_diff(record.id, baseline_id=record.retest_of)
            if diff is None:
                return
            note = f"retest {record.id}"
            for f in diff.fixed:
                self.repo.append_retest_outcome(f.fingerprint, "absent")
                self.set_triage(f.fingerprint, "fixed", note=f"{note}: did not reproduce",
                                updated_by="retest")
            for f in [*diff.unchanged, *diff.regressed]:
                self.repo.append_retest_outcome(f.fingerprint, "still_present")
                self.set_triage(f.fingerprint, "confirmed", note=f"{note}: reproduced",
                                updated_by="retest")
            if record.result is not None:
                record.result["retest_outcome"] = {
                    "fixed": len(diff.fixed),
                    "still_present": len(diff.unchanged) + len(diff.regressed),
                    "not_retested": len(diff.not_retested),
                }
                self.repo.update_scan(record.id, result=record.result)
        except Exception as exc:  # noqa: BLE001 — the scan itself is saved and done
            self.audit.record("scan.retest_outcome_failed", scan_id=record.id,
                              error=f"{type(exc).__name__}: {exc}")

    def _single_retest_refusal(self, finding: Finding, host: str,
                               active_ids: set[str]) -> str | None:
        """Why this one-finding retest cannot reproduce the conditions the finding was
        found in, or None. It sends one check's probes with no credentials, so a
        finding behind a login, or one a site-wide, multi-page or post-scan check
        reports, would come back absent and be closed as fixed while still there."""
        from detection.catalog import PASSIVE, entry_for_finding

        entry = entry_for_finding(finding.check_id)
        if entry is None or not (finding.check_id in active_ids or PASSIVE in entry.stages):
            stage = "/".join(entry.stages) if entry is not None else "non-check"
            return (f"a {stage} finding is retested by re-running its check across the "
                    "site with the scan's login: use Retest open findings on the scan "
                    "that found it")
        holders = [
            s for s in self.repo.list_scans()
            if (s.get("target") or host_of(s.get("seed_url") or "")) == host
            and finding.fingerprint in {f.fingerprint for f in normalize(
                self.repo.get_findings(s["id"]))}
        ]
        if holders and all((s.get("result") or {}).get("authenticated") for s in holders):
            return ("found while signed in, and this retest sends no credentials, so its "
                    "absence would mean nothing: use Retest open findings on the scan "
                    "that found it")
        return None

    async def retest_finding(self, fingerprint: str, actor: str = "") -> dict | None:
        """Re-run the exact check for a finding and update its status: 'fixed' if it
        no longer reproduces, 'confirmed' if it does. Returns None if unknown.

        Retest sends real traffic, so it goes through the same scope+authorization
        gate; if the target is no longer in scope/authorized it is refused, not run.
        """
        target = find_fingerprint(self.repo.list_all_findings(), fingerprint)
        if target is None:
            return None
        previous = self.repo.get_triage_map([fingerprint]).get(fingerprint, {})
        host = host_of(target.target_url)
        if not self.scope.evaluate(target.target_url).allowed or not self.scope.is_authorized(
            host or ""
        ):
            return {"fingerprint": fingerprint, "retested": False,
                    "reason": "target out of scope or not authorized"}

        engine = build_default_engine(oast=self.oast)
        active_by_id = {c.check_id: c for c in engine.active_checks}
        refusal = self._single_retest_refusal(target, host or "", set(active_by_id))
        if refusal:
            return {"fingerprint": fingerprint, "retested": False, "reason": refusal}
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
                    # passive finding (e.g. security-headers): refetch + re-inspect. A
                    # host-level finding's target is the host root, which need not show
                    # the condition; refetch the page that proved it.
                    pages = (target.evidence or {}).get("affected_urls") or []
                    url = (target.transaction.url if target.transaction is not None
                           else (pages[0] if pages else target.target_url))
                    probe = ProbeRequest("GET", url, marker="retest")
                    res = await executor.send(probe)
                    if res.ok and res.transaction is not None:
                        for check in engine.passive_checks:
                            results += check.inspect(res.transaction)
        except ScopeError as exc:
            self.repo.append_retest_outcome(fingerprint, "error", detail=exc.reason)
            return {"fingerprint": fingerprint, "retested": False, "reason": exc.reason}
        except Exception as exc:  # noqa: BLE001 — record the failed probe, then surface it
            self.repo.append_retest_outcome(
                fingerprint, "error", detail=f"{type(exc).__name__}: {exc}"
            )
            raise

        # Compare in both shapes: the checks emit raw per-page findings, and a finding
        # stored since host-level reporting carries the normalised fingerprint (host
        # root, subject), while one stored before it carries the raw one. Raw only
        # would call every host-level finding "fixed" on its first retest.
        found = {f.fingerprint for f in results} | {f.fingerprint for f in normalize(results)}
        still_present = fingerprint in found
        self.repo.append_retest_outcome(
            fingerprint, "still_present" if still_present else "absent"
        )
        # A finding that was closed as fixed and comes back is a regression: re-open
        # it loudly rather than as a routine "confirmed".
        regressed = still_present and previous.get("status") == "fixed"
        status = "confirmed" if still_present else "fixed"
        note = "regression: reappeared on retest" if regressed else "auto-retest"
        self.set_triage(fingerprint, status, note=note, updated_by=actor or "retest")
        if regressed:
            self.audit.record(
                "finding.regressed", target=host, fingerprint=fingerprint, actor=actor
            )
        return {
            "fingerprint": fingerprint,
            "retested": True,
            "still_present": still_present,
            "status": status,
            "regressed": regressed,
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
        started = time.monotonic()

        def report(done: int, total: int) -> None:
            now = time.monotonic()
            if done < total and now - last["t"] < _PROGRESS_INTERVAL_S:
                return
            last["t"] = now
            self._set_phase(record, phase, phase_done=done, phase_total=total,
                            **_estimate(record, done, total, now - started), **extra)

        return report

    def launch(self, record: ScanRecord) -> None:
        task = asyncio.create_task(self.run_scan(record))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def run_scan_by_id(self, scan_id: str) -> None:
        """Worker entry point: load a persisted scan and run it.

        Refreshes scope + authorizations from the DB first, since another process
        may have changed them since this worker started. Credentials come back
        from the encrypted per-scan store (DAST_SECRET_KEY must match the API's).
        """
        d = self.repo.get_scan(scan_id)
        if d is None:
            return
        # Don't re-run a scan that already reached a terminal state (e.g. it was
        # cancelled, or the worker restarted after it finished). Arq can redeliver an
        # in-flight job on restart; this guard stops a cancelled/done scan resuming.
        if d.get("status") in {"completed", "failed", "refused", "stopped", "cancelled"}:
            return
        if d.get("status") == "cancelling":
            # Cancelled while it was still queued. Nothing has run, so there is no
            # governor to stop it; close it here, or run_scan would flip it back to
            # "running" and the cancel would be silently lost.
            now = _utcnow()
            result = {**(d.get("result") or {}), "stop_reason": "cancelled before it started"}
            self.repo.update_scan(scan_id, status="cancelled", finished_at=now, result=result)
            self.audit.record("scan.cancelled", target=d.get("target"), scan_id=scan_id)
            return
        self.scope = self._hydrate_scope()
        # Reattach the stored (encrypted) login, auth headers and OAuth client so
        # a worker runs the scan exactly as authenticated as the API accepted it.
        record = self.load_scan_for_run(scan_id)
        if record is None:
            return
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

    def delete_scan(self, scan_id: str, actor: str | None = None) -> bool:
        ok = self.repo.delete_scan(scan_id)  # also removes login + credentials
        self.scans.pop(scan_id, None)
        if ok:
            self.audit.record("scan.deleted", scan_id=scan_id, actor=actor)
        return ok

    FAILED_STATUSES = ("failed", "refused", "stopped", "cancelled")

    def clear_failed_scans(
        self, scan_ids: list[str] | None = None, actor: str | None = None
    ) -> int:
        """Delete failed/refused/stopped/cancelled scans — all of them, or only
        those among ``scan_ids`` (the caller's visible scans)."""
        if scan_ids is None:
            n = self.repo.delete_scans_by_status(list(self.FAILED_STATUSES))
        else:
            n = 0
            for scan_id in scan_ids:
                d = self.repo.get_scan(scan_id)
                if d and d.get("status") in self.FAILED_STATUSES and self.repo.delete_scan(
                    scan_id
                ):
                    self.scans.pop(scan_id, None)
                    n += 1
        if n:
            self.audit.record("scans.cleared_failed", count=n, actor=actor)
        return n

    def request_cancel(self, scan_id: str, actor: str | None = None) -> str | None:
        """Flag a running/queued scan for cancellation. Returns the new status, or
        None if the scan is unknown. Terminal scans are left as-is."""
        rec = self.repo.get_scan(scan_id)
        if rec is None:
            return None
        if rec.get("status") == "waiting":
            # Nothing is running it: cancelled at once.
            self.repo.update_scan(scan_id, status="cancelled", finished_at=_utcnow())
            self.audit.record(
                "scan.cancel_requested", target=rec.get("target"), scan_id=scan_id, actor=actor
            )
            return "cancelled"
        if rec.get("status") in {"queued", "running"}:
            self.repo.update_scan(scan_id, status="cancelling")
            self.audit.record(
                "scan.cancel_requested", target=rec.get("target"), scan_id=scan_id, actor=actor
            )
            return "cancelling"
        return rec.get("status")

    async def _identities(
        self, record: ScanRecord, stack: AsyncExitStack
    ) -> list[Identity]:
        """The other signed-in identities for the access-control checks: the older
        second account and the personas (scanner/personas.py), each with its own engine
        scoped to the same authorization gate as everything else. How each signed in
        is kept on ``record.identity_outcomes``; one that could not sign in is left out
        and the coverage warnings say so."""
        personas = scan_personas(record.secondary_login, record.personas)
        if not record.active or not personas:
            return []
        out: list[Identity] = []
        outcomes: list[dict] = []
        for persona in personas:
            outcome = {"label": persona.label, "level": persona.level,
                       "shares_data": persona.shares_data, "signed_in": False, "detail": ""}
            outcomes.append(outcome)
            try:
                if persona.login is not None:
                    engine = await stack.enter_async_context(self._engine_for(record))
                    auth = await FormLoginAuthenticator(persona.login).authenticate(engine)
                    if not auth.success:
                        outcome["detail"] = auth.detail or "the login was refused"
                        continue
                    # The keeper wants a reauthenticator, not the raw login config:
                    # handed the config, its first 401 called ``.reauthenticate`` on a
                    # dataclass and the BOLA/IDOR pass died with an AttributeError
                    # instead of logging back in.
                    prober: Prober = SessionKeeper(
                        Executor(engine), engine, FormLoginReauthenticator(persona.login))
                else:
                    engine = await stack.enter_async_context(
                        self._engine_for(record, headers=dict(persona.headers or {})))
                    prober = Executor(engine)
            except ScopeError as exc:
                outcome["detail"] = f"refused by scope: {exc.reason}"
                continue
            except Exception as exc:  # noqa: BLE001 — one account must not stop the scan
                outcome["detail"] = f"{type(exc).__name__}: {exc}"[:200]
                continue
            outcome["signed_in"] = True
            out.append(Identity(persona.label, persona.level, prober, persona.shares_data))
        record.identity_outcomes = outcomes
        return out

    async def _fetch_definition_for(
        self, record: ScanRecord, engine: GuardedHttpEngine
    ) -> None:
        """Retrieve this scan's API definition from its URL and import it.

        Runs inside the scan so the fetch goes through the same scope gate as every
        other request, and so a schedule re-reads the document every time rather than
        testing whatever was current when it was configured.
        """
        fetched = await fetch_definition(record.definition_source_url, engine)
        definition = {**(record.api_definition or {}), "content": fetched.content}
        parsed, summary = self.parse_api_definition(
            definition, record.seed_url, record.endpoint_filter
        )
        record.imported_inputs = parsed.inputs
        record.imported_endpoints = parsed.endpoints
        record.imported_operations = parsed.operations
        record.graphql_schema = parsed.graphql_schema
        record.definition_digest = fetched.digest
        record.api_summary = {
            **summary,
            "source_url": fetched.url,
            "fetched_at": _utcnow().isoformat(),
            "digest": fetched.digest,
        }
        self.audit.record(
            "scan.definition_fetched", target=record.target, scan_id=record.id,
            source_url=fetched.url, digest=fetched.digest,
            endpoints=summary.get("operations", 0),
        )

    async def _discovered_definition(
        self, record: ScanRecord, engine: GuardedHttpEngine,
        inputs: list[InjectableInput], endpoints: list[str],
    ) -> tuple[list[InjectableInput], list[str]]:
        """Ask the in-scope origins the crawl saw for the API definition they publish,
        and add what it declares to the scan (scanner.importers.discover).

        A contracts app's ``/openapi.json`` was found and reported as exposed, and its
        API tested only as far as the crawl reached (owner review, 2026-11-23). Write
        operations are tested only with destructive checks on: an uploaded definition
        asks the operator per endpoint, and a discovered one has no one to ask. Never
        fails a scan; ``DAST_DISCOVER_API_DEFINITION=0`` turns it off."""
        if os.environ.get("DAST_DISCOVER_API_DEFINITION", "1") == "0":
            return inputs, endpoints

        def allowed(url: str) -> bool:
            host = (urlsplit(url).hostname or "").lower()
            return self.scope.evaluate(url).allowed and self.scope.is_authorized(host)

        seen = [*endpoints, *(i.url for i in inputs)]
        try:
            found = await discover_definition(
                candidate_urls(record.seed_url, seen), engine, allowed)
        except ScanStopped:
            raise
        except Exception as exc:  # noqa: BLE001 — discovery only adds coverage
            self.audit.record("scan.definition_discovery_failed", target=record.target,
                              scan_id=record.id, error=f"{type(exc).__name__}: {exc}")
            return inputs, endpoints
        if found is None:
            return inputs, endpoints
        # Operations on an origin this scan was not started with are left out, like
        # any other address; say which, so the operator can name the API.
        for op in found.result.operations:
            if op.url and not allowed(op.url):
                note_linked_origin(
                    self.scope, record.seed_url, op.url, record.declared_origins_skipped)
        record.api_signouts = [op for op in found.result.operations
                               if op.url and allowed(op.url) and ends_session(op.url)]
        if record.allow_destructive:
            chosen, held = in_scope(found.result, allowed), 0
        else:
            chosen, held = read_only(found.result, allowed)
        record.imported_operations = chosen.operations
        record.graphql_schema = chosen.graphql_schema
        record.api_summary = {
            **summarize(found.format, found.result, None,
                        selected=len(chosen.operations)).to_dict(),
            "source_url": found.url,
            "discovered": True,
            "writes_held_back": held,
            "fetched_at": _utcnow().isoformat(),
        }
        self.audit.record("scan.definition_discovered", target=record.target,
                          scan_id=record.id, source_url=found.url,
                          operations=len(chosen.operations), writes_held_back=held)

        def key(i: InjectableInput) -> tuple:
            return (i.url, i.method.upper(), str(i.location), i.name)

        have = {key(i) for i in inputs}
        added = [i for i in chosen.inputs if key(i) not in have]
        return [*inputs, *added], list(dict.fromkeys([*endpoints, *chosen.endpoints]))

    async def _anonymous_prober(
        self, record: ScanRecord, stack: AsyncExitStack
    ) -> Prober | None:
        """A prober carrying **no** credentials, for checking whether endpoints the
        API definition says are protected actually are.

        It gets its own engine — fresh cookie jar, no default headers, no token — for
        the same reason the second identity does: stripping auth headers off the
        shared client would leave its session cookies behind, and the "anonymous"
        request would quietly go out authenticated. Same ScopeManager, so it is
        gated exactly like every other request.

        Only built when there is something for it to test: an active API scan whose
        definition declares authentication on at least one operation.
        """
        if not record.active or not record.imported_operations:
            return None
        if not any(op.auth for op in record.imported_operations):
            return None
        return Executor(await stack.enter_async_context(self._engine_for(record)))

    async def _dom_renderer(
        self, record: ScanRecord, stack: AsyncExitStack,
        engine: Any = None,
    ) -> PlaywrightDomRenderer | None:
        """A browser renderer for the checks that need one (DOM XSS, client storage,
        postMessage), whenever Playwright is installed. It renders inside the scan's
        session, as the crawl did.

        These checks need a browser to run the page's script, not a browser crawl:
        built only in browser mode, a scan with JavaScript rendering off skipped them
        and said nothing, and DVWA's DOM XSS page went untested (proof run,
        2026-11-16). ``DAST_BROWSER_CHECKS=0`` turns them off."""
        if not record.active or not browser_checks_enabled():
            return None
        session = self._browser_seed(record, engine) if engine is not None else None
        # An API scan's endpoints are all API calls; a web scan's are what its
        # script fetched. Neither is a page with script of its own to test.
        not_pages = list(record.api_calls)
        if record.site_type == "api":
            not_pages += list(record.imported_endpoints or [])
        renderer = PlaywrightDomRenderer(self.scope, session=session, not_pages=not_pages)
        stack.push_async_callback(renderer.aclose)
        return renderer

    @staticmethod
    def _browser_seed(record: ScanRecord, engine: Any) -> SessionSeed:
        """The session a browser needs to be as signed in as the engine.

        That session is the cookie jar plus whatever Authorization the login step
        installed on the engine — a minted dynamic token, an OAuth2 token, a Digest
        response, or a token a form login got back in JSON — and, for a browser
        login or a recorded session, the whole browser state. Only the operator's
        fixed headers lived on the record, so every other mode crawled the SPA
        logged out. The crawl and the DOM renderer both start from this."""
        headers = dict(record.auth_headers or {})
        installed = engine.default_header("Authorization")
        if installed and not any(k.lower() == "authorization" for k in headers):
            headers["Authorization"] = installed
        session = engine.browser_session
        return SessionSeed(
            headers=headers or None,
            cookies=playwright_cookies(engine.cookies.jar, record.seed_url),
            local_storage=storage_seed_from_headers(headers),
            storage_state=session.storage_state() if session else None,
            session_storage=session.session_storage if session else None,
        )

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
            cvss=cvss.PASSIVE_INTERCEPTION,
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
        """Names→values of the jar's session cookies (scanner/session_cookie.py: a CSRF,
        CDN or analytics cookie is not one, whatever its name contains)."""
        return {c.name: c.value for c in cookies.jar if c.value and is_session_cookie(c.name)}

    async def _logout_invalidation_finding(self, record: ScanRecord) -> Finding | None:
        """Logout does not invalidate the session server-side (CWE-613, WSTG-SESS-06).

        Authenticate, capture the session cookie, call logout, then **replay the old
        cookie value** (re-set into the jar even if logout cleared it client-side)
        against the protected page. If it still returns the signed-in page, the server
        never invalidated the session: a stolen or cached cookie stays valid after the
        user "logs out".

        "The signed-in page" is decided by comparison (detection/signed_in.py): the
        replay must match what the session saw before logout and differ from what an
        anonymous visitor gets. A page both see alike (an SPA shell) can't say either
        way, and a 401, a redirect or a rate limiter's 429 is not "still signed in".

        Needs a form login with a ``verify_url``, and a logout endpoint among the
        common paths on the login host that is not the host's catch-all page. With no
        logout found, nothing was tested and nothing is reported. Uses fresh engines,
        same scope+auth gate.
        """
        if not record.active or record.login is None or not record.login.login_url:
            return None
        login = record.login
        if login.browser or login.browser_state:
            return None  # an HTTP form login is what this check replays
        if not login.verify_url:
            return None  # can't judge auth state without a protected page to check
        marker = login.success_contains or ""
        try:
            async with self._engine_for(record) as engine, \
                    self._engine_for(record) as anonymous_engine:
                auth = await FormLoginAuthenticator(login).authenticate(engine)
                if not auth.success:
                    return None
                old_session = self._session_cookie_values(engine.cookies)
                # A login that answered with a token (a JSON API) has no session cookie:
                # the token is the session, and a stateless one may outlive sign-out (a
                # contracts API honoured it 30 minutes past logout; owner review,
                # 2026-11-23). It was not tested at all.
                old_bearer = None if old_session else engine.default_header("Authorization")
                if not old_session and not old_bearer:
                    return None  # no session to test
                before = _as_tx(await engine.get(login.verify_url), login.verify_url)
                anonymous = _as_tx(
                    await anonymous_engine.get(login.verify_url), login.verify_url
                )
                if not views_differ(before, anonymous, marker):
                    return None  # signed in and signed out look alike: inconclusive

                logout_url = (await self._invoke_logout(engine, login) if old_session
                              else await self._invoke_api_logout(engine, record, login))
                if logout_url is None:
                    return None  # no logout endpoint found: logout was never tested

                # Replay the captured session value, overriding any client-side clear.
                host = urlsplit(login.verify_url).hostname or ""
                for name, value in old_session.items():
                    engine.cookies.set(name, value, domain=jar_domain(host), path="/")
                if old_bearer:
                    engine.set_default_header("Authorization", old_bearer)
                after = _as_tx(await engine.get(login.verify_url), login.verify_url)
                verdict = signed_in_view(
                    after, signed_in=before, anonymous=anonymous, marker=marker
                )
                if verdict is not True:
                    return None  # invalidated, or the replay can't say
        except ScopeError:
            raise

        if old_bearer:
            return self._token_outlives_logout(login, logout_url, old_bearer, anonymous, after)
        return Finding(
            check_id="logout-not-invalidated",
            title="Logout does not invalidate the server-side session",
            severity=Severity.MEDIUM,
            confidence=0.85,
            cwe="CWE-613",
            cvss=cvss.STOLEN_SESSION_REUSE,
            target_url=login.verify_url,
            location="session",
            method="GET",
            owasp="A07:2021 Identification and Authentication Failures",
            evidence={
                "note": "The session cookie captured before logout still returned the "
                "signed-in page after logout was called, and that page differs from what "
                "an anonymous visitor gets. The server did not invalidate the session, so "
                "a stolen or cached cookie remains valid.",
                "session_cookies": sorted(old_session),
                "logout_url": logout_url,
                "anonymous_status": anonymous.status_code,
                "replay_status": after.status_code,
            },
            remediation=(
                "Invalidate the session server-side on logout (destroy the session "
                "record / rotate the identifier), not only by clearing the client "
                "cookie. Enforce absolute and idle timeouts as defence in depth."
            ),
            transaction=after,
        )

    #: Where APIs commonly put sign-out, called with POST (the usual verb for it).
    _API_LOGOUT_PATHS = ("/auth/logout", "/api/auth/logout", "/api/v1/auth/logout",
                         "/v1/auth/logout", "/logout", "/api/logout", "/auth/signout")

    async def _invoke_api_logout(self, engine: GuardedHttpEngine, record: ScanRecord,
                                 login) -> str | None:  # type: ignore[no-untyped-def]
        """Sign the token's session out: the sign-out operation the API's definition
        declares (with its own method), else a common API sign-out path with POST.
        Returns "METHOD url" of the first one that accepts the call, or None.

        Only ever the scanner's own fresh session, as the cookie variant does."""
        declared = [(op.method.upper(), op.url) for op in
                    [*(record.imported_operations or []), *record.api_signouts]
                    if op.url and ends_session(op.url)]
        roots = dict.fromkeys(
            f"{p.scheme}://{p.netloc}" for p in
            (urlsplit(u) for u in (login.verify_url, login.login_url) if u) if p.netloc)
        common = [("POST", root + path) for root in roots for path in self._API_LOGOUT_PATHS]
        for method, url in dict.fromkeys([*declared, *common]):
            try:
                resp = await engine.request(method, url)
            except ScopeError:
                continue  # outside the scope: not ours to call
            except Exception:  # noqa: BLE001 — try the next candidate
                continue
            if resp.status_code < 400:
                return f"{method} {url}"
        return None

    @staticmethod
    def _token_outlives_logout(login, logout_url: str, token: str, anonymous,  # type: ignore[no-untyped-def]
                               after) -> Finding:  # type: ignore[no-untyped-def]
        """The bearer token captured before sign-out still opened the signed-in view."""
        lifetime = _token_seconds_left(token)
        return Finding(
            check_id="logout-not-invalidated",
            title="Access token remains valid after logout",
            severity=Severity.MEDIUM,
            confidence=0.85,
            cwe="CWE-613",
            cvss=cvss.STOLEN_SESSION_REUSE,
            target_url=login.verify_url,
            location="session",
            method="GET",
            owasp="A07:2021 Identification and Authentication Failures",
            evidence={
                "note": "The bearer token the login returned still opened the signed-in "
                "view after sign-out was called, and that view differs from what an "
                "anonymous caller gets. Sign-out did not revoke the token, so a stolen "
                "copy stays usable" + (f" for up to {lifetime // 60} more minute(s) "
                                       "(its exp claim)." if lifetime else "."),
                "token_type": "bearer",
                "logout": logout_url,
                "token_seconds_left": lifetime,
                "anonymous_status": anonymous.status_code,
                "replay_status": after.status_code,
            },
            remediation=(
                "Revoke the access token on sign-out (a server-side deny-list or session "
                "check keyed on the token's id), or keep access tokens short-lived and "
                "check a revocable session on each request. Revoking only the refresh "
                "token leaves the access token valid until it expires."
            ),
            transaction=after,
        )

    async def _invoke_logout(self, engine: GuardedHttpEngine, login) -> str | None:  # type: ignore[no-untyped-def]
        """Call the first common logout path the host really has, and return it.

        A 404 is not a logout endpoint, and neither is the page the host serves for
        every path: on an SPA host ``/logout`` returns the same shell as
        ``/dast-nonexistent-…`` and logs nobody out. None when no candidate is real.
        """
        base = login.verify_url or login.login_url
        parts = urlsplit(base)
        root = f"{parts.scheme}://{parts.netloc}"
        catch_all = None
        try:
            bogus = _as_tx(await engine.get(f"{root}{CATCH_ALL_PROBE_PATH}"), root)
            if is_application(bogus) and bogus.status_code < 400:
                catch_all = bogus
        except Exception:  # noqa: BLE001 — without a control, candidates stand on status
            pass
        candidates = [
            "/logout", "/logoff", "/signout", "/sign-out", "/log-out",
            "/account/logout", "/auth/logout", "/users/sign_out", "/api/logout",
            "/session/logout",
        ]
        for path in candidates:
            url = f"{root}{path}"
            try:
                res = _as_tx(await engine.get(url), url)
            except Exception:  # noqa: BLE001 — try the next candidate
                continue
            if res.status_code >= 400 or not is_application(res):
                continue
            if catch_all is not None and same_page(res, catch_all):
                continue  # the page every path gets, not a logout
            return url
        return None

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
        if login.browser or login.browser_state:
            return None  # compares cookies across an HTTP form login it replays
        try:
            async with self._engine_for(record) as engine:
                if login.cookies:
                    host = urlsplit(login.login_url).hostname or ""
                    for name, value in login.cookies.items():
                        engine.cookies.set(name, value, domain=jar_domain(host), path="/")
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
        return Finding(
            check_id="session-fixation",
            title="Session identifier not rotated after login",
            severity=Severity.MEDIUM,
            confidence=0.7,
            cwe="CWE-384",
            cvss=cvss.STOLEN_SESSION_REUSE,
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
        Never fatal: a probe failure reaches ``_post_pass``, which reports TLS
        configuration as not assessed.
        """
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            return []
        try:
            info = await probe_tls(self.scope, parts.hostname, parts.port or 443)
        except ScopeError:
            raise  # a scope violation must never be swallowed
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
                    cvss=cvss.WEAK_TRANSPORT if w.severity == "high" else cvss.DEPRECATED_TLS,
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
                        "cipher suites, and enable HSTS. Change it where TLS terminates: "
                        "behind a CDN or load balancer that is the edge, not the origin "
                        "server's own config."
                    ),
                )
            )
        return findings

    async def _smuggling_findings(self, record: ScanRecord) -> list[Finding]:
        """HTTP request smuggling (CWE-444) via safe CL.TE/TE.CL timing probes.

        DESTRUCTIVE — an abnormal request can disturb fragile intermediaries, so it
        runs only when the scan opts into destructive checks (audit-logged upstream).
        Uses the scope-guarded raw-socket sender. Never fatal (see ``_post_pass``).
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
        core, not in the network-free detection layer. Never fatal (see
        ``_post_pass``)."""
        host = host_of(record.seed_url) or ""
        if not host:
            return []
        result = await probe_email_security(host)
        record.dns_unresolved = list(result.unresolved)
        findings: list[Finding] = []
        for w in result.weaknesses:
            findings.append(
                Finding(
                    check_id=f"email-{w.kind}",
                    title=w.title,
                    severity=Severity.LOW,
                    confidence=0.9,
                    cwe="CWE-16",
                    cvss=cvss.MAIL_SPOOFING,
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

    async def _cloud_storage_findings(self, record: ScanRecord,
                                      findings: list[Finding] | None = None) -> list[Finding]:
        """Publicly-exposed cloud storage buckets (CWE-16) the target uses.

        Buckets live on provider hosts, not the target, so this uses the recon-layer
        prober (like CT/DNS discovery) rather than the web scope-guard. It probes the
        buckets the crawled pages, scripts and proving responses refer to, and names
        derived from the target's own domain label. Bucket names are global: a public
        bucket with a derived name nothing on the target refers to may be anyone's, so
        it is a note to confirm, not a High against the target. Read-only and never
        fatal (see ``_post_pass``)."""
        host = host_of(record.seed_url) or ""
        if not host:
            return []
        refs = set(record.storage_refs)
        for f in findings or ():
            if f.transaction is not None:
                refs |= bucket_refs(f.transaction.text)
        buckets = await probe_cloud_storage(host, referenced=refs)
        out: list[Finding] = []
        for b in buckets:
            public = b.status == "public"
            if b.referenced and not public:
                # A bucket the app loads from that refuses listing is the safe state,
                # and often a third party's: Juice Shop links GitHub's github-cloud,
                # which came back as a note about the target (proof run).
                continue
            owned = public and b.referenced
            out.append(
                Finding(
                    check_id="cloud-storage-exposure",
                    title=(
                        "Publicly listable cloud storage bucket" if owned
                        else "Publicly listable bucket with the organisation's name; "
                        "ownership not established" if public
                        else "Cloud storage bucket exists (access-controlled)"
                    ),
                    severity=Severity.HIGH if owned else Severity.INFO,
                    confidence=0.9 if owned else 0.5,
                    cwe="CWE-16",
                    cvss=cvss.REMOTE_FILE_READ if owned else cvss.INFO_DISCLOSURE,
                    target_url=b.url,
                    location="cloud",
                    method="GET",
                    owasp="A05:2021 Security Misconfiguration",
                    evidence={"provider": b.provider, "bucket": b.bucket,
                              "status": b.status, "detail": b.detail,
                              "referenced_by_target": b.referenced,
                              **({} if b.referenced else {"verification": (
                                  "Nothing the scan saw on the target refers to this "
                                  "bucket and bucket names are global, so it may belong "
                                  "to anyone: confirm the organisation owns it before "
                                  "acting on it.")})},
                    remediation=(
                        "Disable public access on the bucket (block public ACLs and "
                        "policies), enable 'Block Public Access', and serve assets through "
                        "a signed-URL/CDN layer. Confirm the bucket belongs to you."
                    ),
                )
            )
        return out

    async def _websocket_findings(self, record: ScanRecord) -> list[Finding]:
        """WebSocket security (CWE-319 / CWE-346) over endpoints the dynamic crawler
        observed. Unencrypted ws:// is judged from the URL; missing Origin validation
        is confirmed with a real cross-site handshake against authorized hosts only.
        Never fatal."""
        # A development server's live-reload socket is not the application's: it was
        # cross-site WebSocket hijacking (High) and cleartext (Medium) on a Next.js dev
        # server. The coverage warnings name it instead.
        ws_urls = [u for u in (record.discovered_websockets or [])
                   if dev_server_socket(u) is None]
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
                    cvss=cvss.CLEARTEXT_CHANNEL,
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
        probed: set[str] = set()
        for url in ws_urls:
            endpoint = ws_endpoint(url)
            host = (host_of(url) or "").lower()
            if endpoint in probed or len(probed) >= 5:
                continue
            if not host:
                continue
            # The handshake is an HTTP request like any other: scope (port, path
            # exclusions, this scan's own origins), authorization and the egress
            # policy all apply, and the socket goes to the address judged. It used
            # to check only that the host was authorized.
            try:
                await self.scope.guard_resolved(http_twin(url))
            except ScopeError:
                continue
            probed.add(endpoint)
            try:
                accepted = await probe_origin_validation(
                    url, connect_to=await pinned_address(host))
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
                        target_url=endpoint,
                        location="websocket",
                        method="GET",
                        owasp="A05:2021 Security Misconfiguration",
                        evidence={
                            "url": endpoint,
                            "note": "The server completed the WebSocket handshake for a "
                            "foreign Origin — any site can open an authenticated socket "
                            "in a victim's browser (Cross-Site WebSocket Hijacking).",
                        },
                        remediation="Validate the Origin header on the WebSocket handshake "
                        "against an allow-list and require a per-session CSRF-style token.",
                    )
                )
        return findings

    async def _mark_login_required(
        self, record: ScanRecord, findings: list[Finding]
    ) -> list[Finding]:
        """CVSS Privileges Required from evidence: each finding's request sent once
        more without credentials (detection/login_required.py). Its own engine, for
        the reason :meth:`_anonymous_prober` gives. Never fails a scan."""
        try:
            async with self._engine_for(record) as anon:
                return await mark_login_required(findings, Executor(anon))
        except Exception as exc:  # noqa: BLE001 — the scores stand as the checks set them
            self.audit.record(
                "scan.login_check_failed", target=record.target, scan_id=record.id,
                error=f"{type(exc).__name__}: {exc}",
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
        if not _carries_credentials(record) or not endpoints:
            return []
        sample = endpoints[:15]
        protected: list[str] = []
        public = 0
        try:
            async with self._engine_for(record) as anon:  # no auth carried
                for url in sample:
                    try:
                        resp = await anon.get(url)
                    except ScopeError:
                        raise
                    except Exception:  # noqa: BLE001 — unreachable endpoint, skip
                        continue
                    if needs_login(resp.status_code, resp.headers, resp.text or ""):
                        protected.append(url)
                    elif resp.status_code < 400:
                        public += 1
        except ScopeError:
            raise
        if not protected:
            return []
        return [
            Finding(
                check_id="auth-coverage-differential",
                title="Authenticated scan reached surface an unauthenticated scan cannot",
                severity=Severity.INFO,
                confidence=0.9,
                # A note about coverage: the login protected these pages, which is
                # access control working. As CWE-200 / A01 / 5.3 it became a PCI, SOC2
                # and GDPR gap, an "A01" item and a priority lead (report-claims R17,
                # R29, R9). No weakness, so no CWE, no OWASP category, no CVSS impact.
                cwe="",
                cvss=cvss.NO_IMPACT,
                target_url=record.seed_url,
                location="coverage",
                method="GET",
                owasp="",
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

    @staticmethod
    def _verify_hosts(record: ScanRecord) -> list[str]:
        """Hosts whose TLS certificate must verify: the identity provider / login
        endpoints credentials are sent to. The scan target itself stays unverified
        (staging targets routinely use self-signed certs, reported as a finding), so
        a login form on the target's own host does not make the target strict."""
        urls: list[str | None] = []
        persona_logins = [p.login for p in record.personas or []]
        for login in (record.login, record.secondary_login, *persona_logins):
            if login is not None:
                urls += [login.login_url, login.verify_url]
        if record.oauth is not None:
            urls.append(record.oauth.token_url)
        if record.dynamic_token is not None:
            urls.append(record.dynamic_token.token_url)
        if record.digest is not None:
            urls.append(record.digest.login_url)
        target = (host_of(record.seed_url) or "").lower()
        hosts = {(url_host(u) or "").lower() for u in urls}
        return sorted(h for h in hosts if h and h != target)

    def _engine_for(self, record: ScanRecord, **kwargs: Any) -> GuardedHttpEngine:
        """An HTTP engine carrying this scan's rate limit and TLS-verify hosts."""
        return GuardedHttpEngine.from_settings(
            self.scope,
            rate_limit_rps=record.rate_limit_rps,
            verify_hosts=self._verify_hosts(record),
            **kwargs,
        )

    @staticmethod
    def _counting_session_ids(
        record: ScanRecord, engine: Any, findings: list[Finding]
    ) -> list[Finding]:
        """Session cookies the target issued with counting values. Never fails a scan,
        and skips a cookie the site check already reported as predictable."""
        from detection.checks.session_token_quality import counting_session_ids

        try:
            issued = getattr(engine, "issued_session_cookies", None) or {}
            already = {f.param for f in findings if f.check_id == "session-token-entropy"
                       and (f.evidence or {}).get("issue") in {"sequential", "reused"}}
            return [f for f in counting_session_ids(issued, record.seed_url)
                    if f.param not in already]
        except Exception:  # noqa: BLE001 — an extra verdict must never fail a scan
            return []

    @staticmethod
    def _detect_stack(crawl_stack: list[dict], engine: Any, findings: list[Finding]) -> list[dict]:
        """Merge the stack evidence of one scan. Never fails a scan."""
        from scanner.stack import StackObserver

        observer = StackObserver()
        try:
            observer.merge(crawl_stack)
            observer.observe_cookies(c.name for c in engine.cookies.jar)
            for f in findings:
                tx = f.transaction
                if tx is not None:
                    # Stored Set-Cookie values are masked; the jar gave the names.
                    headers = {k: v for k, v in (tx.response_headers or {}).items()
                               if k.lower() != "set-cookie"}
                    observer.observe(headers, tx.text or "")
        except Exception:  # noqa: BLE001 — stack detection only decorates the result
            pass
        return [d.to_dict() for d in observer.detected()]

    async def _reverify_findings(
        self, record: ScanRecord, findings: list[Finding], prober: Prober
    ) -> tuple[list[Finding], dict[str, int]]:
        """Replay HIGH/CRITICAL findings once to confirm them. Never fails a scan:
        any error leaves the findings as they were."""
        stats = {"attempted": 0, "confirmed": 0}
        try:
            out = await reverify(findings, prober)
        except Exception as exc:  # noqa: BLE001 — re-verification is best-effort
            self.audit.record(
                "scan.reverify_failed", target=record.target, scan_id=record.id,
                error=f"{type(exc).__name__}: {exc}",
            )
            return findings, stats
        for before, after in zip(findings, out, strict=False):
            prior = before.evidence or {}
            ev = after.evidence or {}
            replayed = any(k in ev and k not in prior for k in ("reverified", "reverify_error"))
            if replayed:
                stats["attempted"] += 1
                if ev.get("reverified") is True:
                    stats["confirmed"] += 1
        return out, stats

    def _coverage_regression(self, record: ScanRecord) -> str | None:
        """A warning when this scan tested less than the previous completed scan of
        the same target: a narrower configuration, or pages/inputs under half. Its
        diff then lists the earlier findings it did not reach as not re-tested."""
        try:
            current = {
                "id": record.id, "target": record.target, "created_at": record.created_at,
                "finished_at": None, "active": record.active, "profile": record.profile,
                "allow_destructive": record.allow_destructive,
                "site_type": record.site_type, "result": record.result,
            }
            baseline_id = self._auto_baseline(current)
            baseline = self.repo.get_scan(baseline_id) if baseline_id else None
            compare = comparability(current, baseline)
        except Exception:  # noqa: BLE001 — a warning must never fail a scan
            return None
        reasons = [*compare["not_comparable"], *compare["collapsed"]]
        if not reasons:
            return None
        return (
            f"This scan tested less than the previous completed scan of this target "
            f"({baseline_id}): " + "; ".join(dict.fromkeys(reasons)) + ". Findings from "
            "that scan this one did not reach are listed as not re-tested, not fixed."
        )

    async def _post_pass(
        self, record: ScanRecord, budget: _PostPassBudget, name: str,
        step: Callable[[], Awaitable[Any]], default: Any,
    ) -> Any:
        """Run one post-scan step inside the shared budget.

        The steps returned nothing on any exception, so a DNS hiccup or a reset
        socket made SPF/DMARC or the TLS configuration vanish from a report that
        then read as if they had been checked (scan-reproducibility V17). Now an
        error, or running out of time, is recorded in ``record.post_pass_errors`` and
        becomes a coverage warning. A scope violation is never swallowed."""
        entry = post_scan_step(name)
        if entry is not None and not self._policy_runs(record, entry.id):
            return default  # left out by the scan's policy, and reported as such
        remaining = budget.remaining()
        if remaining <= 0:
            record.post_pass_errors.append(f"{name}: not run, the post-scan time ran out")
            return default
        try:
            return await asyncio.wait_for(step(), timeout=remaining)
        except ScopeError:
            raise
        except TimeoutError:
            record.post_pass_errors.append(f"{name}: timed out")
        except Exception as exc:  # noqa: BLE001 — recorded as not assessed, never fatal
            record.post_pass_errors.append(f"{name}: {type(exc).__name__}")
            self.audit.record("scan.post_pass_failed", scan_id=record.id, step=name,
                              error=f"{type(exc).__name__}: {exc}")
        return default

    def _interrupted_findings(self, record: ScanRecord, live: dict[str, Any]) -> list[Finding]:
        """The findings of a scan the queue killed, saved if they were not yet.

        Best-effort and synchronous: it runs while the task is being cancelled, so it
        must neither await nor raise."""
        if live.get("saved"):
            return list(record.findings or [])
        engine_det = live.get("engine")
        partial = list(record.findings or [])
        if not partial and engine_det is not None:
            try:
                partial = engine_det.collected()
            except Exception:  # noqa: BLE001 — an interrupted scan must still land
                partial = []
        if partial:
            # The same evidence gate as a finished scan (detection.provenance).
            partial = gate_by_evidence(partial)
            try:
                self.repo.save_findings(record.id, partial)
                record.findings = partial
            except Exception as exc:  # noqa: BLE001
                self.audit.record("scan.partial_save_failed", scan_id=record.id,
                                  error=f"{type(exc).__name__}: {exc}")
        return partial

    async def fetch_discovered_home(self, host: str) -> dict[str, Any] | None:
        """One GET of a discovered host's home page, for discovery's exposure score
        (api/discovery.py, reports/exposure.py ``read_answer``).

        Only for a host already authorized for scanning, and only on a scheme its scope
        rules allow: None, with nothing sent, for any other. The request goes through
        the scan scope gate and egress policy like a scan's, at the deployment's rate
        limit. HTTPS is tried first, then plain HTTP. Redirects are not followed."""
        from reports.exposure import read_answer

        host = (host or "").strip().lower().rstrip(".")
        scope = self._global_scope
        if not host or not scope.is_authorized(host):
            return None
        urls = [u for u in (f"https://{host}/", f"http://{host}/")
                if scope.evaluate(u).allowed]
        if not urls:
            return None
        checked_at = datetime.now(UTC).isoformat()
        https_failed, error = False, ""
        for url in urls:
            record = ScanRecord(id="discovery-check", seed_url=url, target=host)
            token = _SCAN_SCOPE.set(ScanScope(scope, self.scan_origins(record)))
            try:
                async with self._engine_for(record) as engine:
                    tx = _as_tx(await engine.get(url), url)
            except Exception as exc:  # noqa: BLE001 — no answer is an answer here
                https_failed = https_failed or url.startswith("https:")
                error = type(exc).__name__
                continue
            finally:
                _SCAN_SCOPE.reset(token)
            return {**read_answer(url=url, status=tx.status_code,
                                  headers=tx.response_headers or {}, body=tx.text or "",
                                  https_failed=https_failed),
                    "answered": True, "checked_at": checked_at}
        return {"url": urls[-1], "answered": False, "error": error, "checked_at": checked_at}

    async def check_sign_in(self, record: ScanRecord) -> dict[str, Any]:
        """Before a scan: sign in exactly as ``record``'s scan would, then fetch its
        check page signed in and signed out and compare the two.

        Answers the questions a scan otherwise answers an hour in: does the login
        work, and can the scan tell a signed-in page from a signed-out one? If it
        cannot, it will not notice when the session ends, and tests the rest of the
        app signed out while reporting itself authenticated. Nothing is stored; the
        login and the two fetches are all that is sent, through the same scope gate."""
        from detection.signed_in import shows_login_form, similarity, views_differ

        login = record.login
        page = (login.verify_url if login is not None and login.verify_url else None) \
            or record.seed_url
        marker = (login.success_contains or "") if login is not None else ""
        token = _SCAN_SCOPE.set(ScanScope(self._global_scope, self.scan_origins(record)))
        signed_tx = anon_tx = None
        try:
            async with self._engine_for(record, headers=record.auth_headers or None) as engine:
                for name, value in (record.auth_query or {}).items():
                    engine.set_default_query_param(name, value)
                for name, value in (record.auth_cookies or {}).items():
                    engine.set_default_cookie(name, value, domain=record.target or "")
                signed = await self._sign_in(record, engine, report_phase=False)
                if signed.authenticated:
                    signed_tx = _as_tx(await engine.get(page), page)
            async with self._engine_for(record) as anonymous:
                anon_tx = _as_tx(await anonymous.get(page), page)
            # The other accounts sign in the way the scan would sign them in, so a bad
            # password shows here rather than in the finished scan's coverage notes.
            async with AsyncExitStack() as others:
                await self._identities(record, others)
        finally:
            _SCAN_SCOPE.reset(token)

        def view(tx: HttpTransaction | None) -> dict[str, Any] | None:
            if tx is None:
                return None
            title = re.search(r"<title[^>]*>(.*?)</title>", tx.text or "", re.I | re.S)
            location = next((v for k, v in (tx.response_headers or {}).items()
                             if k.lower() == "location"), None)
            return {"status": tx.status_code,
                    "title": " ".join(title.group(1).split())[:120] if title else "",
                    "bytes": len(tx.text or ""), "login_form": shows_login_form(tx),
                    "redirect": location if 300 <= tx.status_code < 400 else None}

        differ = bool(signed_tx is not None and views_differ(signed_tx, anon_tx, marker))
        signals = []
        if login is not None and (login.login_url or "").strip():
            login_path = urlsplit(login.login_url).path or "/"
            signals.append(f"a redirect to the login page ({login_path})")
            signals.append("the login form appearing on a page that did not show it")
        signals.append("a 401 answer or a WWW-Authenticate challenge")
        own = (login.signed_out_contains or login.signed_out_redirect) if login else None
        if own:
            from scanner.http_engine.session import signed_out_by_pattern

            said = " or ".join(
                f"“{v}”" for v in (login.signed_out_contains, login.signed_out_redirect) if v)
            on_signed = (signed_tx is not None and signed_out_by_pattern(
                signed_tx, login.signed_out_contains, login.signed_out_redirect))
            on_anon = (anon_tx is not None and signed_out_by_pattern(
                anon_tx, login.signed_out_contains, login.signed_out_redirect))
            if on_signed:
                signals.append(f"your sign-out signal {said} — but the signed-in page "
                               "matches it too, so the scan would keep signing in again: "
                               "make it more specific")
            else:
                signals.append(f"your sign-out signal {said}"
                               + (" (the signed-out page matches it)" if on_anon else
                                  " (the signed-out check page does not show it; it may "
                                  "still appear on other pages)"))
        if signed.authenticated is None:
            verdict = ("This scan carries no credentials, so there is nothing to sign in "
                       "with: it will test only what anyone can reach.")
        elif not signed.authenticated:
            verdict = f"Sign-in failed: {signed.detail}"
        elif differ:
            verdict = ("Signed in. The check page looks different signed in and signed "
                       "out, so the scan will notice if the session ends and sign in again.")
        elif signed_tx is not None and not 200 <= signed_tx.status_code < 400:
            # A missing or refused check page, not two views alike: say which.
            landed = re.search(r"landed on (\S+?)\)?$", signed.detail or "")
            verdict = (f"Signed in, but the check page {page} answers {signed_tx.status_code} "
                       "to a signed-in visitor, so it cannot show whether the scan is still "
                       "signed in. Set a check page signed-in users can open"
                       + (f", such as {landed.group(1)}, where the login landed."
                          if landed else "."))
        else:
            verdict = ("Signed in, but the check page looks the same signed out. Set a check "
                       "page only signed-in users see, or text only it shows, or the scan "
                       "cannot tell when it has been signed out.")
        return {
            "signed_in": signed.authenticated, "detail": signed.detail, "page": page,
            "signed_in_view": view(signed_tx), "anonymous_view": view(anon_tx),
            "distinguishable": differ,
            "similarity": (round(similarity(signed_tx, anon_tx), 3)
                           if signed_tx is not None and anon_tx is not None else None),
            "sign_out_signals": signals, "verdict": verdict,
            "identities": list(record.identity_outcomes or []),
        }

    async def _sign_in(
        self, record: ScanRecord, engine: Any, *, report_phase: bool = True
    ) -> SignIn:
        """Sign ``engine`` in the way ``record`` says, exactly as its scan does: the
        scan runner calls this, and so does the pre-scan check (``check_sign_in``), so
        what the check reports is what the scan will get. The credential is left
        installed on ``engine``; the authenticators that can renew it are returned for
        the session keeper."""
        def phase() -> None:
            if report_phase:
                self._set_phase(record, "authenticating")

        if record.oauth is not None:
            # OAuth2 machine-to-machine: exchange credentials for a bearer token at the
            # identity provider (scope-gated like every request) and install it on the
            # engine. Kept to refresh the token when it expires mid-scan.
            phase()
            oauth_auth = OAuth2Authenticator(record.oauth)
            auth = await oauth_auth.authenticate(engine)
            return SignIn(auth.success, auth.detail, oauth=oauth_auth)
        if record.dynamic_token is not None:
            # A token minted from the API's own auth endpoint. Kept so the session
            # keeper can re-mint it on the configured interval — which is the whole
            # point: a static paste of the same token expires mid-scan and the rest of
            # the run tests a logged-out API.
            phase()
            dynamic_auth = DynamicTokenAuthenticator(
                replace(
                    record.dynamic_token,
                    cookie_domain=record.dynamic_token.cookie_domain or (record.target or ""),
                )
            )
            auth = await dynamic_auth.authenticate(engine)
            return SignIn(auth.success, auth.detail, dynamic=dynamic_auth)
        if record.login is not None:
            phase()
            auth = await FormLoginAuthenticator(record.login).authenticate(engine)
            return SignIn(auth.success, auth.detail)
        if record.auth_headers or record.auth_query or record.auth_cookies:
            # Static-token auth has no login step to fail, so without this a junk or
            # expired token scans happily, gets 401/403 everywhere and still reports
            # COMPLETED — a clean-looking result that only means "we were turned away
            # at the door". Fail loudly instead. The credential is already installed on
            # the engine, wherever it rides, so this one probe verifies all three
            # carriers.
            phase()
            detail = await self._verify_auth_headers(engine, record.seed_url)
            return SignIn(detail is None, detail or "the token was accepted")
        if record.digest is not None:
            # HTTP Digest: run the challenge-response handshake, then install the
            # credentialed Authorization header. Digest binds the response to the
            # nonce/method/URI and the engine has no per-request header hook, so the
            # installed header is computed for a GET of the seed URL — valid where the
            # server accepts nonce reuse (qop=auth); the SessionKeeper re-runs the
            # handshake on a logged-out signal.
            phase()
            digest_auth = DigestAuthenticator(record.digest)
            auth = await digest_auth.authenticate(engine)
            if auth.success:
                header = digest_auth.authorization_for("GET", record.seed_url)
                if header:
                    engine.set_default_header("Authorization", header)
            return SignIn(auth.success, auth.detail, digest=digest_auth)
        return SignIn(None, None)

    async def run_scan(self, record: ScanRecord) -> None:
        """Run ``record`` held to its own origins (:class:`ScanScope`).

        Scope and authorizations are shared by every target, so without this a
        token from this scan's login reached any other authorized app the crawl
        found a link to. Everything the scan does reads ``self.scope`` and so runs
        through the narrowed gate; whatever it is refused is reported as a blocked
        origin the operator can add."""
        await self._follow_own_redirect(record)
        token = _SCAN_SCOPE.set(ScanScope(self._global_scope, self.scan_origins(record)))
        # This scan's own concurrency, for every task the run starts (detection/wire.py).
        speed = record.speed or {}
        active_token = SCAN_ACTIVE_CONCURRENCY.set(speed.get("concurrency"))
        browser_token = SCAN_BROWSER_CONCURRENCY.set(speed.get("browser_concurrency"))
        attack_token = SCAN_ATTACK.set(None)  # _run_scan sets it once the policy is known
        unchanged_token = SCAN_UNCHANGED.set(None)  # set after the crawl, if incremental
        try:
            await self._run_scan(record)
        finally:
            SCAN_UNCHANGED.reset(unchanged_token)
            SCAN_ATTACK.reset(attack_token)
            SCAN_BROWSER_CONCURRENCY.reset(browser_token)
            SCAN_ACTIVE_CONCURRENCY.reset(active_token)
            _SCAN_SCOPE.reset(token)

    async def _run_scan(self, record: ScanRecord) -> None:
        if self.hold_for_window(record):
            return  # it reached the worker after its window closed: wait for the next
        pre_triage: dict[str, dict] | None = None
        record.status = "running"
        record.started_at = _utcnow()
        # What authorized this test, as it stands now, when the test starts.
        record.attestation = {
            "recorded_at": record.started_at.isoformat(),
            **self.attestation_for(self._scan_hosts(record)),
            "scan_origins": sorted(self.scope.origins) if isinstance(self.scope, ScanScope)
            else [],
        }
        self.repo.update_scan(record.id, status="running", started_at=record.started_at,
                              attestation=record.attestation)
        self.audit.record("scan.started", target=record.target, scan_id=record.id,
                           seed_url=record.seed_url, allow_destructive=record.allow_destructive)
        # The detection engine while it runs: a hard stop or a queue-level kill reads
        # what it had found so far from it, instead of losing the whole scan.
        live: dict[str, Any] = {"engine": None, "saved": False}
        # The target domain's other hosts, from the public certificate logs: started
        # now so the logs answer while the crawl runs, read when the result is built
        # (api/related_hosts.py). Never fails the scan.
        # Whether this scan's browsers may load the pages' own libraries from public
        # CDNs (scanner/crawler/library_cdns.py); every browser below reads it.
        library_cdns.set_enabled(library_cdn_setting.effective(self)["enabled"])
        library_used: list[str] = []
        related_lookup = asyncio.create_task(related_hosts.lookup(
            record.seed_url, enabled=related_hosts.lookup_setting(self)["enabled"],
            timeout=related_hosts.LOOKUP_TIMEOUT_SECONDS))
        try:
            if record.definition_error:
                record.status = "failed"
                record.error = f"api_definition: {record.definition_error}"
                return
            # The checks this scan may run. A schedule or saved target can outlive a
            # custom policy only if it was deleted around the refusal in the API.
            record.policy = self.resolve_policy(record.profile)
            if record.policy is None:
                record.status = "failed"
                record.error = (f"scan policy {record.profile!r} does not exist; choose "
                                "another policy for this scan")
                return
            # The policy's attack settings, for every task this run starts (reset in
            # run_scan's finally).
            SCAN_ATTACK.set(record.policy.attack)
            if record.continues and not self._continue_plan(record):
                record.status = "failed"
                record.error = (f"scan {record.continues} has nothing left to continue")
                return
            if record.incremental_of and not self._incremental_plan(record):
                record.status = "failed"
                record.error = (f"scan {record.incremental_of} recorded no pages to compare "
                                "with; run a full scan first")
                return
            if record.retest_of and not self._retest_plan(record):
                record.status = "failed"
                record.error = (f"scan {record.retest_of} has no open findings left to "
                                "retest")
                return
            # Classify the target's TLS cert up front (reported as a finding, never
            # fatal — the scan proceeds even against a self-signed/expired cert).
            tls_finding = (await self._tls_finding(record.seed_url)
                           if self._policy_runs(record, "tls-configuration") else None)
            # Why the crawl ended early, if it did — folded into the scan's stop
            # reason below so a truncated crawl reports as partial, not clean.
            crawl_stop: dict[str, str | None] = {"reason": None}
            async with self._engine_for(record, headers=record.auth_headers or None) as engine:
                # A fixed credential carried somewhere other than a header. Installed
                # on the engine once, so every probe carries it — and, for the query
                # case, merged per request rather than set as a client param, which
                # would overwrite each probe's own query string.
                for name, value in (record.auth_query or {}).items():
                    engine.set_default_query_param(name, value)
                for name, value in (record.auth_cookies or {}).items():
                    engine.set_default_cookie(name, value, domain=record.target or "")
                signed = await self._sign_in(record, engine)
                authenticated = signed.authenticated
                oauth_auth = signed.oauth
                dynamic_auth = signed.dynamic
                digest_auth = signed.digest
                if signed.failed:
                    record.status = "failed"
                    record.error = f"authentication_failed: {signed.detail}"
                    return

                # A definition given as a URL is fetched now, not when the scan was
                # created: a scheduled or CI run must test the API as it is described
                # at this moment. Failure is fatal — scanning on with no surface would
                # report "nothing found" about an API we never read.
                if record.definition_source_url and record.imported_inputs is None:
                    self._set_phase(record, "importing")
                    try:
                        await self._fetch_definition_for(record, engine)
                    except DefinitionError as exc:
                        record.status = "failed"
                        record.error = f"api_definition: {exc}"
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
                        asyncio.get_event_loop().time()
                        + min(crawl_seconds(record.speed), self._window_left(record))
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
                        # A browser login, or a session a person recorded, is a whole
                        # browser state: start the crawl inside it, and also from the
                        # page the login landed on — an app that keeps its login form
                        # at "/" shows that form to a signed-in visitor too.
                        session = engine.browser_session
                        starts: list[str] = []
                        if session is not None:
                            starts += [session.landing_url or ""]
                            if record.login is not None and record.login.verify_url:
                                starts.append(record.login.verify_url)
                        seed = self._browser_seed(record, engine)
                        crawl = await DynamicCrawler(
                            self.scope,
                            crawl_config,
                            headers=seed.headers,
                            cookies=seed.cookies,
                            local_storage=seed.local_storage,
                            storage_state=seed.storage_state,
                            session_storage=seed.session_storage,
                            start_urls=starts,
                        ).crawl(
                            record.seed_url,
                            on_page=on_page,
                            should_stop=crawl_should_stop,
                        )
                        if session is not None:
                            # Whatever the app did to its session while the browser
                            # held it — renewed a cookie, sent a CSRF header — the
                            # active pass gets too, or it tests a session the app has
                            # already moved past.
                            session.cookies = crawl.browser_cookies or session.cookies
                            # The app's latest values win: login-time headers it
                            # rotated during the crawl were put back (V15).
                            session.headers = {**session.headers, **crawl.app_headers}
                            session.install(engine, replace_headers=False)
                    else:
                        crawl = await Crawler(engine, crawl_config).crawl(
                            record.seed_url,
                            on_page=on_page,
                            should_stop=crawl_should_stop,
                        )
                    scan_inputs = crawl.inputs
                    scan_endpoints = list(dict.fromkeys(
                        [*crawl.urls_visited, *getattr(crawl, "api_endpoints", [])]
                    ))
                    record.blocked_api_origins = list(getattr(crawl, "blocked_api_origins", []))
                    record.linked_origins_skipped = list(
                        getattr(crawl, "linked_origins_skipped", []))
                    visited = set(crawl.urls_visited)
                    record.api_calls = [
                        u for u in getattr(crawl, "api_endpoints", []) if u not in visited
                    ]
                    record.blocked_redirect_origins = list(
                        getattr(crawl, "blocked_redirect_origins", [])
                    )
                    pages_seen, skipped = crawl.pages_crawled, crawl.skipped_out_of_scope
                    library_used = list(getattr(crawl, "library_cdns", None) or [])
                    record.discovered_websockets = list(getattr(crawl, "websockets", []))
                    record.storage_refs = list(getattr(crawl, "storage_refs", None) or [])
                    record.spa_suspected = bool(getattr(crawl, "spa_suspected", False))
                    record.waf_challenge = getattr(crawl, "challenge", None)
                    record.links_found = int(getattr(crawl, "links_found", 0))
                    record.pages_crawled = int(pages_seen)
                    record.pages_refused = int(getattr(crawl, "pages_refused", 0) or 0)
                    record.pages_failed = int(getattr(crawl, "pages_failed", 0) or 0)
                    record.pages_left_unvisited = int(
                        getattr(crawl, "pages_left_unvisited", 0) or 0)
                    record.stack = list(getattr(crawl, "stack", None) or [])
                if record.imported_inputs is None and record.active:
                    # The API definition the app publishes, so its endpoints meet the
                    # per-endpoint checks an uploaded one would (scanner.importers.
                    # discover). Before the gates below: what it adds passes them too.
                    scan_inputs, scan_endpoints = await self._discovered_definition(
                        record, engine, scan_inputs, scan_endpoints)
                scan_inputs, scan_endpoints, record.session_ending_skipped = (
                    drop_session_ending(scan_inputs, scan_endpoints))
                # A framework's cache key (Next.js _rsc) is not an application input.
                scan_inputs = [i for i in scan_inputs if not framework_cache_buster(i)]
                if not record.allow_destructive:
                    # A form that sets a password changes the account it is tested
                    # with; like the other account-changing tests, it waits for
                    # destructive checks to be enabled (warned about below).
                    scan_inputs = [i for i in scan_inputs if not sets_password(i)]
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
                # Not for a browser session: the crawl just handed the engine the
                # session as the app last renewed it, which a fresh browser login
                # would only replace (and a saved one would roll back).
                if record.login is not None and not (
                    record.login.browser or record.login.browser_state
                ):
                    reauth = await FormLoginAuthenticator(record.login).authenticate(engine)
                    authenticated = reauth.success
                elif record.digest is not None and digest_auth is not None:
                    header = digest_auth.authorization_for("GET", record.seed_url)
                    if header:
                        engine.set_default_header("Authorization", header)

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
                elif dynamic_auth is not None:
                    session_keeper = SessionKeeper(prober, engine, dynamic_auth)
                elif record.login is not None:
                    session_keeper = SessionKeeper(
                        prober, engine, FormLoginReauthenticator(
                            record.login, refresh_after=session_refresh_seconds() or None)
                    )
                elif record.digest is not None and digest_auth is not None:
                    session_keeper = SessionKeeper(
                        prober, engine, _DigestReauthenticator(digest_auth, record.seed_url)
                    )
                elif record.auth_headers is not None:
                    session_keeper = SessionKeeper(prober, engine, reauthenticator=None)
                if session_keeper is not None:
                    prober = session_keeper

                # Governance: a scan can't run forever. Wrap the prober so a time
                # limit, request budget, or a user cancel stops it cleanly (partial
                # findings preserved).
                timeout_s = time_limit_seconds(record.speed)
                window_left = self._window_left(record)
                if window_left < timeout_s:
                    # The window closes before the time limit would: stop then.
                    timeout_s = max(1, int(window_left))
                budget = request_budget(record.speed)
                record.deadline_at = _utcnow() + timedelta(seconds=timeout_s)
                governed = GovernedProber(
                    prober,
                    deadline=asyncio.get_event_loop().time() + timeout_s,
                    max_requests=budget,
                    is_cancelled=self._make_cancel_check(record.id),
                )

                # Baseline the API surface before testing it: one well-formed request
                # per readable operation, recording which endpoints the scan can
                # actually reach. Without this, an endpoint whose sample request the
                # API rejects produces no findings and reads as clean when it was
                # never tested. Runs inside the governed prober, so it respects the
                # scan's budget and cancel like everything else.
                # One retry for a probe the rate limiter refused, outside the check
                # passes too: a refused baseline marked an endpoint untested, a refused
                # re-verification demoted a real finding.
                throttle = ThrottleStats()
                if record.imported_operations:
                    self._set_phase(record, "baselining")
                    try:
                        record.api_coverage = await measure_api_coverage(
                            record.imported_operations,
                            RetryingProber(governed, throttle, "api-baseline"),
                        )
                    except ScanStopped:
                        raise
                    except Exception as exc:  # noqa: BLE001 — coverage must never fail a scan
                        self.audit.record(
                            "scan.baseline_failed", target=record.target,
                            scan_id=record.id, error=f"{type(exc).__name__}: {exc}",
                        )

                async with AsyncExitStack() as extra:
                    identities = await self._identities(record, extra)
                    dom_renderer = await self._dom_renderer(record, extra, engine)
                    anonymous_prober = await self._anonymous_prober(record, extra)
                    # The other identities and the credential-free caller send through
                    # their own engines; a refusal there loses an IDOR or auth verdict
                    # just the same, so they get the same retry and the same count.
                    identities = [
                        Identity(i.label, i.level, RetryingProber(
                            i.prober, throttle,
                            "second-identity" if i.label == SECOND_IDENTITY
                            else f"identity:{i.label}"), i.shares_data)
                        for i in identities
                    ]
                    if anonymous_prober is not None:
                        anonymous_prober = RetryingProber(
                            anonymous_prober, throttle, "anonymous-caller"
                        )
                    # IDOR's public-object control: when a second identity is set, the
                    # same object is also asked for with no credentials at all. Its own
                    # engine (fresh jar, no token), as for the anonymous API caller.
                    idor_anonymous: Prober | None = None
                    if identities:
                        idor_anonymous = anonymous_prober or RetryingProber(
                            Executor(await extra.enter_async_context(
                                self._engine_for(record))),
                            throttle, "anonymous-caller",
                        )
                    # A prober that opens a new session per request (own engine, own
                    # jar), for the session-id and anti-CSRF-token checks that must
                    # compare a value across independent sessions. Active web scans
                    # only — it is wasted on a pure API target with no HTML tokens.
                    fresh_prober: Prober | None = None
                    if record.active and record.site_type != "api":
                        fresh_prober = RetryingProber(
                            FreshSessionProber(
                                await extra.enter_async_context(self._engine_for(record))
                            ),
                            throttle, "fresh-session",
                        )
                    # A remote target cannot call back to a localhost collaborator,
                    # so its out-of-band payloads could only ever be wasted requests
                    # (a news-site scan sent hundreds, to a site that rate-limited
                    # it, 2026-11-30), and the coverage warning says these checks
                    # did not run: make that true.
                    oast_reachable = self.oast_status(record)["reachable_by_target"]
                    engine_det = (
                        build_default_engine(
                            oast=self.oast if oast_reachable else None,
                            identities=identities,
                            dom_renderer=dom_renderer,
                            allow_destructive=record.allow_destructive,
                            profile=record.profile,
                            policy_checks=self._policy_checks(record),
                            site_type=record.site_type,
                            api_operations=record.imported_operations,
                            anonymous_prober=anonymous_prober,
                            fresh_prober=fresh_prober,
                            graphql_schema=record.graphql_schema,
                            resolve_cname=resolve_cname_chain,
                            idor_anonymous=idor_anonymous,
                            advisory_lookup=default_advisory_lookup(),
                        )
                        if record.active
                        else LocalDetectionEngine(
                            active_checks=[], passive_checks=[
                                c for c in _passive_only()
                                if self._policy_runs(record, c.check_id)]
                        )
                    )
                    if record.incremental_of:
                        # Changed pages only: the active pass leaves the unchanged ones
                        # out, counted and recorded (reset in run_scan's finally).
                        SCAN_UNCHANGED.set(
                            self._unchanged_pages(record, scan_inputs, scan_endpoints))
                    live["engine"] = engine_det
                    try:
                        # Hard wall-clock backstop in case a single request hangs
                        # longer than the cooperative check can catch.
                        findings = await asyncio.wait_for(
                            engine_det.run(
                                governed, scan_inputs, scan_endpoints,
                                on_progress=self._phase_reporter(
                                    record, "testing", **testing_extra
                                ),
                                deadline=governed.deadline,
                            ),
                            timeout=timeout_s + 120,
                        )
                    except TimeoutError:
                        # Keep what the passes found before the stop: an empty list
                        # here read "time limit reached, 0 findings", like a clean
                        # partial scan (scan-reproducibility V10).
                        findings = engine_det.collected()
                        governed.stopped_reason = "time limit reached (hard stop)"
                    engine_stop = engine_det.stopped_reason
                    coverage = engine_det.coverage_report()
                    record.access_tested = {**(coverage.get("access_tested") or {}),
                                            "id_paths": _id_paths(scan_endpoints)}
                    record.inputs_left_out = {
                        key: int(coverage.get(key) or 0) for key in (
                            "inputs_location_skipped", "inputs_page_capped",
                            "inputs_route_repeats", "inputs_capped", "inputs_unchanged",
                            "inputs_unchanged_untested")}
                    run_stats = getattr(engine_det, "throttle_stats", None)
                    if isinstance(run_stats, ThrottleStats):
                        throttle.merge(run_stats)
                reverified = {"attempted": 0, "confirmed": 0}
                if (
                    record.active
                    and not record.waf_challenge
                    and findings
                    and os.environ.get("DAST_REVERIFY", "1").strip() != "0"
                ):
                    findings, reverified = await self._reverify_findings(
                        record, findings, RetryingProber(governed, throttle, "re-verification")
                    )
                if (
                    _carries_credentials(record)
                    and not record.waf_challenge
                    and findings
                    and os.environ.get("DAST_LOGIN_CHECK", "1").strip() != "0"
                ):
                    findings = await self._mark_login_required(record, findings)
                record.throttle_stats = throttle.to_dict()
                if record.waf_challenge:
                    # Every HTTP-derived finding describes the WAF's interstitial, not
                    # the application: withhold them (counted, so the report can say
                    # so) and keep only the transport/DNS-layer findings below.
                    record.withheld_findings = len(findings)
                    findings = []
                if tls_finding is not None:
                    findings = [tls_finding, *findings]
                # The post-scan steps share one time budget, and an error in one is
                # reported as "not assessed" rather than as nothing found (V17).
                post = _PostPassBudget(min(post_pass_timeout_seconds(),
                                           max(30.0, self._window_left(record, reserve=0))))
                if not record.waf_challenge:
                    fixation_finding = await self._post_pass(
                        record, post, "session fixation",
                        lambda: self._session_fixation_finding(record), None)
                    if fixation_finding is not None:
                        findings = [fixation_finding, *findings]
                    logout_finding = await self._post_pass(
                        record, post, "logout invalidation",
                        lambda: self._logout_invalidation_finding(record), None)
                    if logout_finding is not None:
                        findings = [logout_finding, *findings]
                findings = [*await self._post_pass(
                    record, post, "TLS configuration",
                    lambda: self._tls_config_findings(record.seed_url), []), *findings]
                if not record.waf_challenge:
                    findings = [*await self._post_pass(
                        record, post, "HTTP request smuggling",
                        lambda: self._smuggling_findings(record), []), *findings]
                findings = [*await self._post_pass(
                    record, post, "email SPF/DMARC",
                    lambda: self._email_security_findings(record), []), *findings]
                findings = [*await self._post_pass(
                    record, post, "cloud storage",
                    lambda: self._cloud_storage_findings(record, findings), []), *findings]
                findings = [*await self._post_pass(
                    record, post, "WebSocket security",
                    lambda: self._websocket_findings(record), []), *findings]
                if not record.waf_challenge:
                    findings = [*await self._post_pass(
                        record, post, "authenticated-coverage comparison",
                        lambda: self._auth_coverage_finding(record, scan_endpoints), []),
                        *findings]
                # A session id the target re-issued counting up while the scan used
                # the app: read off every response the engine received, which the
                # site check (one GET of the root) never sees.
                if self._policy_runs(record, "session-token-quality"):
                    findings = [*findings,
                                *self._counting_session_ids(record, engine, findings)]
                record.findings = findings
                # What the target runs on, for fixes written in its own syntax: the
                # crawl's signals, the session's cookie names, and the proving
                # responses (the only source for an API scan, which does not crawl).
                record.stack = self._detect_stack(record.stack, engine, findings)
                # Behind a CDN, TLS, smuggling and cache findings measure the edge, not
                # the application: say which (detection/attribution.py).
                record.findings = findings = attribute(findings, record.stack, record.seed_url)
                # High and Critical only for what the target demonstrated: after replay
                # verification and every post-pass, so nothing is held down that a
                # later step would have confirmed (detection.provenance).
                record.findings = findings = gate_by_evidence(findings)
                # If the authenticated session was lost mid-pass and could not be
                # restored, everything probed after that point tested a logged-out
                # app. Record it so the report warns instead of reading as clean.
                if session_keeper is not None and session_keeper.session_lost:
                    record.session_lost = True
                if session_keeper is not None:
                    record.session_renewals = session_keeper.renewals
                    record.session_lost_reason = session_keeper.lost_reason
                    record.session_sign_outs = session_keeper.sign_outs
                    record.session_refusing_endpoints = session_keeper.refusing_endpoints
                record.pinned_addresses = dict(
                    getattr(engine, "pinned_addresses", None) or {})

            # A crawl that hit its deadline or was cancelled truncates the scan just
            # as a probing limit does, so it must surface the same way — otherwise a
            # half-crawled target reports as a clean, complete scan.
            stop_reason = governed.stopped_reason or engine_stop or crawl_stop["reason"]
            if (stop_reason and record.window_closes_at is not None
                    and "time" in stop_reason.lower()
                    and _utcnow() >= record.window_closes_at - timedelta(
                        seconds=_WINDOW_RESERVE_S + 60)):
                window = ScanWindow.from_dict(record.window)
                stop_reason = ("the scan window closed"
                               + (f" ({window.describe()})" if window else ""))
                record.window_cut = True
            record.backoff_events = governed.backoff_events
            record.edge_error_events = getattr(governed, "edge_error_events", {}) or {}
            unreachable = (
                pages_seen == 0 and record.imported_inputs is None and stop_reason is None
            )
            # Before the result is assembled: the coverage warnings read it off the
            # record, and the result dict does not exist yet at that point.
            record.api_drift = self.api_contract_drift(record)
            record.result = {
                "authenticated": authenticated,
                "pages_crawled": pages_seen,
                "injectable_inputs": len(scan_inputs),
                "skipped_out_of_scope": skipped,
                # Public CDNs the browser loaded page libraries from (never tested).
                "library_cdns": library_used,
                "links_found": record.links_found,
                "requests_sent": governed.requests_sent,
                "stop_reason": stop_reason,
                # How far each detection pass got, and how many inputs were tested:
                # a stopped scan says what it did not reach, not just that it stopped.
                **coverage,
                # Structured, so completeness never has to be read off warning text:
                # either one means an empty result is not a clean one.
                "session_lost": record.session_lost,
                "session_renewals": dict(record.session_renewals),
                "session_lost_reason": record.session_lost_reason,
                # How each other account (personas) signed in, for the access checks.
                "identities": list(record.identity_outcomes or []),
                "session_sign_outs": list(record.session_sign_outs),
                "session_refusing_endpoints": dict(record.session_refusing_endpoints),
                "session_ending_skipped": list(record.session_ending_skipped),
                "pinned_addresses": dict(record.pinned_addresses),
                "unreachable": unreachable,
                # The scan profile and seed-page signals travel with the result so a
                # report can say what kind of scan this was and why a crawl was short.
                "profile": record.profile,
                # Which checks the policy let run, recorded by id and name: the policy
                # can be edited or deleted later, the scan's record cannot.
                "policy": (scan_policies.scan_summary(record.policy)
                           if record.policy is not None else None),
                "retest": record.retest_summary,
                "continuation": record.continue_summary,
                "incremental": record.incremental_summary,
                # The speed and limits it ran with, and which were its own settings.
                "speed": {
                    "concurrency": active_concurrency(),
                    "browser_concurrency": browser_concurrency(),
                    "time_limit_seconds": timeout_s,
                    "request_budget": budget,
                    "rate_limit_rps": record.rate_limit_rps,
                    "set": dict(record.speed or {}),
                },
                "api_definition": record.api_summary,
                "api_coverage": (
                    record.api_coverage.to_dict() if record.api_coverage else None
                ),
                "api_drift": record.api_drift,
                "spa_suspected": record.spa_suspected,
                "waf_challenge": record.waf_challenge,
                "withheld_findings": record.withheld_findings,
                "note": (
                    "0 pages were crawled — the target redirects to "
                    f"{', '.join(record.blocked_redirect_origins[:5])}, which is outside "
                    "the scan's scope. Scan that address, or "
                    f"{how_to_allow(record.blocked_redirect_origins[:5], record.seed_url)}."
                    if unreachable and record.blocked_redirect_origins else
                    "Target appears unreachable — 0 pages were crawled. Check the URL is "
                    "reachable from the scanner (inside Docker, localhost is the container; "
                    "use your host's address)." if unreachable else None
                ),
                "coverage_warnings": self.coverage_warnings(record),
                # The hosts of the target's domain this scan did not test: where it
                # stopped, stated in the report (api/related_hosts.py).
                "related_hosts": await self._related_hosts(record, related_lookup),
                "oast": self.oast_status(record),
                "reverified": reverified,
                "backoff_events": dict(record.backoff_events),
                "edge_error_events": dict(record.edge_error_events),
                "throttled_probes": dict(record.throttle_stats),
                "pages_refused": record.pages_refused,
                "pages_failed": record.pages_failed,
                "pages_left_unvisited": record.pages_left_unvisited,
                "post_pass_errors": list(record.post_pass_errors),
                # The canonical endpoints this scan tested: a later scan's diff reads
                # them to tell "fixed" from "not reached" (reports/comparability.py).
                "endpoints_tested": sorted({canonical_endpoint(u) for u in scan_endpoints}),
                "rate_limited_hosts": sorted(governed.rate_limited_hosts),
                "stack": record.stack,
                # Every third-party package the scan read off the site, vulnerable or
                # not: what the SBOM export lists (reports/sbom.py).
                "components": observed_components(live.get("engine")),
                "findings": len(findings),
                "findings_by_severity": _severity_counts(findings),
            }
            regression = self._coverage_regression(record)
            if regression:
                record.result["coverage_warnings"] = [
                    *record.result["coverage_warnings"], regression]
            if stop_reason is None:
                record.status = "completed"
            elif "cancel" in stop_reason:
                record.status = "cancelled"
            else:
                record.status = "stopped"
            self.repo.save_inputs(record.id, record.inputs)
            # Triage as it stood before this scan: which fingerprints are new, and
            # what a regressed one was closed as. Read for the notifications below.
            fps = list({f.fingerprint for f in record.findings})
            pre_triage = self.repo.get_triage_map(fps) if fps else {}
            self.repo.save_findings(record.id, record.findings)
            live["saved"] = True
            # Generalised false-positive / accepted-risk verdicts: triage the new
            # findings that match a rule. Best-effort — a rule problem must never
            # fail a scan whose findings are already saved.
            try:
                record.auto_suppressed = self.apply_suppression_rules(record)
            except Exception as exc:  # noqa: BLE001
                self.audit.record(
                    "suppression_rule.apply_failed", scan_id=record.id,
                    error=f"{type(exc).__name__}: {exc}",
                )
            if record.result is not None:
                record.result["auto_suppressed"] = len(record.auto_suppressed)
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
            # Save what was found before the kill. Nothing was saved on this path, so
            # an interrupted scan lost every finding (scan-reproducibility V9).
            partial = self._interrupted_findings(record, live)
            record.result = {
                **(record.result or {}),
                "stop_reason": (
                    "the scan was interrupted before it finished (worker timeout, "
                    "restart or shutdown)"
                ),
                **(live["engine"].coverage_report() if live["engine"] is not None else {}),
                "findings": len(partial),
                "findings_by_severity": _severity_counts(partial),
            }
            raise
        finally:
            if not related_lookup.done():
                related_lookup.cancel()  # a failed or cancelled scan stops the lookup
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
            self._apply_retest_outcomes(record)
            self._continue_in_next_window(record)
            await self._notify_lifecycle(record, pre_triage)
            self._schedule_siem(record, pre_triage)

    # ------------------------------------------------------------ notifications
    def _channel_integrations(self) -> list[dict]:
        from storage.repository import CHANNEL_INTEGRATION_KINDS

        try:
            rows = self.repo.list_integrations(enabled=True)
        except Exception:  # noqa: BLE001 — a DB hiccup must not take notifications down
            return []
        return [r for r in rows if r["kind"] in CHANNEL_INTEGRATION_KINDS]

    @staticmethod
    def _integration_signature(rows: list[dict]) -> tuple:
        return tuple((r["id"], r.get("updated_at"), r.get("enabled")) for r in rows)

    def rebuild_notifier(self) -> Notifier:
        """Env rules plus one rule per enabled channel integration. An integration
        whose stored config no longer validates (or no longer decrypts) is skipped
        and audit-logged rather than breaking every other channel."""
        rows = self._channel_integrations()
        rules = list(_notifier_from_env().rules)
        for row in rows:
            if row.get("config") is None:
                continue
            try:
                rules.append(channel_rule_from_integration(row))
            except (ValueError, KeyError, TypeError) as exc:
                self.audit.record(
                    "notification.invalid_integration", integration_id=row["id"],
                    error=str(exc),
                )
        self._notifier_signature = self._integration_signature(rows)
        self.notifier = Notifier(rules=rules)
        return self.notifier

    def current_notifier(self) -> Notifier:
        """The notifier, rebuilt if the channel integrations changed since it was
        built (possibly by another process sharing the database)."""
        rows = self._channel_integrations()
        if self._integration_signature(rows) != self._notifier_signature:
            return self.rebuild_notifier()
        return self.notifier

    async def _emit(self, notifier: Notifier, event: str, payload: dict[str, Any]) -> dict:
        """Deliver one event. Never raises; failures go to the audit log."""
        try:
            report = await notifier.notify(event, payload)
        except Exception as exc:  # noqa: BLE001 — notification must never break a scan
            report = {"sent": 0, "skipped": False, "errors": [f"{type(exc).__name__}: {exc}"]}
        if report.get("errors"):
            scan = payload.get("scan") or {}
            self.audit.record(
                "notification.failed", notification_event=event, scan_id=scan.get("id"),
                target=scan.get("target"), errors=list(report["errors"]),
            )
        return report

    def _scan_payload(self, record: ScanRecord) -> dict[str, Any]:
        """The scan as the API shows it (ScanOut), JSON-safe, without the login."""
        from .schemas import ScanOut

        return ScanOut(
            id=record.id, target=record.target, seed_url=record.seed_url,
            status=record.status, max_depth=record.max_depth, max_pages=record.max_pages,
            active=record.active, dynamic=record.dynamic,
            allow_destructive=record.allow_destructive, profile=record.profile,
            started_at=record.started_at, finished_at=record.finished_at,
            result=record.result, error=record.error, owner=record.owner,
            workspace_id=record.workspace_id, asset_id=record.asset_id,
            rate_limit_rps=record.rate_limit_rps, exclude_paths=record.exclude_paths or [],
        ).model_dump(mode="json", exclude={"login"})

    async def _notify_lifecycle(
        self, record: ScanRecord, pre_triage: dict[str, dict] | None
    ) -> None:
        """scan.completed / scan.failed, then finding.new_high for fingerprints first
        seen in this scan and finding.regressed for those the diff marks regressed.
        Best-effort: nothing here can change the scan's outcome."""
        try:
            notifier = self.current_notifier()
            if not notifier.enabled or (record.error or "").startswith("interrupted"):
                return
            base: dict[str, Any] = {"scan": self._scan_payload(record)}
            scan_url = public_scan_url(record.id)
            if scan_url:
                base["scan_url"] = scan_url
            if record.workspace_id:
                base["workspace_id"] = record.workspace_id
            if record.status in {"failed", "refused"}:
                await self._emit(
                    notifier, "scan.failed", {**base, "error": record.error or record.status}
                )
                return
            if record.status not in {"completed", "stopped"}:
                return  # cancelled by the operator: nothing to announce
            await self._emit(notifier, "scan.completed", {**base, "findings": record.findings})
            if pre_triage is None:
                return
            seen: set[str] = set()
            for f in record.findings:
                fp = f.fingerprint
                if fp in seen or str(f.severity) not in {"high", "critical"}:
                    continue
                seen.add(fp)
                if (pre_triage.get(fp) or {}).get("first_seen") is not None:
                    continue  # seen by an earlier scan: not new
                if fp in record.auto_suppressed:
                    continue  # a suppression rule already triaged it
                await self._emit(
                    notifier, "finding.new_high",
                    {**base, "finding": {**finding_to_dict(f), "status": "new"}},
                )
            try:
                diff = self.compute_scan_diff(record.id)
            except Exception:  # noqa: BLE001 — no diff, no regression events
                diff = None
            for f in (diff.regressed if diff is not None else []):
                previous = (pre_triage.get(f.fingerprint) or {}).get("status")
                payload = {**base, "finding": finding_to_dict(f)}
                if previous:
                    payload["previous_status"] = previous
                await self._emit(notifier, "finding.regressed", payload)
        except Exception as exc:  # noqa: BLE001 — notification must never break a scan
            self.audit.record(
                "notification.failed", scan_id=record.id, target=record.target,
                errors=[f"{type(exc).__name__}: {exc}"],
            )

    # ------------------------------------------------------------------- SIEM
    def _siem_integrations(self) -> list[dict]:
        from storage.repository import SIEM_INTEGRATION_KINDS

        try:
            rows = self.repo.list_integrations(enabled=True)
        except Exception:  # noqa: BLE001 — a DB hiccup must not take streaming down
            return []
        return [r for r in rows if r["kind"] in SIEM_INTEGRATION_KINDS]

    def rebuild_siem_sinks(self) -> list[tuple[dict, Any]]:
        """``(integration row, sink)`` per enabled SIEM integration whose stored
        config still decrypts and validates; an invalid one is audit-logged and
        skipped rather than breaking the others."""
        from integrations.siem import sink_from_config

        rows = self._siem_integrations()
        targets: list[tuple[dict, Any]] = []
        for row in rows:
            if row.get("config") is None:
                continue
            try:
                sink = sink_from_config({**row["config"], "kind": row["kind"]})
            except (ValueError, TypeError) as exc:
                self.audit.record(
                    "siem.invalid_integration", integration_id=row["id"], error=str(exc)
                )
                continue
            targets.append((row, sink))
        self._siem_signature = self._integration_signature(rows)
        self.siem_targets = targets
        return targets

    def current_siem_sinks(self) -> list[tuple[dict, Any]]:
        rows = self._siem_integrations()
        if self._integration_signature(rows) != self._siem_signature:
            return self.rebuild_siem_sinks()
        return self.siem_targets

    @staticmethod
    def siem_timeout_seconds() -> float:
        return float(_env_int("DAST_SIEM_TIMEOUT_SECONDS", 60))

    def _schedule_siem(self, record: ScanRecord, pre_triage: dict[str, dict] | None) -> None:
        """Stream this scan to the SIEM destinations in a background task, so a slow
        or dead collector never delays (or fails) the scan."""
        try:
            if (record.error or "").startswith("interrupted") or not self.current_siem_sinks():
                return
            task = asyncio.get_running_loop().create_task(
                self._stream_siem(record, pre_triage)
            )
        except Exception:  # noqa: BLE001 — streaming is best-effort
            return
        self._siem_tasks.add(task)
        task.add_done_callback(self._siem_tasks.discard)

    async def wait_for_siem(self) -> None:
        """Await in-flight SIEM deliveries (tests, graceful shutdown)."""
        while self._siem_tasks:
            await asyncio.gather(*list(self._siem_tasks), return_exceptions=True)

    @staticmethod
    def siem_rule_matches(rules: dict, event: str, workspace_id: str | None) -> bool:
        events = set(rules.get("events") or ["scan.completed", "scan.failed"])
        if event not in events:
            return False
        want_ws = rules.get("workspace_id")
        return not want_ws or want_ws == workspace_id

    @staticmethod
    def _at_least(findings: list, min_severity: str | None) -> list:
        if not min_severity:
            return list(findings)
        floor = _SEVERITY_ORDER.get(str(min_severity).lower(), 4)
        return [f for f in findings if _SEVERITY_ORDER.get(str(
            f.get("severity") if isinstance(f, dict) else f.severity
        ).lower(), 4) <= floor]

    def siem_events_for_scan(
        self, rules: dict, record: ScanRecord, pre_triage: dict[str, dict] | None,
        diff: ScanDiff | None,
    ) -> list[dict]:
        """The events one SIEM integration's rules select for a finished scan.
        Every event's ``event`` field is the rule event that selected it."""
        from integrations.siem import siem_events

        scan = self._scan_payload(record)
        ws = record.workspace_id
        min_sev = rules.get("min_severity")
        out: list[dict] = []

        def match(event: str) -> bool:
            return self.siem_rule_matches(rules, event, ws)

        if record.status in {"failed", "refused"}:
            if match("scan.failed"):
                out += siem_events(scan, [], event="scan.failed")
            return out
        if record.status not in {"completed", "stopped"}:
            return out
        findings = self._at_least(record.findings, min_sev)
        if match("finding.all") and findings:
            out += siem_events(scan, findings, event="finding.all")[:-1]
        if match("finding.new_high") and pre_triage is not None:
            seen: set[str] = set()
            fresh = []
            for f in findings:
                if f.fingerprint in seen or str(f.severity) not in {"high", "critical"}:
                    continue
                seen.add(f.fingerprint)
                if f.fingerprint in record.auto_suppressed:
                    continue  # a suppression rule already triaged it
                if (pre_triage.get(f.fingerprint) or {}).get("first_seen") is None:
                    fresh.append(f)
            if fresh:
                out += siem_events(scan, fresh, event="finding.new_high")[:-1]
        if match("finding.regressed") and diff is not None:
            regressed = self._at_least(diff.regressed, min_sev)
            if regressed:
                out += siem_events(scan, regressed, event="finding.regressed")[:-1]
        if match("scan.completed"):
            # The summary event carries counts over every finding of the scan.
            out += siem_events(scan, record.findings, event="scan.completed")[-1:]
        return out

    async def _deliver_siem(self, row: dict, sink: Any, events: list[dict]) -> None:
        try:
            result = await asyncio.wait_for(sink.send(events), self.siem_timeout_seconds())
            errors = list(result.errors)
        except TimeoutError:
            errors = [f"timed out after {self.siem_timeout_seconds():.0f}s"]
        except Exception as exc:  # noqa: BLE001 — never escapes the background task
            errors = [f"{type(exc).__name__}"]
        if errors:
            self.audit.record(
                "siem.failed", integration_id=row["id"], kind=row["kind"],
                error_count=len(errors), errors=errors[:5],
            )

    async def _stream_siem(
        self, record: ScanRecord, pre_triage: dict[str, dict] | None
    ) -> None:
        try:
            targets = self.current_siem_sinks()
            diff = None
            if record.status in {"completed", "stopped"} and any(
                self.siem_rule_matches(r["rules"], "finding.regressed", record.workspace_id)
                for r, _ in targets
            ):
                try:
                    diff = self.compute_scan_diff(record.id)
                except Exception:  # noqa: BLE001 — no diff, no regression events
                    diff = None
            for row, sink in targets:
                events = self.siem_events_for_scan(row["rules"] or {}, record, pre_triage, diff)
                if events:
                    await self._deliver_siem(row, sink, events)
        except Exception as exc:  # noqa: BLE001 — streaming must never surface
            self.audit.record(
                "siem.failed", scan_id=record.id, error_count=1,
                errors=[f"{type(exc).__name__}: {exc}"],
            )

    async def _siem_sla_breached(self, issue: dict, payload: dict) -> None:
        """One ``sla.breached`` finding event per matching SIEM integration."""
        try:
            targets = self.current_siem_sinks()
            if not targets:
                return
            from integrations.siem import siem_events

            scan = dict(payload.get("scan") or {})
            ws = payload.get("workspace_id") or scan.get("workspace_id")
            for row, sink in targets:
                rules = row["rules"] or {}
                if not self.siem_rule_matches(rules, "sla.breached", ws):
                    continue
                if not self._at_least([payload["finding"]], rules.get("min_severity")):
                    continue
                events = siem_events(scan, [payload["finding"]], event="sla.breached")[:-1]
                await self._deliver_siem(row, sink, events)
        except Exception:  # noqa: BLE001 — the sweep must go on
            return

    # -------------------------------------------------------------- SLA / tickets
    async def sweep_sla_breaches(self, now: datetime | None = None) -> list[str]:
        """Emit ``sla.breached`` once per open issue (new/confirmed) whose SLA due
        date has passed and that has not been notified since that due date. Records
        ``sla_notified_at`` so the next sweep skips it. Returns the fingerprints."""
        now = now or _utcnow()
        triage = self.repo.get_triage_map()
        notifier = self.current_notifier()
        breached: list[str] = []
        for issue in self.list_issues(now=now):
            if not issue["sla_breached"]:
                continue
            fp = issue["fingerprint"]
            due = issue.get("sla_due")
            notified = (triage.get(fp) or {}).get("sla_notified_at")
            if notified is not None and (due is None or notified >= due):
                continue
            finding = {
                k: issue.get(k)
                for k in ("fingerprint", "check_id", "title", "severity", "cwe",
                          "target_url", "param", "status", "assignee")
            }
            payload: dict[str, Any] = {
                "finding": finding, "due": due.isoformat() if due else None,
            }
            if issue["scan_ids"]:
                latest = self.repo.get_scan(issue["scan_ids"][-1])
                if latest is not None:
                    payload["scan"] = {
                        "id": latest["id"], "target": latest.get("target"),
                        "seed_url": latest.get("seed_url"),
                        "workspace_id": latest.get("workspace_id"),
                    }
                    url = public_scan_url(latest["id"])
                    if url:
                        payload["scan_url"] = url
            if len(issue.get("workspace_ids") or []) == 1:
                payload["workspace_id"] = issue["workspace_ids"][0]
            if notifier.enabled:
                await self._emit(notifier, "sla.breached", payload)
            await self._siem_sla_breached(issue, payload)
            self.repo.mark_sla_notified(fp, now)
            self.audit.record(
                "finding.sla_breached", target=host_of(issue["target_url"]), fingerprint=fp,
                due=payload["due"],
            )
            breached.append(fp)
        return breached

    def tracker_for_integration(self, integration_id: str | None) -> Any:
        """A tracker client for a stored tracker integration, or None."""
        from integrations import tracker_from_config
        from storage.repository import TRACKER_INTEGRATION_KINDS

        row = self.repo.get_integration(integration_id) if integration_id else None
        if row is None or row["kind"] not in TRACKER_INTEGRATION_KINDS or row["config"] is None:
            return None
        try:
            return tracker_from_config({**row["config"], "provider": row["kind"]})
        except ValueError:
            return None

    async def sync_tickets(self, actor: str = "tracker-sync", retest: bool = True) -> dict:
        """Pull tracker status for every ticketed finding. A ticket closed in the
        tracker marks a still-open finding fixed ("closed in tracker <key>") and
        triggers a best-effort retest, which re-opens it if it still reproduces."""
        from integrations import is_closed_status

        out: dict[str, Any] = {"checked": 0, "closed": [], "errors": []}
        clients: dict[str | None, Any] = {}
        for row in self.repo.ticketed_triage():
            fp, key, iid = row["fingerprint"], row["ticket_key"], row["ticket_integration_id"]
            if iid not in clients:
                clients[iid] = self.tracker_for_integration(iid)
            client = clients[iid]
            if client is None:
                out["errors"].append(f"{fp}: tracker integration {iid!r} unavailable")
                continue
            try:
                status = await client.issue_status(key)
            except Exception as exc:  # noqa: BLE001 — one bad ticket must not stop the sync
                out["errors"].append(f"{fp}: {type(exc).__name__}: {exc}")
                continue
            out["checked"] += 1
            if not is_closed_status(status) or row["status"] == "fixed":
                continue
            note = f"closed in tracker {key}"
            self.set_triage(fp, "fixed", note=note, updated_by=actor)
            self.audit.record("finding.ticket_closed", fingerprint=fp, ticket_key=key,
                              actor=actor)
            out["closed"].append(fp)
            if retest:
                try:
                    await self.retest_finding(fp, actor=actor)
                except Exception as exc:  # noqa: BLE001 — the retest is best-effort
                    out["errors"].append(f"{fp}: retest failed: {type(exc).__name__}: {exc}")
        return out

    async def _run_report_schedules(self, now: datetime) -> list[dict]:
        try:
            from .routes_reporting import run_due_report_schedules

            return await run_due_report_schedules(self, now=now)
        except Exception as exc:  # noqa: BLE001 — report emails must not kill the loop
            self.audit.record("report.schedule_error", error=f"{type(exc).__name__}: {exc}")
            return []

    async def maintenance_tick(
        self, now: datetime | None = None, *, force: bool = False
    ) -> dict | None:
        """SLA sweep + tracker sync, at most once per hour per process. The caller
        runs it only while holding the scheduler lease. None when skipped."""
        now = now or _utcnow()
        # Report emails are due on their own cron/interval, so they are checked on
        # every tick (still only by the lease holder); the rest is hourly.
        reports = await self._run_report_schedules(now)
        last = self._last_maintenance
        if not force and last is not None and (now - last).total_seconds() < (
            _MAINTENANCE_INTERVAL_S
        ):
            return None
        self._last_maintenance = now
        result: dict[str, Any] = {"report_schedules": reports}
        try:
            result["sla_breached"] = await self.sweep_sla_breaches(now)
        except Exception as exc:  # noqa: BLE001 — maintenance must not kill the loop
            result["sla_error"] = f"{type(exc).__name__}: {exc}"
        try:
            result["tickets"] = await self.sync_tickets()
        except Exception as exc:  # noqa: BLE001
            result["tickets_error"] = f"{type(exc).__name__}: {exc}"
        intel = await self._maybe_refresh_intel(now)
        if intel is not None:
            result["intel"] = intel
        return result

    async def _maybe_refresh_intel(self, now: datetime) -> dict | None:
        """Refresh the CVE feed on a long interval when DAST_INTEL_REFRESH_HOURS is
        set (>0; off by default). Runs under the caller's scheduler lease, in a
        thread (the fetch is blocking), and never raises."""
        hours = _env_int("DAST_INTEL_REFRESH_HOURS", 0)
        if hours <= 0:
            return None
        last = self._last_intel_refresh
        if last is not None and (now - last).total_seconds() < hours * 3600:
            return None
        self._last_intel_refresh = now
        try:
            from detection.intel.update import refresh_feed

            summary = await asyncio.to_thread(refresh_feed, self.repo)
            default_feed.cache_clear()
            self.audit.record(
                "intel.refreshed", changed=summary.get("changed"),
                records=summary.get("records"), source="scheduler",
            )
            return summary
        except Exception as exc:  # noqa: BLE001 — maintenance must not kill the loop
            self.audit.record("intel.refresh_failed", error=f"{type(exc).__name__}: {exc}")
            return {"error": f"{type(exc).__name__}: {exc}"}
