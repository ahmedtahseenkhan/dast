"""Reporting: scheduled report emails, trend metrics and the bulk findings export.

Routes (roles via ``_required_role`` in main):
  POST   /report-schedules                 operator   create
  GET    /report-schedules                 operator   list (visible ones)
  GET    /report-schedules/{id}            operator
  PATCH  /report-schedules/{id}            operator
  DELETE /report-schedules/{id}            operator
  POST   /report-schedules/{id}/send-now   operator   run it now (next_run_at unchanged)
  GET    /metrics/trend                    viewer     open-findings trend + MTTR
  GET    /metrics/forecast                 viewer     time-to-fix forecast + SLA breach risk
  GET    /exports/findings.ndjson          operator   SIEM-shaped NDJSON dump (admin: all
                                                      scans; operator: visible scans)

Report schedules are visible like scan schedules: admin sees all, others see what
they own or what belongs to one of their workspaces (404 otherwise). Due schedules
are sent by ``AppState.maintenance_tick`` — i.e. only by the replica holding the
scheduler lease — through :func:`run_due_report_schedules`; a failure is recorded
on the schedule and audit-logged, never raised.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from email.utils import parseaddr
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse

from scanner.scope import host_of

from .schemas import (
    ForecastOut,
    ReportScheduleIn,
    ReportScheduleOut,
    ReportSchedulePatchIn,
    TechnologyOut,
    TrendOut,
)

router = APIRouter()

#: Test seam: the blocking SMTP sender handed to ``deliver_report`` (None = SMTP).
SMTP_SEND: Callable[..., None] | None = None

_TREND_CACHE_TTL_S = 60.0
_MAX_DETAIL = 500
_FINISHED = ("completed", "stopped")


def _m():  # type: ignore[no-untyped-def]
    from . import main

    return main


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _max_attachment_bytes() -> int:
    try:
        return int(os.environ.get("DAST_REPORT_EMAIL_MAX_ATTACHMENT_BYTES", "") or 10_000_000)
    except ValueError:
        return 10_000_000


# =================================================================== schedules
def _spec(row: Mapping):  # type: ignore[no-untyped-def]
    from scheduling import ScheduleSpec

    return ScheduleSpec(cron=row.get("cron"), interval_seconds=row.get("interval_seconds"))


def _out(row: dict) -> ReportScheduleOut:
    return ReportScheduleOut(**row)


def _require(request: Request, schedule_id: str) -> dict:
    m = _m()
    row = m.state.repo.get_report_schedule(schedule_id)
    if row is None or not m._visible(m._caller(request), row["owner"], row["workspace_id"]):
        raise HTTPException(status_code=404, detail="report schedule not found")
    return row


def _normalize_target(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if "://" in value:
        value = host_of(value) or ""
    value = value.strip().lower().rstrip(".")
    if not value or "/" in value or " " in value:
        raise HTTPException(status_code=422, detail="target must be a host name")
    return value


def _recipients(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        value = str(raw or "").strip()
        _, addr = parseaddr(value)
        if (
            not addr or "@" not in addr or "\r" in value or "\n" in value
            or any(c in addr for c in " ,;<>")
        ):
            raise HTTPException(status_code=422, detail=f"invalid recipient {raw!r}")
        if addr.lower() not in seen:
            seen.add(addr.lower())
            out.append(value)
    if not out:
        raise HTTPException(status_code=422, detail="at least one recipient is required")
    return out


def _check_integration(integration_id: str) -> None:
    row = _m().state.repo.get_integration(integration_id)
    if row is None or row["kind"] != "email":
        raise HTTPException(
            status_code=422, detail="integration_id must name an existing email integration"
        )


def _check_asset(request: Request, asset_id: str) -> None:
    from .routes_tenancy import _require_asset

    try:
        _require_asset(request, asset_id)
    except HTTPException as exc:
        raise HTTPException(status_code=422, detail=f"unknown asset {asset_id!r}") from exc


@router.post("/report-schedules", response_model=ReportScheduleOut, status_code=201)
async def create_report_schedule(payload: ReportScheduleIn, request: Request) -> ReportScheduleOut:
    m = _m()
    caller = m._caller(request)
    workspace_id = m._resolve_workspace(caller, payload.workspace_id)
    target = _normalize_target(payload.target)
    if (target is None) == (payload.asset_id is None):
        raise HTTPException(status_code=422, detail="provide exactly one of target / asset_id")
    if payload.asset_id is not None:
        _check_asset(request, payload.asset_id)
    try:
        spec = _spec(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _check_integration(payload.integration_id)
    now = _utcnow()
    row = m.state.repo.create_report_schedule(
        uuid.uuid4().hex,
        name=payload.name.strip(), owner=caller["id"], workspace_id=workspace_id,
        target=target, asset_id=payload.asset_id, cron=payload.cron,
        interval_seconds=payload.interval_seconds, format=payload.format,
        include_compliance=payload.include_compliance,
        recipients=_recipients(payload.recipients), integration_id=payload.integration_id,
        include_share_link=payload.include_share_link,
        share_expires_in_hours=payload.share_expires_in_hours,
        only_if_changed=payload.only_if_changed, enabled=payload.enabled,
        next_run_at=spec.next_after(now) if payload.enabled else None, created_at=now,
    )
    m.state.audit.record(
        "report_schedule.created", report_schedule_id=row["id"],
        target=target, asset_id=payload.asset_id, actor=caller["id"],
    )
    return _out(row)


@router.get("/report-schedules", response_model=list[ReportScheduleOut])
async def list_report_schedules(request: Request) -> list[ReportScheduleOut]:
    m = _m()
    caller = m._caller(request)
    return [
        _out(r) for r in m.state.repo.list_report_schedules()
        if m._visible(caller, r["owner"], r["workspace_id"])
    ]


@router.get("/report-schedules/{schedule_id}", response_model=ReportScheduleOut)
async def get_report_schedule(schedule_id: str, request: Request) -> ReportScheduleOut:
    return _out(_require(request, schedule_id))


@router.patch("/report-schedules/{schedule_id}", response_model=ReportScheduleOut)
async def update_report_schedule(
    schedule_id: str, payload: ReportSchedulePatchIn, request: Request
) -> ReportScheduleOut:
    m = _m()
    caller = m._caller(request)
    row = _require(request, schedule_id)
    fields = payload.model_dump(exclude_unset=True)
    updates: dict[str, Any] = {}
    now = _utcnow()
    if "target" in fields or "asset_id" in fields:
        target = _normalize_target(fields.get("target"))
        asset_id = fields.get("asset_id")
        if (target is None) == (asset_id is None):
            raise HTTPException(
                status_code=422, detail="provide exactly one of target / asset_id"
            )
        if asset_id is not None:
            _check_asset(request, asset_id)
        updates.update(target=target, asset_id=asset_id)
    spec = None
    if "cron" in fields or "interval_seconds" in fields:
        try:
            spec = _spec(fields)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        updates.update(cron=fields.get("cron"), interval_seconds=fields.get("interval_seconds"))
    if "workspace_id" in fields:
        updates["workspace_id"] = m._resolve_workspace(caller, fields["workspace_id"])
    if fields.get("integration_id") is not None:
        _check_integration(fields["integration_id"])
        updates["integration_id"] = fields["integration_id"]
    if fields.get("recipients") is not None:
        updates["recipients"] = _recipients(fields["recipients"])
    if fields.get("name") is not None:
        updates["name"] = fields["name"].strip()
    for key in ("format", "include_compliance", "include_share_link",
                "share_expires_in_hours", "only_if_changed", "enabled"):
        if fields.get(key) is not None:
            updates[key] = fields[key]
    enabled = updates.get("enabled", row["enabled"])
    if not enabled:
        updates["next_run_at"] = None
    elif spec is not None or (updates.get("enabled") and not row["enabled"]):
        # A new cadence, or switching back on: the next run counts from now.
        updates["next_run_at"] = (spec or _spec(row)).next_after(now)
    if updates:
        m.state.repo.update_report_schedule(schedule_id, **updates)
        m.state.audit.record(
            "report_schedule.updated", report_schedule_id=schedule_id,
            fields=sorted(updates), actor=caller["id"],
        )
    return _out(m.state.repo.get_report_schedule(schedule_id) or row)


@router.delete("/report-schedules/{schedule_id}", status_code=204)
async def delete_report_schedule(schedule_id: str, request: Request) -> Response:
    m = _m()
    _require(request, schedule_id)
    m.state.repo.delete_report_schedule(schedule_id)
    m.state.audit.record(
        "report_schedule.deleted", report_schedule_id=schedule_id,
        actor=m._caller(request)["id"],
    )
    return Response(status_code=204)


@router.post("/report-schedules/{schedule_id}/send-now", response_model=ReportScheduleOut)
async def send_report_now(schedule_id: str, request: Request) -> ReportScheduleOut:
    """Run the schedule immediately (same rules, including only_if_changed). The
    outcome is in ``last_status`` / ``last_detail``; ``next_run_at`` is unchanged."""
    m = _m()
    row = _require(request, schedule_id)
    await send_report_schedule(m.state, row, now=_utcnow(), actor=m._caller(request)["id"])
    return _out(m.state.repo.get_report_schedule(schedule_id) or row)


# ------------------------------------------------------------------ the runner
def _owner_caller(st: Any, owner: str | None) -> dict:
    """The schedule owner as a caller, so it only ever mails what they can see."""
    if owner is None or (owner == "anonymous" and not st.auth_enabled):
        return {"id": owner or "anonymous", "role": "admin"}
    role = "viewer"
    user = st.repo.get_user(owner)
    if user is not None:
        role = "viewer" if user.get("disabled") else user.get("role") or "viewer"
    else:
        token = st.repo.get_token(owner)
        if token is not None:
            role = token.get("role") or "viewer"
    return {"id": owner, "role": role}


def _visible_to(st: Any, caller: dict, owner: str | None, workspace_id: str | None) -> bool:
    if caller["role"] == "admin" or (owner is None and workspace_id is None):
        return True
    if owner is not None and owner == caller["id"]:
        return True
    if workspace_id is None:
        return False
    if "_workspaces" not in caller:
        caller["_workspaces"] = {
            w["workspace_id"] for w in st.repo.workspaces_for_user(caller["id"])
        }
    return workspace_id in caller["_workspaces"]


def latest_scan_for(st: Any, row: Mapping) -> dict | None:
    """The newest completed/stopped scan of the schedule's target or asset that the
    schedule's owner can see (and, for a workspace schedule, in that workspace)."""
    caller = _owner_caller(st, row.get("owner"))
    hosts: set[str] = set()
    if row.get("target"):
        hosts.add(str(row["target"]).lower())
    if row.get("asset_id"):
        asset = st.repo.get_asset(row["asset_id"])
        if asset is not None:
            hosts.add(str(asset["host"]).lower())
    from api.policies import full_catalog_scan

    # The newest full scan when there is one: a report schedule mails "the latest
    # report", and a focused scan or a retest is not the whole of it.
    best, best_at, best_full = None, None, False
    for s in st.repo.list_scans():
        if s.get("status") not in _FINISHED:
            continue
        host = str(s.get("target") or host_of(s.get("seed_url")) or "").lower()
        if host not in hosts and not (row.get("asset_id") and s.get("asset_id") == row["asset_id"]):
            continue
        if row.get("workspace_id") and s.get("workspace_id") != row["workspace_id"]:
            continue
        if not _visible_to(st, caller, s.get("owner"), s.get("workspace_id")):
            continue
        at = _aware(s.get("finished_at") or s.get("created_at"))
        full = full_catalog_scan(s)
        newer = best is None or (at is not None and (best_at is None or at > best_at))
        if (full and not best_full) or (full == best_full and newer):
            best, best_at, best_full = s, at, full
    return best


def _replace_placeholder_text(message: EmailMessage, text: str) -> None:
    from integrations.report_delivery import LINK_PLACEHOLDER

    for part in message.walk():
        if part.get_content_maintype() != "text" or part.get_filename():
            continue
        content = part.get_content()
        if LINK_PLACEHOLDER in content:
            part.set_content(
                content.replace(LINK_PLACEHOLDER, text), subtype=part.get_content_subtype()
            )


async def _render_attachments(
    st: Any, row: Mapping, record: Any, report: Any, notes: list[str]
) -> list[tuple[str, bytes, str]]:
    from reports import pdf_report, render_html
    from reports.filenames import export_filename

    def name(what: str, ext: str) -> str:  # one naming rule for every export
        return export_filename(report, what, ext)

    pdf_ok = pdf_report.available()
    out: list[tuple[str, bytes, str]] = []
    if row["format"] == "pdf" and pdf_ok:
        out.append((name("report", "pdf"), await pdf_report.render_pdf(report), "application/pdf"))
    else:
        if row["format"] == "pdf":
            notes.append("PDF rendering unavailable on this server; attached HTML instead")
        out.append((name("report", "html"), render_html(report).encode("utf-8"), "text/html"))
    if row.get("include_compliance"):
        from reports.compliance import build_compliance_report, render_compliance_html

        compliance = build_compliance_report(report, None)
        if pdf_ok:
            from reports import render_compliance_pdf

            data = await render_compliance_pdf(compliance, main_report_href="report.html")
            out.append((name("compliance", "pdf"), data, "application/pdf"))
        else:
            html = render_compliance_html(compliance, main_report_href="report.html")
            out.append((name("compliance", "html"), html.encode("utf-8"), "text/html"))
    return out


def _finish(
    st: Any, row: Mapping, now: datetime, status: str, detail: str, *,
    scan_id: str | None = None, actor: str | None = None, share_id: str | None = None,
) -> dict:
    detail = detail if len(detail) <= _MAX_DETAIL else detail[: _MAX_DETAIL - 1] + "…"
    updates: dict[str, Any] = {"last_run_at": now, "last_status": status, "last_detail": detail}
    if status == "sent" and scan_id:
        updates["last_scan_id"] = scan_id
    st.repo.update_report_schedule(row["id"], **updates)
    if status == "sent":
        st.audit.record(
            "report.emailed", report_schedule_id=row["id"], scan_id=scan_id,
            recipients=len(row.get("recipients") or []), share_id=share_id, actor=actor,
        )
    elif status == "failed":
        st.audit.record(
            "report.email_failed", report_schedule_id=row["id"], scan_id=scan_id,
            detail=detail, actor=actor,
        )
    return {"id": row["id"], "status": status, "detail": detail, "scan_id": scan_id}


async def send_report_schedule(
    st: Any, row: Mapping, *, now: datetime, actor: str | None = None
) -> dict:
    """Build and email one schedule's report. Never raises: the outcome is written to
    the schedule (``last_status`` sent|skipped|failed, ``last_detail``) and returned."""
    try:
        return await _send(st, row, now=now, actor=actor)
    except Exception as exc:  # noqa: BLE001 — a broken schedule must not break the loop
        return _finish(st, row, now, "failed", f"{type(exc).__name__}: {exc}", actor=actor)


async def _send(st: Any, row: Mapping, *, now: datetime, actor: str | None) -> dict:
    from integrations.notifications import send_via_smtp
    from integrations.report_delivery import (
        OMITTED_HEADER,
        build_report_email,
        deliver_report,
        fill_link_placeholder,
        render_report_summary,
    )

    from .routes_sharing import create_share, share_base_url, share_links_enabled
    from .state import public_scan_url

    m = _m()
    integration = st.repo.get_integration(row["integration_id"])
    if integration is None or integration["kind"] != "email":
        return _finish(st, row, now, "failed", "email integration not found", actor=actor)
    if not integration["enabled"]:
        return _finish(st, row, now, "failed", "email integration is disabled", actor=actor)
    config = integration["config"]
    if config is None:
        return _finish(st, row, now, "failed",
                       "email integration config could not be decrypted", actor=actor)

    scan = latest_scan_for(st, row)
    if scan is None:
        return _finish(st, row, now, "skipped", "no completed scan for this target yet",
                       actor=actor)
    scan_id = scan["id"]
    last = row.get("last_scan_id")
    baseline = last if last and last != scan_id and st.repo.get_scan(last) else None
    try:
        diff = st.compute_scan_diff(scan_id, baseline_id=baseline)
    except Exception:  # noqa: BLE001 — send without a "since last" line
        diff = None
    if row.get("only_if_changed") and last:
        if last == scan_id:
            return _finish(st, row, now, "skipped", "no new scan since the last email",
                           scan_id=scan_id, actor=actor)
        summary = diff.summary() if diff is not None else {}
        if baseline is not None and not (
            summary.get("new") or summary.get("regressed") or summary.get("fixed")
        ):
            return _finish(st, row, now, "skipped",
                           "no new, regressed or fixed findings since the last email",
                           scan_id=scan_id, actor=actor)

    record = st.load_scan(scan_id)
    if record is None:
        return _finish(st, row, now, "skipped", "scan no longer exists", actor=actor)
    report = m._build_report(record, st=st)
    notes: list[str] = []
    attachments = await _render_attachments(st, row, record, report, notes)

    can_share = share_links_enabled() and bool(share_base_url())
    share_link: str | None = None
    share_id: str | None = None

    def make_share(fmt: str) -> str | None:
        nonlocal share_link, share_id
        if share_link is None and can_share:
            share, share_link = create_share(
                st, scan_id, fmt, expires_in_hours=row.get("share_expires_in_hours") or 168,
                created_by=row.get("owner"), note=f"report schedule {row.get('name') or row['id']}",
            )
            share_id = share["id"]
        return share_link

    if row.get("include_share_link"):
        if make_share("html") is None:
            notes.append("share link not created (share links disabled or no public URL)")

    # The attached report's own totals: open findings, triage applied (a count taken
    # at scan time would include false positives the report leaves out).
    by_severity = {k: v for k, v in report.summary().items() if k != "total"}
    since_last = diff.summary() if diff is not None and diff.has_baseline else None
    text, html = render_report_summary(
        {"target": record.target, "seed_url": record.seed_url, "scan_id": record.id,
         "status": record.status, "finished_at": record.finished_at},
        by_severity, scan_url=public_scan_url(scan_id), share_url=share_link,
        since_last=since_last, incomplete=report.completeness.reason,
    )
    org = m._branding(st).get("org_name") or "NovaScan"
    total = sum(int(v or 0) for k, v in by_severity.items() if k != "total")
    found = f"{total} finding(s)" if report.completeness.complete else (
        f"incomplete scan, {total} finding(s)")
    subject = f"{org} security report: {record.target or record.seed_url} ({found})"
    try:
        message = build_report_email(
            subject=subject, recipients=list(row.get("recipients") or []),
            from_addr=str(config.get("from_addr") or ""), body_text=text, body_html=html,
            attachments=attachments, max_attachment_bytes=_max_attachment_bytes(),
        )
    except ValueError as exc:
        return _finish(st, row, now, "failed", f"could not build the email: {exc}",
                       scan_id=scan_id, actor=actor)
    if message.get(OMITTED_HEADER):
        from reports import pdf_report

        link = make_share("pdf" if row["format"] == "pdf" and pdf_report.available() else "html")
        link = link or public_scan_url(scan_id)
        if link:
            fill_link_placeholder(message, link)
            notes.append("report too large to attach; linked instead")
        else:
            _replace_placeholder_text(
                message, "(no link available: ask the sender for the report)"
            )
            notes.append("report too large to attach and no link could be created")

    result = await deliver_report(config, message, send=SMTP_SEND or send_via_smtp)
    detail = "; ".join([result.detail, *notes])
    return _finish(st, row, now, "sent" if result.ok else "failed", detail,
                   scan_id=scan_id, actor=actor, share_id=share_id)


async def run_due_report_schedules(st: Any, *, now: datetime | None = None) -> list[dict]:
    """Send every due report schedule. Each schedule's next run is advanced before
    it is sent, so a failing one does not retry on every tick."""
    now = now or _utcnow()
    out: list[dict] = []
    for row in st.repo.due_report_schedules(now):
        try:
            next_run = _spec(row).next_after(now)
        except ValueError:
            next_run = None  # an unparseable spec stops firing rather than spinning
        st.repo.update_report_schedule(row["id"], next_run_at=next_run)
        out.append(await send_report_schedule(st, row, now=now, actor="report-scheduler"))
    return out


# =============================================================== technologies
@router.get("/technologies", response_model=list[TechnologyOut])
async def technologies(request: Request, workspace_id: str | None = None) -> list[TechnologyOut]:
    """Technologies across the hosts the caller can see, from each host's newest
    finished scan: which hosts run each one, the versions disclosed, and how many
    run a version with known CVEs (reports/technologies.py)."""
    from detection.aggregation import normalize
    from reports.fixes import stack_from_findings
    from reports.technologies import HostScan, build_inventory
    from reports.trends import OPEN_STATUSES

    m = _m()
    caller = m._caller(request)
    scans = m._visible_scan_rows(caller)
    if workspace_id is not None:
        scans = [d for d in scans if d.get("workspace_id") == workspace_id]
    from api.policies import full_catalog_scan

    # Oldest first, so the last finished scan of a host is its newest. A host's newest
    # full scan is preferred: a focused scan or a retest says nothing about the checks
    # it left out (an outdated component the dependency check would have reported).
    newest: dict[str, dict] = {}
    newest_full: dict[str, dict] = {}
    for d in scans:
        if d.get("status") in _FINISHED:
            key = host_of(d.get("seed_url") or "") or d.get("seed_url") or d["id"]
            newest[key] = d
            if full_catalog_scan(d):
                newest_full[key] = d
    newest = {**newest, **newest_full}
    issues = m.state.list_issues(list(newest.values()))
    open_fps = {i["fingerprint"] for i in issues if str(i["status"]).lower() in OPEN_STATUSES}
    by_host: dict[str, dict[str, int]] = {}
    for i in issues:
        if i["fingerprint"] in open_fps:
            counts = by_host.setdefault(host_of(i["target_url"]) or "", {})
            sev = str(i["severity"]).lower()
            counts[sev] = counts.get(sev, 0) + 1
    hosts: list[HostScan] = []
    for host, d in newest.items():
        findings = normalize(m.state.repo.get_findings(d["id"]))
        stack = (d.get("result") or {}).get("stack")
        if not isinstance(stack, list):
            stack = stack_from_findings(findings)
        at = d.get("finished_at") or d.get("created_at")
        hosts.append(HostScan(
            host=host, scan_id=d["id"],
            scanned_at=at.isoformat() if hasattr(at, "isoformat") else (str(at) if at else None),
            stack=stack, findings=[f for f in findings if f.fingerprint in open_fps],
            open_counts=by_host.get(host, {}),
        ))
    return [TechnologyOut(**t) for t in build_inventory(hosts)]


# ====================================================================== trend
def _visibility_key(m: Any, caller: dict) -> tuple:
    if m._is_admin(caller):
        return ("admin",)
    return ("caller", caller.get("id"), tuple(sorted(m._caller_workspaces(caller))))


@router.get("/metrics/trend", response_model=TrendOut)
async def trend_metrics(
    request: Request,
    days: Annotated[int, Query(ge=1, le=365)] = 90,
    workspace_id: str | None = None,
    target: Annotated[str | None, Query(description="Substring of the host.")] = None,
) -> TrendOut:
    """Open issues per day by severity, new / fixed / accepted per day, and mean
    days to remediate per severity, over the issues the caller can see. Cached for
    60 s per visibility scope and parameters."""
    from reports.trends import OPEN_STATUSES, compute_trend, mttr_days

    m = _m()
    caller = m._caller(request)
    key = (_visibility_key(m, caller), days, workspace_id, (target or "").lower())
    cache: dict = getattr(m.state, "_trend_cache", None) or {}
    m.state._trend_cache = cache
    hit = cache.get(key)
    if hit is not None and hit[0] > time.monotonic():
        return hit[1]

    scans = m._visible_scan_rows(caller)
    if workspace_id is not None:
        scans = [d for d in scans if d.get("workspace_id") == workspace_id]
    issues = [
        i for i in m.state.list_issues(scans)
        if not target or target.lower() in (host_of(i["target_url"]) or "").lower()
    ]
    inputs = [
        {k: i.get(k) for k in ("fingerprint", "severity", "first_seen", "status", "updated_at")}
        for i in issues
    ]
    history = m.state.repo.triage_history_for([i["fingerprint"] for i in issues])
    now = _utcnow()
    points = compute_trend(inputs, history, days=max(days, 7), now=now)
    week = points[-7:]
    out = TrendOut(
        generated_at=now,
        days=[p.to_dict() for p in points[-days:]],
        mttr_days=mttr_days(history, inputs, now=now),
        totals={
            "open": sum(1 for i in issues if str(i["status"]).lower() in OPEN_STATUSES),
            "new_last_7d": sum(
                1 for i in issues
                if i.get("first_seen") is not None
                and _aware(i["first_seen"]) > now - timedelta(days=7)
            ),
            "fixed_last_7d": sum(p.fixed for p in week),
        },
    )
    if len(cache) > 500:
        cache.clear()
    cache[key] = (time.monotonic() + _TREND_CACHE_TTL_S, out)
    return out


@router.get("/metrics/forecast", response_model=ForecastOut)
async def forecast_metrics(
    request: Request,
    workspace_id: str | None = None,
    target: Annotated[str | None, Query(description="Substring of the host.")] = None,
    horizon_days: Annotated[int, Query(ge=1, le=365)] = 30,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> ForecastOut:
    """When open issues are likely to be fixed and which will miss their SLA, from
    the visible issues' own triage history (Kaplan–Meier; see reports/forecast.py).
    ``issues`` holds the ``limit`` most urgent; ``summary`` counts all of them.
    Cached for 60 s per visibility scope and parameters."""
    from reports.forecast import build_forecast

    m = _m()
    caller = m._caller(request)
    key = ("forecast", _visibility_key(m, caller), workspace_id, (target or "").lower(),
           horizon_days, limit)
    cache: dict = getattr(m.state, "_trend_cache", None) or {}
    m.state._trend_cache = cache
    hit = cache.get(key)
    if hit is not None and hit[0] > time.monotonic():
        return hit[1]

    scans = m._visible_scan_rows(caller)
    if workspace_id is not None:
        scans = [d for d in scans if d.get("workspace_id") == workspace_id]
    issues = [
        i for i in m.state.list_issues(scans)
        if not target or target.lower() in (host_of(i["target_url"]) or "").lower()
    ]
    history = m.state.repo.triage_history_for([i["fingerprint"] for i in issues])
    result = build_forecast(issues, history, now=_utcnow(), horizon_days=horizon_days)
    data = result.to_dict()
    out = ForecastOut(**{**data, "issues": data["issues"][:limit],
                         "issues_total": len(data["issues"])})
    if len(cache) > 500:
        cache.clear()
    cache[key] = (time.monotonic() + _TREND_CACHE_TTL_S, out)
    return out


# ====================================================================== export
class _LazyFindings(Mapping):
    """``scan id -> findings`` loaded on access, so the export streams scan by scan
    instead of reading every finding up front. Each finding carries its triage
    status."""

    def __init__(self, st: Any, ids: list[str]) -> None:
        self._st, self._ids = st, ids

    def __getitem__(self, scan_id: str) -> list[dict]:
        from integrations.notifications import finding_to_dict

        findings = self._st.repo.get_findings(scan_id)
        triage = self._st.triage_for(list({f.fingerprint for f in findings})) if findings else {}
        return [
            {**finding_to_dict(f), "verified": bool(f.verified),
             "status": (triage.get(f.fingerprint) or {}).get("status") or "new"}
            for f in findings
        ]

    def __iter__(self) -> Iterator[str]:
        return iter(self._ids)

    def __len__(self) -> int:
        return len(self._ids)


@router.get("/exports/findings.ndjson")
async def export_findings(
    request: Request,
    since: Annotated[
        datetime | None, Query(description="ISO-8601; scans finished at or after.")
    ] = None,
    workspace_id: str | None = None,
) -> StreamingResponse:
    """Every finding of every completed scan the caller can see, as SIEM-shaped
    NDJSON (one ``finding`` event per finding plus a ``scan`` summary per scan;
    ``event`` = "scan.export")."""
    from integrations.siem import export_ndjson

    m = _m()
    caller = m._caller(request)
    rows = m.state.repo.list_scans() if m._is_admin(caller) else m._visible_scan_rows(caller)
    scans = [
        d for d in rows
        if d.get("status") == "completed"
        and (workspace_id is None or d.get("workspace_id") == workspace_id)
    ]
    since = _aware(since)
    m.state.audit.record(
        "findings.exported", actor=caller["id"], scans=len(scans),
        since=since.isoformat() if since else None, workspace_id=workspace_id,
    )
    filename = f"novascan-findings-{_utcnow():%Y%m%d}.ndjson"
    return StreamingResponse(
        export_ndjson(scans, _LazyFindings(m.state, [d["id"] for d in scans]), since=since),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="{filename}"',
                 "Cache-Control": "no-store"},
    )
