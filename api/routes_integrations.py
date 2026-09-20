"""Outbound integrations: notification channels and issue trackers.

Roles (enforced by the auth middleware's ``_required_role``): managing
``/integrations`` is admin-only because the configs hold third-party credentials;
``POST /integrations/sync-tickets`` and ``POST /findings/{fp}/ticket`` are operator.

Secrets never leave the server: every response redacts config values whose key
names a credential (token / secret / password / api_key / key, which covers the
SIEM ``shared_key``), every ``headers`` value, plus channel URLs that are
credentials in themselves (Slack / Teams incoming webhooks), to their last four
characters. A PATCH that sends a redacted value back unchanged keeps the stored
secret (header by header too), so an edit form can round-trip what it was given.

SIEM destinations (splunk_hec / syslog / http_ndjson / elastic / sentinel) are
integrations too: ``config`` is the sink config of integrations/siem.py (``kind``
implied), ``rules`` = {events, min_severity, workspace_id} where events is a subset
of :data:`SIEM_EVENTS`.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response

from storage.repository import (
    CHANNEL_INTEGRATION_KINDS,
    SIEM_INTEGRATION_KINDS,
    TRACKER_INTEGRATION_KINDS,
)

from .schemas import (
    IntegrationIn,
    IntegrationOut,
    IntegrationPatchIn,
    IntegrationTestOut,
    TicketIn,
    TicketOut,
    TicketSyncOut,
)

router = APIRouter()

_SECRET_MARKERS = ("token", "secret", "password", "api_key", "key")
# Channels whose URL *is* the credential (anyone holding it can post).
_SECRET_URL_KINDS = ("slack", "teams")
# Kinds whose URL path/query may carry a token: show the origin only.
_PATH_SECRET_URL_KINDS = ("webhook", "http_ndjson")
SIEM_EVENTS = (
    "scan.completed", "scan.failed", "finding.new_high", "finding.regressed",
    "sla.breached", "finding.all",
)
_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _m():  # type: ignore[no-untyped-def]
    # api.main owns `state` (tests swap it per test), so look it up per request.
    from . import main

    return main


# ------------------------------------------------------------------ redaction
def _mask(value: Any) -> str:
    text = str(value)
    return f"****{text[-4:]}" if len(text) > 8 else "****"


def _is_secret_key(key: str) -> bool:
    low = key.lower()
    return any(marker in low for marker in _SECRET_MARKERS)


def _redact_url(kind: str, url: Any) -> Any:
    if not isinstance(url, str) or not url:
        return url
    if kind in _SECRET_URL_KINDS:
        return _mask(url)
    if kind in _PATH_SECRET_URL_KINDS:
        parts = urlsplit(url)
        # The endpoint's origin is useful to see; its path/query may carry a token.
        if parts.path.strip("/") or parts.query:
            return f"{parts.scheme}://{parts.netloc}/{_mask(url)}"
    return url


def redact_config(kind: str, config: dict | None) -> dict | None:
    """A copy of ``config`` safe to return to a browser."""
    if config is None:
        return None

    def walk(obj: Any, all_secret: bool = False) -> Any:
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            for k, v in obj.items():
                key = str(k)
                if key.lower() == "headers" and isinstance(v, dict):
                    out[key] = {hk: _mask(hv) for hk, hv in v.items()}
                elif isinstance(v, dict | list):
                    out[key] = walk(v, all_secret or _is_secret_key(key))
                elif v is not None and (all_secret or _is_secret_key(key)):
                    out[key] = _mask(v)
                else:
                    out[key] = v
            return out
        if isinstance(obj, list):
            return [walk(v, all_secret) for v in obj]
        return _mask(obj) if all_secret and obj is not None else obj

    redacted = walk(dict(config))
    if "url" in redacted:
        redacted["url"] = _redact_url(kind, config.get("url"))
    return redacted


def _merge_config(kind: str, stored: dict, incoming: dict) -> dict:
    """Apply a PATCH's config over the stored one, keeping any secret the client
    echoed back in its redacted form."""
    redacted = redact_config(kind, stored) or {}
    merged = dict(stored)
    for key, value in incoming.items():
        if (
            key.lower() == "headers"
            and isinstance(value, dict)
            and isinstance(stored.get(key), dict)
        ):
            old, masked = stored[key], redacted.get(key) or {}
            merged[key] = {
                hk: (old[hk] if hk in old and hv == masked.get(hk) and hv != old[hk] else hv)
                for hk, hv in value.items()
            }
            continue
        if key in stored and value == redacted.get(key) and value != stored[key]:
            continue  # the placeholder we handed out: keep the real value
        merged[key] = value
    return merged


def _out(row: dict) -> IntegrationOut:
    config = row["config"]
    if config is not None and row["kind"] in SIEM_INTEGRATION_KINDS:
        config = {k: v for k, v in config.items() if k != "kind"}
    return IntegrationOut(
        id=row["id"], kind=row["kind"], name=row["name"],
        config=redact_config(row["kind"], config), rules=row["rules"] or {},
        enabled=row["enabled"], created_at=row["created_at"], updated_at=row["updated_at"],
    )


# ----------------------------------------------------------------- validation
def _validate(kind: str, name: str, config: dict, rules: dict, enabled: bool) -> dict:
    """Validate a would-be integration; return the config to store. 422 if invalid."""
    from integrations import tracker_from_config

    from .state import channel_rule_from_integration

    if kind in TRACKER_INTEGRATION_KINDS:
        stored = {**config, "provider": kind}
        try:
            tracker_from_config(stored)
        except (ValueError, TypeError, AttributeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return stored
    if kind in SIEM_INTEGRATION_KINDS:
        return _validate_siem(kind, config, rules)
    if kind in CHANNEL_INTEGRATION_KINDS:
        try:
            channel_rule_from_integration({
                "id": "", "kind": kind, "name": name, "config": config, "rules": rules,
                "enabled": enabled,
            })
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return dict(config)
    raise HTTPException(status_code=422, detail=f"unknown integration kind {kind!r}")


def _validate_siem(kind: str, config: dict, rules: dict) -> dict:
    from integrations.siem import sink_from_config

    stored = {k: v for k, v in config.items() if k != "kind"}
    stored["kind"] = kind
    try:
        sink_from_config(stored)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    events = (rules or {}).get("events")
    if events is not None:
        if not isinstance(events, list) or not events:
            raise HTTPException(status_code=422, detail="rules.events must be a non-empty list")
        unknown = sorted({str(e) for e in events} - set(SIEM_EVENTS))
        if unknown:
            raise HTTPException(
                status_code=422,
                detail=f"unknown SIEM event(s) {unknown}; expected a subset of "
                f"{list(SIEM_EVENTS)}",
            )
    min_sev = (rules or {}).get("min_severity")
    if min_sev is not None and str(min_sev).lower() not in _SEVERITIES:
        raise HTTPException(
            status_code=422, detail=f"rules.min_severity must be one of {list(_SEVERITIES)}"
        )
    return stored


def _require_integration(integration_id: str) -> dict:
    row = _m().state.repo.get_integration(integration_id)
    if row is None:
        raise HTTPException(status_code=404, detail="integration not found")
    return row


def _undecryptable(row: dict) -> HTTPException:
    return HTTPException(
        status_code=409,
        detail="the stored config could not be decrypted (DAST_SECRET_KEY changed?) — "
        "re-enter it with PATCH /integrations/{id}",
    )


# --------------------------------------------------------------------- routes
@router.post("/integrations/sync-tickets", response_model=TicketSyncOut)
async def sync_tickets(request: Request) -> TicketSyncOut:
    """Pull every ticketed finding's tracker status now (also runs hourly). A ticket
    closed in the tracker marks the finding fixed and triggers a retest."""
    m = _m()
    result = await m.state.sync_tickets(actor=m._caller(request)["id"])
    return TicketSyncOut(**result)


@router.post("/integrations", response_model=IntegrationOut, status_code=201)
async def create_integration(payload: IntegrationIn, request: Request) -> IntegrationOut:
    m = _m()
    config = _validate(
        payload.kind, payload.name, payload.config, payload.rules, payload.enabled
    )
    row = m.state.repo.create_integration(
        uuid.uuid4().hex, payload.kind, payload.name.strip(), config,
        rules=payload.rules, enabled=payload.enabled,
    )
    m.state.rebuild_notifier()
    m.state.rebuild_siem_sinks()
    m.state.audit.record(
        "integration.created", integration_id=row["id"], kind=row["kind"], name=row["name"],
        actor=m._caller(request)["id"],
    )
    return _out(row)


@router.get("/integrations", response_model=list[IntegrationOut])
async def list_integrations(kind: str | None = None) -> list[IntegrationOut]:
    return [_out(r) for r in _m().state.repo.list_integrations(kind=kind)]


@router.get("/integrations/{integration_id}", response_model=IntegrationOut)
async def get_integration(integration_id: str) -> IntegrationOut:
    return _out(_require_integration(integration_id))


@router.patch("/integrations/{integration_id}", response_model=IntegrationOut)
async def update_integration(
    integration_id: str, payload: IntegrationPatchIn, request: Request
) -> IntegrationOut:
    m = _m()
    row = _require_integration(integration_id)
    fields = payload.model_dump(exclude_unset=True)
    if row["config"] is None and "config" not in fields:
        raise _undecryptable(row)
    stored = row["config"] or {}
    config = (
        _merge_config(row["kind"], stored, fields["config"] or {})
        if fields.get("config") is not None
        else stored
    )
    name = fields["name"] if fields.get("name") is not None else row["name"]
    rules = fields["rules"] if fields.get("rules") is not None else row["rules"]
    enabled = fields["enabled"] if fields.get("enabled") is not None else row["enabled"]
    config = _validate(row["kind"], name, config, rules, enabled)
    m.state.repo.update_integration(
        integration_id,
        name=name.strip() if fields.get("name") is not None else None,
        config=config if fields.get("config") is not None else None,
        rules=rules if fields.get("rules") is not None else None,
        enabled=fields.get("enabled"),
    )
    m.state.rebuild_notifier()
    m.state.rebuild_siem_sinks()
    m.state.audit.record(
        "integration.updated", integration_id=integration_id, fields=sorted(fields),
        actor=m._caller(request)["id"],
    )
    return _out(_require_integration(integration_id))


@router.delete("/integrations/{integration_id}", status_code=204)
async def delete_integration(integration_id: str, request: Request) -> Response:
    m = _m()
    if not m.state.repo.delete_integration(integration_id):
        raise HTTPException(status_code=404, detail="integration not found")
    m.state.rebuild_notifier()
    m.state.rebuild_siem_sinks()
    m.state.audit.record(
        "integration.deleted", integration_id=integration_id, actor=m._caller(request)["id"]
    )
    return Response(status_code=204)


@router.post("/integrations/{integration_id}/test", response_model=IntegrationTestOut)
async def test_integration(integration_id: str) -> IntegrationTestOut:
    """Channel: deliver a sample ``scan.completed`` through this integration alone
    (ignoring its event / severity / workspace filters) and report the outcome.
    Tracker: construct the client from the stored config — the tracker APIs offer
    no side-effect-free credential check, so nothing is sent."""
    from integrations import NotificationRule, Notifier

    from .state import channel_rule_from_integration

    row = _require_integration(integration_id)
    if row["config"] is None:
        raise _undecryptable(row)
    if row["kind"] in SIEM_INTEGRATION_KINDS:
        return await _test_siem(row)
    if row["kind"] in TRACKER_INTEGRATION_KINDS:
        _validate(row["kind"], row["name"], row["config"], row["rules"], True)
        return IntegrationTestOut(ok=True, detail="configuration accepted")
    try:
        rule = channel_rule_from_integration(row)
    except (ValueError, KeyError, TypeError) as exc:
        return IntegrationTestOut(ok=False, detail=f"invalid configuration: {exc}")
    probe = NotificationRule(
        channel=rule.channel, config=rule.config, events=frozenset({"scan.completed"}),
        name=rule.name,
    )
    now = datetime.now(UTC).isoformat()
    payload = {
        "scan": {
            "id": "novascan-test", "target": "example.com",
            "seed_url": "https://example.com/", "status": "completed",
            "started_at": now, "finished_at": now,
        },
        "findings": [],
        "test": True,
    }
    report = await Notifier(rules=[probe]).notify("scan.completed", payload)
    errors = [str(e) for e in report.get("errors") or []]
    sent = int(report.get("sent") or 0)
    return IntegrationTestOut(
        ok=sent > 0 and not errors,
        detail="test notification delivered" if sent and not errors else "delivery failed",
        sent=sent, errors=errors,
    )


async def _test_siem(row: dict) -> IntegrationTestOut:
    """Send one synthetic ``scan.completed`` summary event through this sink."""
    from integrations.siem import siem_events, sink_from_config

    try:
        sink = sink_from_config({**row["config"], "kind": row["kind"]})
    except (ValueError, TypeError) as exc:
        return IntegrationTestOut(ok=False, detail=f"invalid configuration: {exc}", sent=0)
    now = datetime.now(UTC)
    scan = {
        "id": "novascan-test", "target": "example.com", "seed_url": "https://example.com/",
        "status": "completed", "started_at": now, "finished_at": now,
    }
    events = siem_events(scan, [], event="scan.completed")
    try:
        result = await sink.send(events)
    except Exception as exc:  # noqa: BLE001 — sinks never raise, but be safe
        return IntegrationTestOut(ok=False, detail="delivery failed", sent=0,
                                  errors=[type(exc).__name__])
    errors = [str(e) for e in result.errors]
    ok = result.sent > 0 and not errors
    return IntegrationTestOut(
        ok=ok, detail="test event delivered" if ok else "delivery failed",
        sent=result.sent, errors=errors,
    )


@router.post("/findings/{fingerprint}/ticket", response_model=TicketOut)
async def create_ticket(fingerprint: str, payload: TicketIn, request: Request) -> TicketOut:
    """Open an issue-tracker ticket for an issue from its latest occurrence (the
    finding, its proving request/response and a curl reproduction). 409 if the
    issue already has a ticket, unless ``force``."""
    from integrations import TrackerError

    from .state import public_scan_url

    m = _m()
    caller = m._require_fingerprint(request, fingerprint)
    integration = _require_integration(payload.integration_id)
    if integration["kind"] not in TRACKER_INTEGRATION_KINDS:
        raise HTTPException(
            status_code=422, detail=f"integration {payload.integration_id} is not a tracker"
        )
    if not integration["enabled"]:
        raise HTTPException(status_code=422, detail="that integration is disabled")
    if integration["config"] is None:
        raise _undecryptable(integration)
    triage = m.state.triage_for([fingerprint]).get(fingerprint, {})
    if triage.get("ticket_key") and not payload.force:
        raise HTTPException(
            status_code=409,
            detail=f"a ticket already exists ({triage['ticket_key']}: "
            f"{triage.get('ticket_url') or ''}); pass force=true to open another",
        )
    # Latest occurrence among the scans the caller can see.
    rows = sorted(
        m._visible_scan_rows(caller),
        key=lambda d: d.get("created_at") or datetime.min.replace(tzinfo=UTC),
        reverse=True,
    )
    finding, scan_id = None, None
    for d in rows:
        finding = next(
            (f for f in m.state.repo.get_findings(d["id"]) if f.fingerprint == fingerprint),
            None,
        )
        if finding is not None:
            scan_id = d["id"]
            break
    if finding is None or scan_id is None:
        raise HTTPException(status_code=404, detail="no finding with that fingerprint")
    client = m.state.tracker_for_integration(integration["id"])
    if client is None:
        raise HTTPException(status_code=422, detail="tracker configuration is invalid")
    body = m._finding_out(finding, triage=triage).model_dump(mode="json")
    body["scan_id"] = scan_id
    try:
        issue = await client.create_issue(body, scan_url=public_scan_url(scan_id) or "")
    except TrackerError as exc:
        raise HTTPException(
            status_code=502, detail=f"tracker refused the ticket: {exc}"
        ) from exc
    m.state.repo.set_triage_ticket(fingerprint, issue.url, issue.key, integration["id"])
    m.state.repo.append_triage_history(
        fingerprint, triage.get("status") or "new",
        note=f"ticket {issue.key} opened in {integration['kind']}: {issue.url}",
        assignee=triage.get("assignee"), actor=caller["id"],
    )
    m.state.audit.record(
        "finding.ticket_created", fingerprint=fingerprint, ticket_key=issue.key,
        integration_id=integration["id"], actor=caller["id"],
    )
    return TicketOut(url=issue.url, key=issue.key)
