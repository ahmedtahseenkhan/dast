"""Notifications wired into the scan lifecycle (scan.completed / scan.failed /
finding.new_high / finding.regressed), their failure handling, the hourly SLA
breach sweep, and the maintenance gate the scheduler loop uses."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx

import api.state as apistate
from api.state import AppState
from detection import Finding, Severity
from integrations import NotificationRule, Notifier
from scanner.http_engine import FormLoginConfig
from scanner.scope import ScopeConfig, ScopeRule
from tests._fake_engine import FixedFindingsEngine as _FakeEngine

HOOK = "https://hooks.example.com/novascan"
HTML = {"content-type": "text/html"}


def _finding(check: str = "sql-injection", severity: Severity = Severity.HIGH,
             *, verified: bool = True) -> Finding:
    # A demonstrated High (an error-based SQL injection that reproduced): an unconfirmed
    # one is held at Medium by the evidence gate and pages no one (test below).
    return Finding(check_id=check, title=f"{check} finding", severity=severity,
                   confidence=0.9, cwe="CWE-89", target_url="https://app.example.com/s",
                   param="id", location="query", method="GET",
                   evidence={"technique": "error-based"}, remediation="fix",
                   verified=verified)


def _state(events: set[str]) -> AppState:
    state = AppState(audit_path=None)
    state.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    state.authorize("app.example.com", authorized_by="tester@corp")
    state.repo.create_integration("hook", "webhook", "hook", {"url": HOOK},
                                  rules={"events": sorted(events)})
    return state


def _events(route) -> list[tuple[str, dict]]:  # type: ignore[no-untyped-def]
    return [
        (c.request.headers["X-NovaScan-Event"], json.loads(c.request.content))
        for c in route.calls
    ]


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REVERIFY", "0")
    monkeypatch.setenv("DAST_PUBLIC_URL", "https://novascan.example.com/")
    for name in ("DAST_NOTIFY_WEBHOOK", "DAST_NOTIFY_SLACK", "DAST_NOTIFY_TEAMS"):
        monkeypatch.delenv(name, raising=False)


def _site() -> None:
    respx.get(host="app.example.com", path="/").mock(
        return_value=httpx.Response(200, text="<html>hi</html>", headers=HTML))


@respx.mock
async def test_completed_new_high_then_regressed(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _site()
    hook = respx.post(HOOK).mock(return_value=httpx.Response(204))
    high, low = _finding(), _finding("banner", Severity.LOW)
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([high, low]))
    state = _state({"scan.completed", "finding.new_high", "finding.regressed"})

    first = state.create_scan("https://app.example.com/", max_pages=1)
    await state.run_scan(first)
    assert first.status == "completed", first.error
    events = _events(hook)
    names = [e for e, _ in events]
    assert names.count("scan.completed") == 1 and names.count("finding.new_high") == 1
    completed = next(p for e, p in events if e == "scan.completed")
    assert completed["scan"]["id"] == first.id
    assert completed["scan_url"] == f"https://novascan.example.com/scans/{first.id}"
    new_high = next(p for e, p in events if e == "finding.new_high")
    assert new_high["finding"]["check_id"] == "sql-injection"

    # Same finding again: not new. Closed as fixed in between: regressed.
    state.set_triage(high.fingerprint, "fixed", note="patched", updated_by="dev")
    before = len(hook.calls)
    second = state.create_scan("https://app.example.com/", max_pages=1)
    await state.run_scan(second)
    later = _events(hook)[before:]
    assert "finding.new_high" not in [e for e, _ in later]
    regressed = [p for e, p in later if e == "finding.regressed"]
    assert len(regressed) == 1 and regressed[0]["finding"]["check_id"] == "sql-injection"
    assert regressed[0]["previous_status"] == "fixed"


@respx.mock
async def test_failed_scan_emits_scan_failed_only() -> None:
    respx.get(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(200, text="login", headers=HTML))
    respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(200, text="Bad", headers=HTML))
    hook = respx.post(HOOK).mock(return_value=httpx.Response(204))
    state = _state({"scan.completed", "scan.failed"})
    record = state.create_scan("https://app.example.com/login", login=FormLoginConfig(
        login_url="https://app.example.com/login", username_field="u", password_field="p",
        username="a", password="b", success_contains="Welcome"))
    await state.run_scan(record)
    assert record.status == "failed"
    events = _events(hook)
    assert [e for e, _ in events] == ["scan.failed"]
    assert "authentication_failed" in events[0][1]["error"]


@respx.mock
async def test_notification_failure_never_fails_the_scan(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _site()
    respx.post(HOOK).mock(return_value=httpx.Response(400))
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([]))
    state = _state({"scan.completed"})
    record = state.create_scan("https://app.example.com/", max_pages=1)
    await state.run_scan(record)
    assert record.status == "completed"
    failed = state.audit.find("notification.failed")
    assert failed and failed[0].detail["notification_event"] == "scan.completed"


async def test_notifier_exception_is_audited_not_raised(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    state = _state({"scan.completed"})

    async def explode(event, payload):  # type: ignore[no-untyped-def]
        raise RuntimeError("smtp on fire")

    notifier = state.current_notifier()
    monkeypatch.setattr(notifier, "notify", explode)
    record = state.create_scan("https://app.example.com/")
    record.status = "completed"
    await state._notify_lifecycle(record, {})  # noqa: SLF001
    assert state.audit.find("notification.failed")


def test_legacy_notify_scan_complete_path_is_gone() -> None:
    assert not hasattr(AppState, "_notify_complete")


# ------------------------------------------------------------------- SLA sweep
def _seed_issue(state: AppState, severity: Severity, first_seen: datetime, sid: str) -> Finding:
    f = _finding(f"chk-{sid}", severity)
    state.repo.create_scan({"id": sid, "seed_url": "https://app.example.com/",
                            "target": "app.example.com", "status": "completed",
                            "created_at": first_seen})
    state.repo.save_findings(sid, [f], seen_at=first_seen)
    return f


async def test_sla_sweep_emits_once_per_breached_open_issue() -> None:
    state = AppState(audit_path=None)
    sent: list[tuple[str, dict]] = []

    class Recorder(Notifier):
        async def notify(self, event, payload):  # type: ignore[no-untyped-def]
            sent.append((event, dict(payload)))
            return {"sent": 1, "skipped": False, "errors": []}

    state.notifier = Recorder([NotificationRule(channel="webhook", config={"url": HOOK},
                                                events={"sla.breached"})])
    now = datetime(2026, 6, 1, tzinfo=UTC)
    breached = _seed_issue(state, Severity.CRITICAL, now - timedelta(days=10), "a")  # 7d SLA
    _seed_issue(state, Severity.HIGH, now - timedelta(days=10), "b")  # 30d: not yet
    closed = _seed_issue(state, Severity.CRITICAL, now - timedelta(days=20), "c")
    state.set_triage(closed.fingerprint, "accepted_risk", note="waf", updated_by="me")

    assert await state.sweep_sla_breaches(now) == [breached.fingerprint]
    assert [e for e, _ in sent] == ["sla.breached"]
    payload = sent[0][1]
    assert payload["finding"]["fingerprint"] == breached.fingerprint
    assert payload["due"] == (now - timedelta(days=3)).isoformat()
    assert payload["scan"]["id"] == "a"
    notified = state.repo.get_triage_map([breached.fingerprint])[breached.fingerprint]
    assert notified["sla_notified_at"] == now

    # Next sweep: nothing new.
    assert await state.sweep_sla_breaches(now + timedelta(hours=1)) == []
    assert len(sent) == 1
    # A later due date (deadline extended, then missed again) notifies again.
    state.set_triage(breached.fingerprint, "confirmed", updated_by="me",
                     due_at=now + timedelta(days=1))
    assert await state.sweep_sla_breaches(now + timedelta(days=2)) == [breached.fingerprint]
    assert len(sent) == 2


async def test_maintenance_tick_runs_at_most_hourly(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    state = AppState(audit_path=None)
    runs: list[str] = []

    async def sweep(now=None):  # type: ignore[no-untyped-def]
        runs.append("sla")
        return []

    async def sync(actor="tracker-sync", retest=True):  # type: ignore[no-untyped-def]
        runs.append("tickets")
        return {"checked": 0, "closed": [], "errors": []}

    monkeypatch.setattr(state, "sweep_sla_breaches", sweep)
    monkeypatch.setattr(state, "sync_tickets", sync)
    t0 = datetime(2026, 6, 1, tzinfo=UTC)
    assert await state.maintenance_tick(t0) is not None
    assert await state.maintenance_tick(t0 + timedelta(minutes=59)) is None
    assert await state.maintenance_tick(t0 + timedelta(minutes=61)) is not None
    assert runs == ["sla", "tickets", "sla", "tickets"]


async def test_scheduler_loop_runs_maintenance_only_with_the_lease(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import asyncio

    import api.main as apimain

    apimain.state = AppState(audit_path=None)
    ticks: list[object] = []

    async def fake_tick():  # type: ignore[no-untyped-def]
        return ticks.pop(0)

    maint: list[int] = []

    async def fake_maintenance(now=None, *, force=False):  # type: ignore[no-untyped-def]
        maint.append(1)

    sleeps = {"n": 0}

    async def fake_sleep(_):  # type: ignore[no-untyped-def]
        sleeps["n"] += 1
        if sleeps["n"] > 2:
            raise asyncio.CancelledError

    ticks.extend([None, []])  # first tick: another replica holds the lease
    monkeypatch.setattr(apimain, "_scheduler_tick", fake_tick)
    monkeypatch.setattr(apimain.state, "maintenance_tick", fake_maintenance)
    monkeypatch.setattr(apimain.asyncio, "sleep", fake_sleep)
    with pytest.raises(asyncio.CancelledError):
        await apimain._scheduler_loop()  # noqa: SLF001
    assert maint == [1]


@respx.mock
async def test_an_unconfirmed_high_pages_no_one(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """A High that did not reproduce is held at Medium by the evidence gate
    (detection.provenance.gate_by_evidence), so it raises no "new high" alert: in four
    owner-reviewed reports every false High was such a finding."""
    _site()
    hook = respx.post(HOOK).mock(return_value=httpx.Response(204))
    lead = _finding(verified=False)
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([lead]))
    state = _state({"scan.completed", "finding.new_high"})
    record = state.create_scan("https://app.example.com/", max_pages=1)
    await state.run_scan(record)
    assert [e for e, _ in _events(hook)] == ["scan.completed"]
    (held,) = record.findings
    assert str(held.severity) == "medium" and held.evidence["severity_before_gate"] == "high"
