"""SIEM destinations as integrations: validation, redaction, the test endpoint,
streaming from the scan completion path (rules, background delivery, failures
audited) and the bulk NDJSON findings export."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
import api.state as apistate
from api.state import AppState
from detection import Finding, Severity
from scanner.scope import ScopeConfig, ScopeRule

HEC_TOKEN = "hec-0000-1111-2222-SECRETTOKEN"
COLLECTOR = "https://collector.example.com/ingest"
HTML = {"content-type": "text/html"}


def _finding(check: str = "sqli", severity: Severity = Severity.HIGH) -> Finding:
    return Finding(check_id=check, title=f"{check} finding", severity=severity,
                   confidence=0.9, cwe="CWE-89", target_url="https://app.example.com/s",
                   param="id", location="query", method="GET",
                   evidence={"summary": "boolean-based blind"}, remediation="fix")


class Env:
    def __init__(self) -> None:
        apimain.state = AppState(audit_path=None, auth_enabled=True)
        self.state = apimain.state
        self.client = TestClient(apimain.app)
        _, admin, _ = self.state.create_token("admin", role="admin")
        self.op_id, op, _ = self.state.create_token("op", role="operator")
        _, viewer, _ = self.state.create_token("viewer", role="viewer")
        self.admin = {"Authorization": f"Bearer {admin}"}
        self.op = {"Authorization": f"Bearer {op}"}
        self.viewer = {"Authorization": f"Bearer {viewer}"}


@pytest.fixture
def env() -> Env:
    return Env()


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REVERIFY", "0")
    for name in ("DAST_NOTIFY_WEBHOOK", "DAST_NOTIFY_SLACK", "DAST_NOTIFY_TEAMS"):
        monkeypatch.delenv(name, raising=False)


# ------------------------------------------------------------------ CRUD
def test_siem_integration_crud_validation_and_redaction(env: Env) -> None:
    body = {"kind": "splunk_hec", "name": "splunk",
            "config": {"url": "https://splunk.example.com:8088", "token": HEC_TOKEN},
            "rules": {"events": ["scan.completed", "finding.all"], "min_severity": "high"}}
    assert env.client.post("/integrations", json=body, headers=env.op).status_code == 403
    r = env.client.post("/integrations", json=body, headers=env.admin)
    assert r.status_code == 201, r.text
    assert HEC_TOKEN not in r.text and r.json()["config"]["token"].startswith("****")
    assert "kind" not in r.json()["config"]
    iid = r.json()["id"]
    stored = env.state.repo.get_integration(iid)["config"]
    assert stored["token"] == HEC_TOKEN and stored["kind"] == "splunk_hec"
    assert [row["id"] for row, _ in env.state.current_siem_sinks()] == [iid]

    missing = {**body, "config": {"url": "https://splunk.example.com"}}
    assert env.client.post("/integrations", json=missing, headers=env.admin).status_code == 422
    bad_event = {**body, "rules": {"events": ["scan.exploded"]}}
    assert env.client.post("/integrations", json=bad_event, headers=env.admin).status_code == 422
    bad_sev = {**body, "rules": {"min_severity": "urgent"}}
    assert env.client.post("/integrations", json=bad_sev, headers=env.admin).status_code == 422

    sentinel = {"kind": "sentinel", "name": "s", "config": {
        "workspace_id": "0f8c7e7c-0000-4000-8000-000000000000",
        "shared_key": "c2VjcmV0LXNoYXJlZC1rZXktdmFsdWU="}}
    r = env.client.post("/integrations", json=sentinel, headers=env.admin)
    assert r.status_code == 201, r.text
    assert "c2VjcmV0" not in r.text


def test_headers_are_redacted_and_round_trip(env: Env) -> None:
    body = {"kind": "http_ndjson", "name": "collector", "config": {
        "url": COLLECTOR + "?token=querysecret",
        "headers": {"Authorization": "Bearer hdr-secret-9999"},
        "secret": "hmac-secret-value"}}
    r = env.client.post("/integrations", json=body, headers=env.admin)
    assert r.status_code == 201, r.text
    assert "hdr-secret" not in r.text and "querysecret" not in r.text
    assert "hmac-secret-value" not in r.text
    iid, config = r.json()["id"], r.json()["config"]
    patched = env.client.patch(f"/integrations/{iid}", json={"config": config},
                               headers=env.admin)
    assert patched.status_code == 200, patched.text
    stored = env.state.repo.get_integration(iid)["config"]
    assert stored["headers"] == {"Authorization": "Bearer hdr-secret-9999"}
    assert stored["secret"] == "hmac-secret-value" and "querysecret" in stored["url"]


@respx.mock
def test_test_endpoint_sends_one_synthetic_event(env: Env) -> None:
    route = respx.post("https://splunk.example.com:8088/services/collector/event").mock(
        return_value=httpx.Response(200, json={"code": 0, "text": "Success"}))
    r = env.client.post("/integrations", headers=env.admin, json={
        "kind": "splunk_hec", "name": "s",
        "config": {"url": "https://splunk.example.com:8088", "token": HEC_TOKEN}})
    out = env.client.post(f"/integrations/{r.json()['id']}/test", headers=env.admin).json()
    assert out == {"ok": True, "detail": "test event delivered", "sent": 1, "errors": []}
    assert route.call_count == 1
    event = json.loads(route.calls[0].request.content)["event"]
    assert event["event_type"] == "scan" and event["scan_id"] == "novascan-test"

    route.mock(return_value=httpx.Response(403))
    out = env.client.post(f"/integrations/{r.json()['id']}/test", headers=env.admin).json()
    assert out["ok"] is False and out["sent"] == 0 and out["errors"]
    assert HEC_TOKEN not in json.dumps(out)


# ------------------------------------------------------------ streaming
class _FakeEngine:
    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings

    async def run(self, prober, inputs, endpoints, on_progress=None):  # type: ignore[no-untyped-def]
        return list(self.findings)


def _scan_state(rules: dict, url: str = COLLECTOR) -> AppState:
    state = AppState(audit_path=None)
    state.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    state.authorize("app.example.com", authorized_by="tester@corp")
    state.repo.create_integration("siem", "http_ndjson", "collector",
                                  {"kind": "http_ndjson", "url": url}, rules=rules)
    return state


def _lines(route) -> list[dict]:  # type: ignore[no-untyped-def]
    return [json.loads(line) for c in route.calls
            for line in c.request.content.decode().splitlines() if line]


@respx.mock
async def test_completed_scan_streams_matching_events(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    respx.get(host="app.example.com", path="/").mock(
        return_value=httpx.Response(200, text="<html>hi</html>", headers=HTML))
    collector = respx.post(COLLECTOR).mock(return_value=httpx.Response(202))
    high, low = _finding("sqli"), _finding("banner", Severity.LOW)
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([high, low]))
    state = _scan_state({"events": ["scan.completed", "finding.all", "finding.new_high"],
                         "min_severity": "high"})
    record = state.create_scan("https://app.example.com/", max_pages=1)
    await state.run_scan(record)
    assert record.status == "completed", record.error
    await state.wait_for_siem()
    events = _lines(collector)
    names = [(e["event"], e["event_type"]) for e in events]
    # min_severity high drops the low finding from finding events, not from the counts.
    assert names.count(("finding.all", "finding")) == 1
    assert names.count(("finding.new_high", "finding")) == 1
    summary = next(e for e in events if e["event_type"] == "scan")
    assert summary["event"] == "scan.completed" and summary["counts"]["total"] == 2
    assert all(e["scan_id"] == record.id for e in events)
    assert not [e for e in state.audit.events() if e.event == "siem.failed"]


@respx.mock
async def test_workspace_rule_and_failed_scan_event(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    collector = respx.post(COLLECTOR).mock(return_value=httpx.Response(202))
    state = _scan_state({"events": ["scan.failed"], "workspace_id": "ws-other"})
    record = state.create_scan("https://app.example.com/", max_pages=1)
    record.status, record.error = "failed", "boom"
    for ev in state.siem_events_for_scan({"events": ["scan.failed"]}, record, {}, None):
        assert ev["event"] == "scan.failed"
    state._schedule_siem(record, {})  # noqa: SLF001
    await state.wait_for_siem()
    assert collector.call_count == 0  # workspace does not match
    state.repo.update_integration("siem", rules={"events": ["scan.failed"]})
    state._schedule_siem(record, {})  # noqa: SLF001
    await state.wait_for_siem()
    assert [e["event"] for e in _lines(collector)] == ["scan.failed"]


@respx.mock
async def test_delivery_failure_is_audited_and_never_fails_the_scan(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    respx.get(host="app.example.com", path="/").mock(
        return_value=httpx.Response(200, text="<html>hi</html>", headers=HTML))
    respx.post(COLLECTOR).mock(return_value=httpx.Response(400))
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([_finding()]))
    state = _scan_state({"events": ["scan.completed"]})
    record = state.create_scan("https://app.example.com/", max_pages=1)
    await state.run_scan(record)
    await state.wait_for_siem()
    assert record.status == "completed"
    failed = [e for e in state.audit.events() if e.event == "siem.failed"]
    assert failed and failed[0].detail["integration_id"] == "siem"
    assert failed[0].detail["error_count"] == 1


async def test_slow_sink_times_out_in_the_background(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import asyncio

    monkeypatch.setenv("DAST_SIEM_TIMEOUT_SECONDS", "0")
    state = _scan_state({"events": ["scan.completed"]})

    class Slow:
        kind = "http_ndjson"

        async def send(self, events):  # type: ignore[no-untyped-def]
            await asyncio.sleep(5)

    row = state.repo.get_integration("siem")
    await state._deliver_siem(row, Slow(), [{"event": "x"}])  # noqa: SLF001
    failed = [e for e in state.audit.events() if e.event == "siem.failed"]
    assert failed and "timed out" in failed[0].detail["errors"][0]


def test_sinks_rebuild_when_integrations_change() -> None:
    state = AppState(audit_path=None)
    assert state.current_siem_sinks() == []
    state.repo.create_integration("a", "syslog", "sys", {"kind": "syslog", "host": "siem.local"})
    assert [r["id"] for r, _ in state.current_siem_sinks()] == ["a"]
    state.repo.update_integration("a", enabled=False)
    assert state.current_siem_sinks() == []


@respx.mock
async def test_sla_breach_is_streamed(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    collector = respx.post(COLLECTOR).mock(return_value=httpx.Response(202))
    state = _scan_state({"events": ["sla.breached"]})
    f = _finding(severity=Severity.CRITICAL)
    state.repo.create_scan({"id": "old", "seed_url": "https://app.example.com/",
                            "target": "app.example.com", "status": "completed",
                            "created_at": datetime.now(UTC) - timedelta(days=90)})
    state.repo.save_findings("old", [f], seen_at=datetime.now(UTC) - timedelta(days=90))
    breached = await state.sweep_sla_breaches()
    assert breached == [f.fingerprint]
    events = _lines(collector)
    assert [e["event"] for e in events] == ["sla.breached"]
    assert events[0]["fingerprint"] == f.fingerprint


# --------------------------------------------------------------- export
def test_findings_export_streams_visible_completed_scans(env: Env) -> None:
    now = datetime.now(UTC)
    for sid, owner, status, finished in (
        ("mine", env.op_id, "completed", now),
        ("theirs", "someone-else", "completed", now),
        ("running", env.op_id, "running", None),
        ("old", env.op_id, "completed", now - timedelta(days=30)),
    ):
        env.state.repo.create_scan({"id": sid, "seed_url": "https://app.example.com/",
                                    "target": "app.example.com", "status": status,
                                    "created_at": now, "finished_at": finished,
                                    "owner": owner})
        env.state.repo.save_findings(sid, [_finding()])
    assert env.client.get("/exports/findings.ndjson", headers=env.viewer).status_code == 403

    r = env.client.get("/exports/findings.ndjson", headers=env.op,
                       params={"since": (now - timedelta(days=1)).isoformat()})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/x-ndjson")
    assert r.headers["content-disposition"].startswith("attachment; filename=")
    events = [json.loads(line) for line in r.text.splitlines()]
    assert {e["scan_id"] for e in events} == {"mine"}
    assert [e["event_type"] for e in events] == ["finding", "scan"]
    assert events[0]["event"] == "scan.export" and events[0]["status"] == "new"

    everything = env.client.get("/exports/findings.ndjson", headers=env.admin)
    assert {json.loads(x)["scan_id"] for x in everything.text.splitlines()} == {
        "mine", "theirs", "old"}
    assert env.client.get("/exports/findings.ndjson", headers=env.admin,
                          params={"since": "not-a-date"}).status_code == 422
    assert any(e.event == "findings.exported" for e in env.state.audit.events())
