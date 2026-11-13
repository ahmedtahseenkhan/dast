"""Scheduled report emails: CRUD, validation and visibility, send-now, the
only-if-changed rule, share links and oversized attachments, failures, and firing
from the scheduler's maintenance tick."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from email.message import EmailMessage

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
import api.routes_reporting as reporting
from api.state import AppState
from detection import Finding, Severity
from integrations.report_delivery import OMITTED_HEADER


def _finding(check: str = "sqli", severity: Severity = Severity.HIGH) -> Finding:
    return Finding(check_id=check, title=f"{check} finding", severity=severity,
                   confidence=0.9, cwe="CWE-89", target_url="https://app.example.com/s",
                   param="id", location="query", method="GET", evidence={},
                   remediation="fix")


def _text(msg: EmailMessage) -> str:
    return msg.get_body(preferencelist=("plain",)).get_content()


class Env:
    def __init__(self) -> None:
        apimain.state = AppState(audit_path=None, auth_enabled=True)
        self.state = apimain.state
        self.client = TestClient(apimain.app)
        _, admin, _ = self.state.create_token("admin", role="admin")
        self.op_id, op, _ = self.state.create_token("op", role="operator")
        _, op2, _ = self.state.create_token("op2", role="operator")
        _, viewer, _ = self.state.create_token("viewer", role="viewer")
        self.admin = {"Authorization": f"Bearer {admin}"}
        self.op = {"Authorization": f"Bearer {op}"}
        self.op2 = {"Authorization": f"Bearer {op2}"}
        self.viewer = {"Authorization": f"Bearer {viewer}"}
        self.state.repo.create_integration(
            "mail", "email", "smtp",
            {"host": "smtp.example.com", "from_addr": "novascan@example.com",
             "to": ["ops@example.com"], "password": "smtp-pass"},
        )
        self.state.repo.create_integration(
            "hook", "webhook", "hook", {"url": "https://hooks.example.com/x"}
        )
        self.sent: list[EmailMessage] = []
        self.clock = datetime.now(UTC) - timedelta(days=3)

    def scan(self, sid: str, findings: list[Finding], owner: str | None = None) -> None:
        self.clock += timedelta(hours=1)
        self.state.repo.create_scan({
            "id": sid, "seed_url": "https://app.example.com/", "target": "app.example.com",
            "status": "completed", "created_at": self.clock, "started_at": self.clock,
            "finished_at": self.clock + timedelta(minutes=5), "owner": owner or self.op_id,
        })
        self.state.repo.save_findings(sid, findings)

    def create(self, **over) -> dict:  # type: ignore[no-untyped-def]
        body = {"name": "weekly", "target": "https://app.example.com/", "interval_seconds": 3600,
                "format": "html", "recipients": ["ciso@client.example", "CISO@client.example"],
                "integration_id": "mail"}
        body.update(over)
        r = self.client.post("/report-schedules", json=body, headers=self.op)
        assert r.status_code == 201, r.text
        return r.json()

    def send_now(self, sid: str) -> dict:
        r = self.client.post(f"/report-schedules/{sid}/send-now", headers=self.op)
        assert r.status_code == 200, r.text
        return r.json()


@pytest.fixture
def env(monkeypatch) -> Env:  # type: ignore[no-untyped-def]
    from reports import pdf_report

    monkeypatch.setattr(pdf_report, "available", lambda: False)
    monkeypatch.setenv("DAST_PUBLIC_URL", "https://novascan.example.com")
    monkeypatch.delenv("DAST_API_PUBLIC_URL", raising=False)
    monkeypatch.delenv("DAST_SHARE_LINKS_ENABLED", raising=False)
    monkeypatch.delenv("DAST_REPORT_EMAIL_MAX_ATTACHMENT_BYTES", raising=False)
    e = Env()
    monkeypatch.setattr(reporting, "SMTP_SEND", lambda config, msg: e.sent.append(msg))
    return e


def test_crud_validation_and_visibility(env: Env) -> None:
    out = env.create()
    assert out["target"] == "app.example.com" and out["owner"] == env.op_id
    assert out["recipients"] == ["ciso@client.example"]
    assert out["next_run_at"] is not None and out["last_status"] is None
    sid = out["id"]

    for bad in (
        {"asset_id": "a1"},  # both target and asset
        {"target": None},  # neither
        {"integration_id": "hook"},  # not an email integration
        {"recipients": ["not an address"]},
        {"cron": "0 7 * * 1"},  # both cron and interval
        {"interval_seconds": None},  # neither
    ):
        body = {"target": "app.example.com", "interval_seconds": 3600, "recipients":
                ["a@b.example"], "integration_id": "mail", **bad}
        r = env.client.post("/report-schedules", json=body, headers=env.op)
        assert r.status_code == 422, (bad, r.text)
    assert env.client.get("/report-schedules", headers=env.viewer).status_code == 403

    assert env.client.get(f"/report-schedules/{sid}", headers=env.op2).status_code == 404
    assert env.client.get("/report-schedules", headers=env.op2).json() == []
    assert [s["id"] for s in env.client.get("/report-schedules", headers=env.admin).json()] \
        == [sid]

    r = env.client.patch(f"/report-schedules/{sid}", headers=env.op,
                         json={"cron": "0 7 * * 1", "only_if_changed": True})
    assert r.status_code == 200, r.text
    assert r.json()["cron"] == "0 7 * * 1" and r.json()["interval_seconds"] is None
    assert r.json()["only_if_changed"] is True
    assert datetime.fromisoformat(r.json()["next_run_at"]).weekday() == 0
    r = env.client.patch(f"/report-schedules/{sid}", headers=env.op, json={"enabled": False})
    assert r.json()["next_run_at"] is None
    r = env.client.patch(f"/report-schedules/{sid}", headers=env.op, json={"enabled": True})
    assert r.json()["next_run_at"] is not None
    assert env.client.delete(f"/report-schedules/{sid}", headers=env.op2).status_code == 404
    assert env.client.delete(f"/report-schedules/{sid}", headers=env.op).status_code == 204
    events = [e.event for e in env.state.audit.events()]
    assert {"report_schedule.created", "report_schedule.updated",
            "report_schedule.deleted"} <= set(events)


def test_asset_schedule(env: Env) -> None:
    asset = env.state.repo.create_asset("a1", "app.example.com")
    out = env.create(target=None, asset_id=asset["id"])
    assert out["asset_id"] == "a1" and out["target"] is None
    env.scan("s1", [_finding()])
    assert env.send_now(out["id"])["last_status"] == "sent"


def test_send_now_with_share_link(env: Env) -> None:
    env.scan("s1", [_finding(), _finding("banner", Severity.LOW)])
    sched = env.create(include_share_link=True, include_compliance=True)
    out = env.send_now(sched["id"])
    assert out["last_status"] == "sent", out["last_detail"]
    assert out["last_scan_id"] == "s1"
    assert out["next_run_at"] == sched["next_run_at"]  # send-now does not reschedule
    (msg,) = env.sent
    assert msg["To"] == "ciso@client.example" and msg["From"] == "novascan@example.com"
    assert "app.example.com" in msg["Subject"]
    names = [p.get_filename() for p in msg.iter_attachments()]
    assert len(names) == 2 and all(n.endswith(".html") for n in names)
    assert any("compliance" in n for n in names)
    body = _text(msg)
    assert "https://novascan.example.com/share/" in body
    assert "https://novascan.example.com/scans/s1" in body
    (share,) = env.state.repo.list_shares("s1")
    assert share["format"] == "html" and share["created_by"] == env.op_id
    token = body.split("/share/", 1)[1].split()[0]
    assert env.client.get(f"/share/{token}").status_code == 200
    emailed = [e for e in env.state.audit.events() if e.event == "report.emailed"]
    assert emailed and emailed[0].detail["scan_id"] == "s1"
    assert "smtp-pass" not in str([e.detail for e in env.state.audit.events()])


def test_the_email_counts_what_the_attached_report_counts(env: Env) -> None:
    # A High triaged false positive is left out of the report, so out of the e-mail
    # too (it used the scan-time count, which included it: report-claims R13).
    dismissed, kept = _finding("sqli"), _finding("xss", Severity.LOW)
    env.scan("s1", [dismissed, kept])
    env.state.set_triage(dismissed.fingerprint, "false_positive", note="unused parameter")
    sched = env.create()
    assert env.send_now(sched["id"])["last_status"] == "sent"
    body = _text(env.sent[-1])
    assert "found 1 issue(s), none critical or high" in body
    assert "(1 finding(s))" in env.sent[-1]["Subject"]


def test_skips_without_a_scan_and_only_if_changed(env: Env) -> None:
    sched = env.create(only_if_changed=True)
    out = env.send_now(sched["id"])
    assert out["last_status"] == "skipped" and not env.sent

    env.scan("s1", [_finding()])
    assert env.send_now(sched["id"])["last_status"] == "sent"
    # Same scan again: nothing new to say.
    out = env.send_now(sched["id"])
    assert out["last_status"] == "skipped" and "no new scan" in out["last_detail"]
    # A new scan with the same findings: still nothing changed.
    env.scan("s2", [_finding()])
    out = env.send_now(sched["id"])
    assert out["last_status"] == "skipped" and "no new, regressed or fixed" in out["last_detail"]
    assert out["last_scan_id"] == "s1"
    # A new finding: send, with the change summarised.
    env.scan("s3", [_finding(), _finding("xss")])
    out = env.send_now(sched["id"])
    assert out["last_status"] == "sent" and out["last_scan_id"] == "s3"
    assert len(env.sent) == 2
    assert "Since the last scan: 1 new" in _text(env.sent[-1])


def test_invisible_scans_are_never_mailed(env: Env) -> None:
    env.scan("theirs", [_finding()], owner="someone-else")
    out = env.send_now(env.create()["id"])
    assert out["last_status"] == "skipped" and not env.sent


def test_oversized_attachment_falls_back_to_a_share_link(env: Env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REPORT_EMAIL_MAX_ATTACHMENT_BYTES", "100")
    env.scan("s1", [_finding()])
    out = env.send_now(env.create()["id"])
    assert out["last_status"] == "sent" and "too large" in out["last_detail"]
    (msg,) = env.sent
    assert msg[OMITTED_HEADER] and not list(msg.iter_attachments())
    body = _text(msg)
    assert "{{NOVASCAN_REPORT_LINK}}" not in body
    assert "https://novascan.example.com/share/" in body
    assert len(env.state.repo.list_shares("s1")) == 1


def test_delivery_failure_is_recorded(env: Env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    def boom(config, msg):  # type: ignore[no-untyped-def]
        raise ConnectionRefusedError("smtp down, password smtp-pass")

    monkeypatch.setattr(reporting, "SMTP_SEND", boom)
    env.scan("s1", [_finding()])
    out = env.send_now(env.create()["id"])
    assert out["last_status"] == "failed" and "ConnectionRefusedError" in out["last_detail"]
    assert "smtp-pass" not in out["last_detail"]
    assert out["last_scan_id"] is None
    assert any(e.event == "report.email_failed" for e in env.state.audit.events())

    env.state.repo.update_integration("mail", enabled=False)
    out = env.send_now(out["id"])
    assert out["last_status"] == "failed" and "disabled" in out["last_detail"]


async def test_maintenance_tick_sends_due_schedules(env: Env) -> None:
    env.scan("s1", [_finding()])
    sched = env.create()
    now = datetime.now(UTC)
    # Not due yet.
    await env.state.maintenance_tick(now)
    assert not env.sent
    env.state.repo.update_report_schedule(sched["id"], next_run_at=now - timedelta(minutes=1))
    # Throttled hourly maintenance still sends due report emails.
    await env.state.maintenance_tick(now + timedelta(seconds=1))
    assert len(env.sent) == 1
    row = env.state.repo.get_report_schedule(sched["id"])
    assert row["last_status"] == "sent" and row["next_run_at"] > now
    await env.state.maintenance_tick(now + timedelta(seconds=2))
    assert len(env.sent) == 1  # advanced: not due again


async def test_a_broken_schedule_does_not_stop_the_others(env: Env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    env.scan("s1", [_finding()])
    good, bad = env.create(), env.create(name="broken")
    past = datetime.now(UTC) - timedelta(minutes=1)
    for s in (good, bad):
        env.state.repo.update_report_schedule(s["id"], next_run_at=past)
    env.state.repo.update_report_schedule(bad["id"], recipients=["bad\r\nBcc: x@y.z"])
    results = await reporting.run_due_report_schedules(env.state)
    assert sorted(r["status"] for r in results) == ["failed", "sent"]
