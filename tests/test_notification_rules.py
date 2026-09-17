"""Notification rules — event routing, gates, channel formats, signing, retry, email."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from email.message import EmailMessage

import httpx
import pytest
import respx

from detection import Finding, Severity
from integrations import notifications
from integrations.notifications import (
    DELIVERY_HEADER,
    EVENT_HEADER,
    EVENTS,
    SIGNATURE_HEADER,
    NotificationRule,
    Notifier,
    build_email_message,
    build_event_payload,
    build_slack_message,
    build_teams_message,
    finding_to_dict,
    payload_max_severity,
    sign_payload,
    verify_signature,
)


def _f(sev: Severity, title: str = "SQL Injection") -> Finding:
    return Finding(
        check_id="sqli", title=title, severity=sev, confidence=0.9, cwe="CWE-89",
        target_url="https://app.example.com/x", param="q", location="query",
    )


_SCAN = {
    "id": "s1", "target": "app.example.com", "seed_url": "https://app.example.com/",
    "status": "completed", "finished_at": datetime(2026, 9, 17, 12, 0, tzinfo=UTC),
    "workspace_id": "ws-1",
}
_FINDING_DICT = {
    "title": "IDOR on /orders", "severity": "high", "cwe": "CWE-639",
    "target_url": "https://app.example.com/orders/1", "param": "id", "cvss_score": 7.5,
    "fingerprint": "f00d",
}


async def _no_sleep(_: float) -> None:
    return None


# ------------------------------------------------------------- rule model
def test_rule_validation() -> None:
    rule = NotificationRule(channel="Slack", config={"url": "https://s"}, events={"scan.failed"})
    assert rule.channel == "slack" and rule.events == frozenset({"scan.failed"})
    with pytest.raises(ValueError, match="unknown channel"):
        NotificationRule(channel="pager", config={"url": "x"})
    with pytest.raises(ValueError, match="unknown events"):
        NotificationRule(channel="slack", config={"url": "x"}, events={"scan.exploded"})
    with pytest.raises(ValueError, match="needs config"):
        NotificationRule(channel="webhook", config={})
    with pytest.raises(ValueError, match="email rule needs"):
        NotificationRule(channel="email", config={"host": "smtp"})
    with pytest.raises(ValueError, match="unknown severity"):
        NotificationRule(channel="slack", config={"url": "x"}, min_severity="urgent")


def test_rule_round_trips_through_dict() -> None:
    rule = NotificationRule(
        channel="webhook", config={"url": "https://h", "secret": "s"},
        events={"scan.completed", "sla.breached"}, min_severity="High",
        workspace_id="ws-1", name="ops",
    )
    d = rule.to_dict()
    assert d["events"] == ["scan.completed", "sla.breached"] and d["min_severity"] == "high"
    assert NotificationRule.from_dict(json.loads(json.dumps(d))) == rule


def test_rule_matching_event_workspace_and_severity() -> None:
    rule = NotificationRule(
        channel="slack", config={"url": "x"}, events=EVENTS, min_severity="high",
        workspace_id="ws-1",
    )
    assert rule.matches("finding.new_high", {"workspace_id": "ws-1", "finding": _f(Severity.HIGH)})
    assert not rule.matches(
        "finding.new_high", {"workspace_id": "ws-2", "finding": _f(Severity.HIGH)}
    )
    # Workspace may come from the scan dict.
    assert rule.matches("scan.completed", {"scan": _SCAN, "findings": [_f(Severity.CRITICAL)]})
    assert not rule.matches("scan.completed", {"scan": _SCAN, "findings": [_f(Severity.LOW)]})
    assert not rule.matches("scan.completed", {"scan": _SCAN, "findings": []})
    # scan.failed carries no severity and is never gated.
    assert rule.matches("scan.failed", {"scan": _SCAN, "error": "boom"})
    disabled = NotificationRule(channel="slack", config={"url": "x"}, enabled=False)
    assert not disabled.matches("scan.completed", {"scan": _SCAN, "findings": []})


def test_payload_max_severity_sources() -> None:
    assert payload_max_severity({"finding": _FINDING_DICT}) == "high"
    assert payload_max_severity({"findings": [_f(Severity.LOW), _f(Severity.MEDIUM)]}) == "medium"
    assert payload_max_severity({"summary": {"critical": 0, "low": 2}}) == "low"
    assert payload_max_severity({"scan": _SCAN}) is None


# ------------------------------------------------------------- payload builders
def test_finding_to_dict_accepts_objects_and_dicts() -> None:
    d = finding_to_dict(_f(Severity.HIGH))
    assert d["severity"] == "high" and d["fingerprint"] and d["cvss_score"] == 0.0
    assert "transaction" not in d
    assert finding_to_dict(_FINDING_DICT)["title"] == "IDOR on /orders"


def test_event_payloads_per_event() -> None:
    completed = build_event_payload("scan.completed", {
        "scan": _SCAN, "findings": [_f(Severity.HIGH)], "scan_url": "https://n/s1",
        "workspace_id": "ws-1",
    })
    assert completed["event"] == "scan.completed" and completed["summary"]["high"] == 1
    assert completed["scan_url"] == "https://n/s1" and completed["workspace_id"] == "ws-1"
    assert completed["scan"]["finished_at"] == "2026-09-17T12:00:00+00:00"

    failed = build_event_payload("scan.failed", {"scan": _SCAN, "error": "target unreachable"})
    assert failed["error"] == "target unreachable" and failed["scan"]["workspace_id"] == "ws-1"

    breached = build_event_payload("sla.breached", {
        "finding": _f(Severity.CRITICAL), "due": datetime(2026, 9, 1, tzinfo=UTC),
    })
    assert breached["finding"]["severity"] == "critical"
    assert breached["due"] == "2026-09-01T00:00:00+00:00"
    json.dumps(breached)  # fully serialisable


def test_slack_message_formats() -> None:
    msg = build_slack_message("scan.completed", {
        "scan": _SCAN, "findings": [_f(Severity.CRITICAL)], "scan_url": "https://n/s1",
    })
    assert "1 critical" in msg["text"] and msg["blocks"][0]["type"] == "section"
    assert msg["blocks"][-1]["type"] == "actions"
    assert msg["blocks"][-1]["elements"][0]["url"] == "https://n/s1"

    new_high = build_slack_message("finding.new_high", {"scan": _SCAN, "finding": _FINDING_DICT})
    assert ":rotating_light:" in new_high["text"] and "IDOR on /orders" in new_high["text"]
    regressed = build_slack_message(
        "finding.regressed", {"scan": _SCAN, "finding": _FINDING_DICT, "previous_status": "fixed"}
    )
    assert "reappeared" in regressed["text"]
    fields = regressed["blocks"][1]["fields"]
    assert any("*Previously:* fixed" == f["text"] for f in fields)
    failed = build_slack_message("scan.failed", {"scan": _SCAN, "error": "DNS failure"})
    assert ":x:" in failed["text"] and "DNS failure" in failed["text"]
    sla = build_slack_message("sla.breached", {"finding": _FINDING_DICT, "due": "2026-09-01"})
    assert ":alarm_clock:" in sla["text"]


def test_teams_message_is_adaptive_card() -> None:
    msg = build_teams_message("finding.new_high", {
        "scan": _SCAN, "finding": _FINDING_DICT, "scan_url": "https://n/s1",
    })
    assert msg["type"] == "message"
    att = msg["attachments"][0]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = att["content"]
    assert card["type"] == "AdaptiveCard" and card["body"][0]["text"].startswith("New high finding")
    facts = {f["title"]: f["value"] for f in card["body"][2]["facts"]}
    assert facts["Severity"] == "high" and facts["CVSS"] == "7.5"
    assert card["actions"][0] == {
        "type": "Action.OpenUrl", "title": "Open in NovaScan", "url": "https://n/s1"
    }


def test_email_message_has_text_and_html() -> None:
    cfg = {"host": "smtp", "from_addr": "novascan@example.com", "to": ["sec@example.com"],
           "subject_prefix": "[Sec]"}
    msg = build_email_message("scan.completed", {"scan": _SCAN, "findings": [_f(Severity.HIGH)],
                                                 "scan_url": "https://n/s1"}, cfg)
    assert msg["Subject"] == "[Sec] Scan of app.example.com completed"
    assert msg["To"] == "sec@example.com" and msg["X-NovaScan-Event"] == "scan.completed"
    plain = msg.get_body(("plain",)).get_content()
    html = msg.get_body(("html",)).get_content()
    assert "1 high" in plain and "https://n/s1" in plain and "<table>" in html


# ------------------------------------------------------------- signing
def test_signature_round_trip() -> None:
    body = b'{"event":"scan.completed"}'
    sig = sign_payload("s3cret", body)
    assert sig.startswith("sha256=") and verify_signature("s3cret", body, sig)
    assert not verify_signature("other", body, sig) and not verify_signature("s3cret", body, "")


# ------------------------------------------------------------- dispatch
@respx.mock
async def test_webhook_gets_signature_and_event_headers() -> None:
    route = respx.post("https://hooks.example.com/h").mock(return_value=httpx.Response(200))
    notifier = Notifier([NotificationRule(
        channel="webhook", config={"url": "https://hooks.example.com/h", "secret": "s3cret",
                                   "headers": {"X-Custom": "1"}},
        events={"finding.new_high"},
    )])
    report = await notifier.notify("finding.new_high", {"scan": _SCAN, "finding": _FINDING_DICT})
    assert report == {"sent": 1, "skipped": False, "errors": []}
    req = route.calls[0].request
    assert req.headers[EVENT_HEADER] == "finding.new_high"
    assert len(req.headers[DELIVERY_HEADER]) == 32
    assert req.headers["X-Custom"] == "1"
    assert verify_signature("s3cret", req.content, req.headers[SIGNATURE_HEADER])
    assert json.loads(req.content)["finding"]["title"] == "IDOR on /orders"


@respx.mock
async def test_webhook_without_secret_has_no_signature() -> None:
    route = respx.post("https://hooks.example.com/h").mock(return_value=httpx.Response(200))
    notifier = Notifier(webhook_urls=["https://hooks.example.com/h"])
    await notifier.notify("scan.failed", {"scan": _SCAN, "error": "boom"})
    assert SIGNATURE_HEADER not in route.calls[0].request.headers


@respx.mock
async def test_retries_on_5xx_then_succeeds() -> None:
    route = respx.post("https://hooks.example.com/h").mock(side_effect=[
        httpx.Response(503), httpx.Response(502), httpx.Response(200),
    ])
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)

    notifier = Notifier(webhook_urls=["https://hooks.example.com/h"], sleep=sleep)
    report = await notifier.notify("scan.failed", {"scan": _SCAN, "error": "boom"})
    assert report["sent"] == 1 and route.call_count == 3
    assert slept == [0.5, 1.0]  # exponential backoff between the three attempts


@respx.mock
async def test_retries_are_bounded_and_reported() -> None:
    route = respx.post("https://hooks.example.com/h").mock(side_effect=httpx.ConnectError("down"))
    notifier = Notifier(webhook_urls=["https://hooks.example.com/h"], sleep=_no_sleep)
    report = await notifier.notify("scan.failed", {"scan": _SCAN, "error": "boom"})
    assert report["sent"] == 0 and route.call_count == 3
    assert "ConnectError" in report["errors"][0] and "3 attempt(s)" in report["errors"][0]


@respx.mock
async def test_4xx_is_not_retried() -> None:
    route = respx.post("https://hooks.example.com/h").mock(return_value=httpx.Response(404))
    notifier = Notifier(webhook_urls=["https://hooks.example.com/h"], sleep=_no_sleep)
    report = await notifier.notify("scan.failed", {"scan": _SCAN, "error": "boom"})
    assert route.call_count == 1 and report["errors"] == [
        "env:webhook https://hooks.example.com/h: HTTP 404"
    ]


@respx.mock
async def test_dispatch_routes_only_matching_rules() -> None:
    slack = respx.post("https://hooks.slack.com/x").mock(return_value=httpx.Response(200))
    teams = respx.post("https://teams.example.com/x").mock(return_value=httpx.Response(200))
    hook = respx.post("https://hooks.example.com/x").mock(return_value=httpx.Response(200))
    notifier = Notifier([
        NotificationRule(channel="slack", config={"url": "https://hooks.slack.com/x"},
                         events={"sla.breached"}, name="slack-sla"),
        NotificationRule(channel="teams", config={"url": "https://teams.example.com/x"},
                         events={"sla.breached"}, min_severity="critical"),
        NotificationRule(channel="webhook", config={"url": "https://hooks.example.com/x"},
                         events={"scan.completed"}),
    ])
    report = await notifier.notify("sla.breached", {"finding": _FINDING_DICT, "due": "2026-09-01"})
    assert report["sent"] == 1 and slack.called and not teams.called and not hook.called
    assert json.loads(slack.calls[0].request.content)["text"].startswith(":alarm_clock:")


async def test_unknown_event_is_a_programming_error() -> None:
    with pytest.raises(ValueError, match="unknown event"):
        await Notifier(webhook_urls=["https://h"]).notify("scan.exploded", {})


async def test_no_matching_rule_is_skipped() -> None:
    notifier = Notifier([NotificationRule(channel="slack", config={"url": "https://s"},
                                          events={"scan.failed"})])
    assert notifier.enabled
    report = await notifier.notify("scan.completed", {"scan": _SCAN, "findings": []})
    assert report == {"sent": 0, "skipped": True, "errors": []}


async def test_email_channel_uses_injected_mailer_and_captures_errors() -> None:
    sent: list[tuple[dict, EmailMessage]] = []

    def mailer(config: dict, message: EmailMessage) -> None:
        sent.append((config, message))

    cfg = {"host": "smtp.example.com", "from_addr": "n@example.com", "to": ["sec@example.com"]}
    notifier = Notifier([NotificationRule(channel="email", config=cfg, events={"scan.failed"})],
                        mailer=mailer)
    report = await notifier.notify("scan.failed", {"scan": _SCAN, "error": "boom"})
    assert report["sent"] == 1 and sent[0][0] is cfg
    assert sent[0][1]["Subject"] == "[NovaScan] Scan of app.example.com failed"

    def broken(config: dict, message: EmailMessage) -> None:
        raise ConnectionRefusedError("smtp down")

    notifier = Notifier([NotificationRule(channel="email", config=cfg, events={"scan.failed"})],
                        mailer=broken)
    report = await notifier.notify("scan.failed", {"scan": _SCAN, "error": "boom"})
    assert report["sent"] == 0 and "ConnectionRefusedError" in report["errors"][0]


async def test_default_mailer_is_module_level_smtp(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    calls: list[str] = []
    monkeypatch.setattr(
        notifications, "send_via_smtp", lambda cfg, msg: calls.append(msg["Subject"])
    )
    cfg = {"host": "smtp.example.com", "from_addr": "n@example.com", "to": "sec@example.com"}
    notifier = Notifier([NotificationRule(channel="email", config=cfg, events={"scan.failed"})])
    await notifier.notify("scan.failed", {"scan": _SCAN, "error": "boom"})
    assert calls == ["[NovaScan] Scan of app.example.com failed"]


def test_send_via_smtp_drives_smtplib(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    events: list[str] = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None, context=None):  # type: ignore[no-untyped-def]
            events.append(f"connect {host}:{port}")

        def __enter__(self):  # type: ignore[no-untyped-def]
            return self

        def __exit__(self, *a):  # type: ignore[no-untyped-def]
            events.append("quit")

        def ehlo(self) -> None:
            events.append("ehlo")

        def starttls(self, context=None) -> None:  # type: ignore[no-untyped-def]
            events.append("starttls")

        def login(self, user, password) -> None:  # type: ignore[no-untyped-def]
            events.append(f"login {user}")

        def send_message(self, msg) -> None:  # type: ignore[no-untyped-def]
            events.append("send")

    monkeypatch.setattr(notifications.smtplib, "SMTP", FakeSMTP)
    cfg = {"host": "smtp.example.com", "username": "u", "password": "p",
           "from_addr": "n@example.com", "to": ["sec@example.com"]}
    msg = build_email_message("scan.failed", {"scan": _SCAN, "error": "x"}, cfg)
    notifications.send_via_smtp(cfg, msg)
    assert events == ["connect smtp.example.com:587", "ehlo", "starttls", "ehlo", "login u",
                      "send", "quit"]


# ------------------------------------------------------------- legacy / env construction
def test_legacy_kwargs_map_to_rules() -> None:
    notifier = Notifier(webhook_urls=["https://a/1", ""], slack_urls=["https://s"],
                        teams_urls=["https://t"], min_severity="high", webhook_secret="k")
    assert [r.channel for r in notifier.rules] == ["webhook", "slack", "teams"]
    assert notifier._webhooks == ["https://a/1"] and notifier._slacks == ["https://s"]  # noqa: SLF001
    assert notifier.rules[0].config == {"url": "https://a/1", "secret": "k"}
    assert all(r.min_severity == "high" for r in notifier.rules)
    assert all(r.events == {"scan.completed", "scan.failed"} for r in notifier.rules)


def test_from_env_reads_extended_config() -> None:
    env = {
        "DAST_NOTIFY_WEBHOOK": "https://a/1, https://a/2",
        "DAST_NOTIFY_TEAMS": "https://t",
        "DAST_NOTIFY_WEBHOOK_SECRET": "k",
        "DAST_NOTIFY_MIN_SEVERITY": "medium",
        "DAST_NOTIFY_EVENTS": "scan.completed,finding.new_high,bogus",
    }
    notifier = Notifier.from_env(env)
    assert notifier._webhooks == ["https://a/1", "https://a/2"]  # noqa: SLF001
    assert [r.channel for r in notifier.rules] == ["webhook", "webhook", "teams"]
    assert notifier.rules[0].config["secret"] == "k"
    assert notifier.rules[2].events == {"scan.completed", "finding.new_high"}
    assert not Notifier.from_env({}).enabled


@respx.mock
async def test_notify_scan_complete_carries_workspace_and_scan_url() -> None:
    route = respx.post("https://hooks.example.com/h").mock(return_value=httpx.Response(200))
    notifier = Notifier([NotificationRule(
        channel="webhook", config={"url": "https://hooks.example.com/h"}, workspace_id="ws-1",
    )])
    scan = dict(_SCAN, scan_url="https://n/s1")
    report = await notifier.notify_scan_complete(scan, [_f(Severity.HIGH)])
    assert report["sent"] == 1
    body = json.loads(route.calls[0].request.content)
    assert body["workspace_id"] == "ws-1" and body["scan_url"] == "https://n/s1"
    # A different workspace's scan does not reach this rule.
    other = await notifier.notify_scan_complete(
        dict(_SCAN, workspace_id="ws-9"), [_f(Severity.HIGH)]
    )
    assert other["skipped"] is True
