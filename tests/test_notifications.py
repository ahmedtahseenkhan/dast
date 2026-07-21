"""Scan-completion notifications — payload builders, delivery, severity gating."""

from __future__ import annotations

import httpx
import respx

from detection import Finding, Severity
from integrations import (
    Notifier,
    build_slack_payload,
    build_webhook_payload,
    severity_counts,
)


def _f(sev: Severity, title: str = "SQL Injection") -> Finding:
    return Finding(
        check_id="sqli", title=title, severity=sev, confidence=0.9, cwe="CWE-89",
        target_url="https://app.example.com/x", param="q", location="query",
    )


_SCAN = {
    "id": "s1", "target": "app.example.com", "seed_url": "https://app.example.com/",
    "status": "completed", "finished_at": None,
}


# ------------------------------------------------------------- pure builders
def test_severity_counts() -> None:
    counts = severity_counts([_f(Severity.HIGH), _f(Severity.HIGH), _f(Severity.LOW)])
    assert counts["high"] == 2 and counts["low"] == 1 and counts["total"] == 3


def test_webhook_payload_shape() -> None:
    body = build_webhook_payload(_SCAN, [_f(Severity.CRITICAL), _f(Severity.LOW)])
    assert body["event"] == "scan.completed"
    assert body["scan"]["target"] == "app.example.com"
    assert body["summary"]["critical"] == 1
    assert body["top_findings"][0]["severity"] == "critical"  # sorted by severity


def test_slack_payload_text() -> None:
    body = build_slack_payload(_SCAN, [_f(Severity.CRITICAL), _f(Severity.HIGH)])
    assert "app.example.com" in body["text"]
    assert "1 critical" in body["text"] and "1 high" in body["text"]


# ------------------------------------------------------------- delivery
@respx.mock
async def test_notifier_posts_to_webhook_and_slack() -> None:
    hook = respx.post("https://hooks.example.com/generic").mock(
        return_value=httpx.Response(200)
    )
    slack = respx.post("https://hooks.slack.com/services/x").mock(
        return_value=httpx.Response(200)
    )
    notifier = Notifier(
        webhook_urls=["https://hooks.example.com/generic"],
        slack_urls=["https://hooks.slack.com/services/x"],
    )
    report = await notifier.notify_scan_complete(_SCAN, [_f(Severity.HIGH)])
    assert report["sent"] == 2 and report["errors"] == []
    assert hook.called and slack.called
    # The Slack call carried a text message; the webhook carried structured JSON.
    import json
    assert "text" in json.loads(slack.calls[0].request.content)
    assert json.loads(hook.calls[0].request.content)["event"] == "scan.completed"


@respx.mock
async def test_notifier_reports_delivery_errors_without_raising() -> None:
    respx.post("https://down.example.com/hook").mock(return_value=httpx.Response(500))
    notifier = Notifier(webhook_urls=["https://down.example.com/hook"])
    report = await notifier.notify_scan_complete(_SCAN, [_f(Severity.HIGH)])
    assert report["sent"] == 0 and report["errors"]  # captured, not raised


async def test_disabled_notifier_is_noop() -> None:
    notifier = Notifier()  # no URLs configured
    assert notifier.enabled is False
    report = await notifier.notify_scan_complete(_SCAN, [_f(Severity.CRITICAL)])
    assert report == {"sent": 0, "skipped": True, "errors": []}


@respx.mock
async def test_min_severity_gate_suppresses_low_findings() -> None:
    route = respx.post("https://hooks.example.com/h").mock(return_value=httpx.Response(200))
    notifier = Notifier(webhook_urls=["https://hooks.example.com/h"], min_severity="high")
    # Only low/medium findings → below the 'high' gate → nothing sent.
    report = await notifier.notify_scan_complete(_SCAN, [_f(Severity.LOW), _f(Severity.MEDIUM)])
    assert report["skipped"] is True and not route.called


@respx.mock
async def test_min_severity_gate_fires_on_high() -> None:
    route = respx.post("https://hooks.example.com/h").mock(return_value=httpx.Response(200))
    notifier = Notifier(webhook_urls=["https://hooks.example.com/h"], min_severity="high")
    report = await notifier.notify_scan_complete(_SCAN, [_f(Severity.LOW), _f(Severity.HIGH)])
    assert report["sent"] == 1 and route.called


def test_notifier_from_env_reads_config(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from api.state import _notifier_from_env

    monkeypatch.setenv("DAST_NOTIFY_WEBHOOK", "https://a/1, https://a/2")
    monkeypatch.setenv("DAST_NOTIFY_SLACK", "https://slack/x")
    monkeypatch.setenv("DAST_NOTIFY_MIN_SEVERITY", "high")
    notifier = _notifier_from_env()
    assert notifier.enabled
    assert notifier._webhooks == ["https://a/1", "https://a/2"]  # noqa: SLF001
    assert notifier._slacks == ["https://slack/x"]  # noqa: SLF001
