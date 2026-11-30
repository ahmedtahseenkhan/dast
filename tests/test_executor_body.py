"""The executor records the request body it actually sent.

The proving transaction is what the report's "HTTP request" box and the curl
reproduction are built from. It was always ``request_body=None``, so every POST/JSON
finding reproduced as a bodyless request — ``content-length: 103`` in the headers and
nothing to send (a real blind SQL injection in a login field, client engagement
2026-11-30). Benchmarks exercised GET/query injection, so no test ever asked for the
body back.
"""

from __future__ import annotations

import httpx
import respx

from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.scope import ScopeManager
from scanner.transport import ProbeRequest


def _authorized(manager: ScopeManager) -> ScopeManager:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    return manager


@respx.mock
async def test_a_form_post_body_is_captured(manager: ScopeManager) -> None:
    _authorized(manager)
    respx.route(host="app.example.com", path="/handlers/auth.php").mock(
        return_value=httpx.Response(200, text="ok"))
    probe = ProbeRequest(
        method="POST", url="https://app.example.com/handlers/auth.php",
        data={"username": "a' AND SLEEP(4)-- -", "password": "p", "login": "1"},
    )
    async with GuardedHttpEngine(manager) as engine:
        result = await Executor(engine).send(probe)
    body = result.transaction.request_body
    assert body is not None
    assert "username=" in body and "SLEEP%284%29" in body.replace("+", "")  # url-encoded


@respx.mock
async def test_a_json_body_is_captured(manager: ScopeManager) -> None:
    _authorized(manager)
    respx.route(host="app.example.com", path="/api/login").mock(
        return_value=httpx.Response(200, json={"ok": False}))
    probe = ProbeRequest(
        method="POST", url="https://app.example.com/api/login",
        content='{"user":"admin","pass":"x"}',
        headers={"content-type": "application/json"},
    )
    async with GuardedHttpEngine(manager) as engine:
        result = await Executor(engine).send(probe)
    assert result.transaction.request_body == '{"user":"admin","pass":"x"}'


@respx.mock
async def test_a_get_has_no_body(manager: ScopeManager) -> None:
    _authorized(manager)
    respx.route(host="app.example.com", path="/search").mock(
        return_value=httpx.Response(200, text="ok"))
    async with GuardedHttpEngine(manager) as engine:
        result = await Executor(engine).send(
            ProbeRequest(method="GET", url="https://app.example.com/search",
                         params={"q": "x"}))
    assert result.transaction.request_body in (None, "")


@respx.mock
async def test_a_binary_upload_body_is_left_out(manager: ScopeManager) -> None:
    _authorized(manager)
    # A multipart body with binary file content does not decode as text; the
    # file-upload check keeps its own evidence, so this is None rather than mojibake.
    respx.route(host="app.example.com", path="/upload").mock(
        return_value=httpx.Response(200, text="ok"))
    probe = ProbeRequest(
        method="POST", url="https://app.example.com/upload",
        files={"f": ("x.bin", b"\x89\xff\x00\xfebinary", "application/octet-stream")},
    )
    async with GuardedHttpEngine(manager) as engine:
        result = await Executor(engine).send(probe)
    assert result.transaction.request_body is None


@respx.mock
async def test_a_post_finding_reproduces_with_its_body_end_to_end(manager: ScopeManager) -> None:
    """From the wire to the report: the transaction a real probe produced, as a
    finding, must give a ``curl`` that sends the payload and a report box that shows
    it. Every earlier reproduction test built its transaction by hand, so none could
    notice that the executor never recorded one."""
    from detection import Finding, Severity
    from reports.html_report import render_html
    from reports.model import ScanReport
    from reports.reproduction import curl_command

    _authorized(manager)
    respx.route(host="app.example.com", path="/handlers/auth.php").mock(
        return_value=httpx.Response(200, json={"msg_code": 1}))
    probe = ProbeRequest(
        method="POST", url="https://app.example.com/handlers/auth.php",
        data={"username": "x' AND (SELECT 1 FROM (SELECT SLEEP(4))a)-- -", "login": "1"},
    )
    async with GuardedHttpEngine(manager) as engine:
        result = await Executor(engine).send(probe)
    finding = Finding(
        check_id="sql-injection", title="SQL injection (time-based blind)",
        severity=Severity.HIGH, confidence=0.9, cwe="CWE-89",
        target_url="https://app.example.com/handlers/auth.php", param="username",
        location="body", method="POST", transaction=result.transaction,
        evidence={"technique": "time-based blind"},
    )
    cmd = curl_command(finding)
    assert "--data-raw" in cmd and "SLEEP" in cmd and "-X POST" in cmd
    from datetime import UTC, datetime

    now = datetime.now(UTC)
    html = render_html(ScanReport(
        scan_id="s1", target="app.example.com", seed_url="https://app.example.com/",
        status="completed", started_at=now, finished_at=now, generated_at=now,
        findings=[finding], stats={}))
    assert "username=x" in html  # the request box shows what was sent
