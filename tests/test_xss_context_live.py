"""End-to-end: context-aware XSS finds reflections the old check could not.

Runs the real check against the live app's attribute- and JS-string-context
reflection endpoints — the exact cases a single HTML-text payload missed. Proves the
coverage the whole phase is about, against a real server rather than a mock.
"""

from __future__ import annotations

import datetime
import socket
import threading
import time

import pytest

from detection.checks import ReflectedXssCheck
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import Authorization, ScopeConfig, ScopeManager, ScopeRule


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def live_target() -> str:  # type: ignore[misc]
    uvicorn = pytest.importorskip("uvicorn")
    from tests.targets.vulnapp import app

    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 15
    while time.time() < deadline and not getattr(server, "started", False):
        time.sleep(0.05)
    assert getattr(server, "started", False), "vulnapp did not start"
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def _manager(base: str) -> ScopeManager:
    host, _, port = base.split("//", 1)[1].partition(":")
    manager = ScopeManager(
        ScopeConfig(
            rules=(
                ScopeRule(
                    host=host, schemes=frozenset({"http"}), ports=frozenset({int(port)})
                ),
            )
        )
    )
    manager.restore_authorization(
        Authorization(
            target=host,
            authorized_by="tests",
            authorized_at=datetime.datetime.now(datetime.UTC),
            method="test",
            note="live xss-context test",
        )
    )
    return manager


async def _scan(base: str, path: str) -> list:  # type: ignore[no-untyped-def]
    inp = InjectableInput(
        url=f"{base}{path}",
        method="GET",
        location=InputLocation.QUERY,
        name="q",
        example_value="hello",
    )
    async with GuardedHttpEngine(_manager(base)) as engine:
        return await ReflectedXssCheck().run(inp, Executor(engine))


async def test_finds_reflection_in_a_double_quoted_attribute(live_target: str) -> None:
    findings = await _scan(live_target, "/attr")
    assert findings, "attribute-context reflection missed — the coverage this adds"
    assert findings[0].evidence["context"] == "attr_double_quoted"
    # The proving transaction is captured, so the reproduction command works too.
    assert findings[0].transaction is not None


async def test_finds_reflection_in_a_js_string(live_target: str) -> None:
    findings = await _scan(live_target, "/js")
    assert findings, "JS-string-context reflection missed"
    assert findings[0].evidence["context"] == "js_string_double"


async def test_still_finds_the_classic_html_text_reflection(live_target: str) -> None:
    findings = await _scan(live_target, "/search")
    assert findings
    assert findings[0].evidence["context"] == "html_text"
