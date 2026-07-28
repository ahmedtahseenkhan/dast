"""End-to-end: the emitted curl actually reproduces the finding.

Every other test in this area asserts on strings. This one runs a real scan against
a real (intentionally vulnerable) server, takes the finding the scanner produced, and
then *executes* the reproduction command with the real ``curl`` binary — asserting
the vulnerability is visible in that output.

That is the only assertion that establishes the property we are actually selling: a
customer who pastes the command from our report sees what we said they would see. A
command that merely looks plausible is exactly the failure this whole report layer
exists to fix.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import threading
import time

import pytest

from detection.checks import PathTraversalCheck, ReflectedXssCheck, SqlInjectionCheck
from reports.reproduction import curl_command
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import Authorization, ScopeConfig, ScopeManager, ScopeRule

pytestmark = pytest.mark.skipif(
    shutil.which("curl") is None, reason="needs the real curl binary"
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def live_target() -> str:  # type: ignore[misc]
    """Run the intentionally-vulnerable app on localhost for the module's duration."""
    uvicorn = pytest.importorskip("uvicorn")
    from tests.targets.vulnapp import app

    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.time() + 15
    while time.time() < deadline:
        if getattr(server, "started", False):
            break
        time.sleep(0.05)
    else:  # pragma: no cover — only on a badly wedged CI box
        pytest.fail("vulnapp did not start")

    yield f"http://127.0.0.1:{port}"

    server.should_exit = True
    thread.join(timeout=10)


def _manager(base: str) -> ScopeManager:
    host, _, port = base.split("//", 1)[1].partition(":")
    # The port must be named explicitly: ScopeRule(ports=None) permits only the
    # scheme's default port, so an ephemeral test port is refused without this.
    manager = ScopeManager(
        ScopeConfig(
            rules=(
                ScopeRule(
                    host=host,
                    schemes=frozenset({"http"}),
                    ports=frozenset({int(port)}),
                ),
            )
        )
    )
    manager.restore_authorization(
        Authorization(
            target=host,
            authorized_by="tests",
            authorized_at=__import__("datetime").datetime.now(
                __import__("datetime").UTC
            ),
            method="test",
            note="live reproduction test",
        )
    )
    return manager


async def _scan_one(base: str, check, path: str, param: str, value: str):  # type: ignore[no-untyped-def]
    inp = InjectableInput(
        url=f"{base}{path}",
        method="GET",
        location=InputLocation.QUERY,
        name=param,
        example_value=value,
    )
    async with GuardedHttpEngine(_manager(base)) as engine:
        return await check.run(inp, Executor(engine))


def _run(command: str) -> str:
    """Execute the reproduction command exactly as a reader would paste it."""
    done = subprocess.run(
        ["/bin/sh", "-c", command], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, f"curl failed: {done.stderr}"
    return done.stdout


async def test_emitted_curl_reproduces_reflected_xss(live_target: str) -> None:
    findings = await _scan_one(
        live_target, ReflectedXssCheck(), "/search", "q", "hello"
    )
    assert findings, "scanner did not find the planted XSS — test target changed?"

    command = curl_command(findings[0])
    assert command, "finding carried no transaction to reproduce from"

    output = _run(command)
    # The proof of reflected XSS is the tag-breaking payload surviving unencoded.
    assert "<svg onload=alert(1)" in output or "<img src=x onerror=alert(1)>" in output, (
        f"the reproduction command did not reproduce the reflection.\n"
        f"command:\n{command}\n\noutput:\n{output[:800]}"
    )


async def test_emitted_curl_reproduces_sql_injection(live_target: str) -> None:
    findings = await _scan_one(live_target, SqlInjectionCheck(), "/item", "id", "1")
    assert findings, "scanner did not find the planted SQLi"

    output = _run(curl_command(findings[0]))
    assert "SQL syntax" in output or "error in your SQL" in output, output[:800]


async def test_emitted_curl_reproduces_path_traversal(live_target: str) -> None:
    """Also exercises --path-as-is: without it curl collapses the ../ sequences and
    the reproduction silently requests a different path than the scanner did."""
    findings = await _scan_one(
        live_target, PathTraversalCheck(), "/download", "file", "readme.txt"
    )
    assert findings, "scanner did not find the planted traversal"

    output = _run(curl_command(findings[0]))
    assert "root:x:0:0" in output, output[:800]
