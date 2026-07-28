"""End-to-end: an imported Postman collection / HAR drives a real scan.

The unit tests assert the importers produce the right shapes. This asserts the shapes
are the ones the rest of the system actually consumes — that a customer handing us a
collection or a devtools export gets findings out, with no crawling involved.

That seam is easy to get subtly wrong (a URL with the query still attached, a method
that should have been promoted to POST) and the failure mode is silent: the scan runs,
finds nothing, and looks like a clean bill of health.
"""

from __future__ import annotations

import datetime
import json
import socket
import threading
import time

import pytest

from detection.orchestrator import build_default_engine
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.importers import parse_har, parse_postman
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
            note="live importer test",
        )
    )
    return manager


async def _scan_imported(base: str, result) -> list:  # type: ignore[no-untyped-def]
    """Run the real detection engine over an imported surface — no crawling."""
    engine = build_default_engine()
    async with GuardedHttpEngine(_manager(base)) as http:
        return await engine.run(Executor(http), result.inputs, result.endpoints)


async def test_postman_collection_drives_a_real_scan(live_target: str) -> None:
    collection = {
        "info": {"name": "vulnapp"},
        "variable": [{"key": "baseUrl", "value": live_target}],
        "item": [
            {
                "name": "API",
                "item": [
                    {
                        "request": {
                            "method": "GET",
                            "url": {
                                "raw": "{{baseUrl}}/search?q=hello",
                                "query": [{"key": "q", "value": "hello"}],
                            },
                        }
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": {
                                "raw": "{{baseUrl}}/item?id=1",
                                "query": [{"key": "id", "value": "1"}],
                            },
                        }
                    },
                ],
            }
        ],
    }
    imported = parse_postman(collection)
    assert imported.inputs, "importer produced nothing to scan"

    findings = await _scan_imported(live_target, imported)
    found = {f.check_id for f in findings}
    assert "reflected-xss" in found, f"expected XSS via imported surface, got {found}"
    assert "sql-injection" in found, f"expected SQLi via imported surface, got {found}"


async def test_har_capture_drives_a_real_scan(live_target: str) -> None:
    """Including the noise a real capture carries — the scan must still work, and
    must not waste itself probing the PNG."""
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": f"{live_target}/logo.png",
                        "queryString": [],
                    },
                    "response": {"status": 200, "content": {"mimeType": "image/png"}},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": f"{live_target}/search?q=hello",
                        "queryString": [{"name": "q", "value": "hello"}],
                    },
                    "response": {
                        "status": 200,
                        "content": {"mimeType": "text/html"},
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": f"{live_target}/download?file=readme.txt",
                        "queryString": [{"name": "file", "value": "readme.txt"}],
                    },
                    "response": {
                        "status": 200,
                        "content": {"mimeType": "text/html"},
                    },
                },
            ],
        }
    }
    imported = parse_har(json.dumps(har), base_url=live_target)
    assert not any("logo.png" in e for e in imported.endpoints), imported.endpoints

    findings = await _scan_imported(live_target, imported)
    found = {f.check_id for f in findings}
    assert "reflected-xss" in found, found
    assert "path-traversal" in found, found
