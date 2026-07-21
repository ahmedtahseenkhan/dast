"""Shared (DB-backed) collaborator + out-of-band command injection (blind RCE)."""

from __future__ import annotations

import re

import httpx
import respx

from detection.checks import OobCommandInjectionCheck
from oast import DbCollaborator
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager
from storage import Database, Repository

BASE = "http://collab.test/oast"


def _repo(tmp_path) -> Repository:  # type: ignore[no-untyped-def]
    return Repository(Database(f"sqlite:///{tmp_path}/c.db"))


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


def _inp() -> InjectableInput:
    return InjectableInput(
        url="https://app.example.com/ping",
        method="GET",
        location=InputLocation.QUERY,
        name="host",
        example_value="localhost",
    )


def test_db_collaborator_shares_via_repository(tmp_path) -> None:  # type: ignore[no-untyped-def]
    repo = _repo(tmp_path)
    # Two collaborator instances over the SAME repo == two processes over one DB.
    writer = DbCollaborator(BASE, repo)
    reader = DbCollaborator(BASE, repo)
    token, url = writer.new_probe()
    assert url == f"{BASE}/{token}"
    assert reader.poll(token) == []
    writer.record(token, method="GET", remote_addr="9.9.9.9", path=f"/oast/{token}")
    hits = reader.poll(token)  # visible to the "other process"
    assert len(hits) == 1 and hits[0].remote_addr == "9.9.9.9"


@respx.mock
async def test_oob_command_injection_detected(manager: ScopeManager, tmp_path) -> None:  # type: ignore[no-untyped-def]
    manager.authorize("app.example.com", authorized_by="tester@corp")
    collab = DbCollaborator(BASE, _repo(tmp_path))

    def vulnerable(request: httpx.Request) -> httpx.Response:
        # Simulate the shell running `curl <oob>`: record the callback for the token.
        m = re.search(rf"{re.escape(BASE)}/(\w+)", _val(request))
        if m:
            collab.record(m.group(1), method="GET", remote_addr="10.1.2.3")
        return httpx.Response(200, text="pong", headers={"content-type": "text/html"})

    respx.route(host="app.example.com").mock(side_effect=vulnerable)
    async with GuardedHttpEngine(manager) as engine:
        check = OobCommandInjectionCheck(collab, poll_delay=0.01)
        findings = await check.run(_inp(), Executor(engine))

    assert len(findings) == 1
    assert findings[0].cwe == "CWE-78"
    assert findings[0].severity == "critical"
    assert findings[0].evidence["first_callback"]["remote_addr"] == "10.1.2.3"


@respx.mock
async def test_oob_command_injection_no_callback(manager: ScopeManager, tmp_path) -> None:  # type: ignore[no-untyped-def]
    manager.authorize("app.example.com", authorized_by="tester@corp")
    collab = DbCollaborator(BASE, _repo(tmp_path))
    respx.route(host="app.example.com").mock(
        return_value=httpx.Response(200, text="pong", headers={"content-type": "text/html"})
    )
    async with GuardedHttpEngine(manager) as engine:
        check = OobCommandInjectionCheck(collab, poll_delay=0.01)
        findings = await check.run(_inp(), Executor(engine))
    assert findings == []
