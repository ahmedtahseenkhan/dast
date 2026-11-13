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
        # A shell running our `curl -A <nonce> <oob>` / `wget -U <nonce> <oob>`:
        # curl sets the User-Agent to the nonce the command carried.
        value = _val(request)
        m = re.search(rf"{re.escape(BASE)}/(\w+)", value)
        nonce = re.search(r"OOBPROOF\w+", value)
        if m and nonce:
            collab.record(m.group(1), method="GET", remote_addr="10.1.2.3",
                          headers={"user-agent": nonce.group(0)})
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


@respx.mock
async def test_a_bare_fetch_without_the_nonce_is_not_command_injection(  # type: ignore[no-untyped-def]
    manager: ScopeManager, tmp_path
) -> None:
    """A URL fetcher (an SSRF sink, a link unfurler) extracts the collaborator URL
    from the payload and fetches it with its OWN User-Agent. The nonce the shell
    command set never appears, so this is a fetch, not a proven command execution."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    collab = DbCollaborator(BASE, _repo(tmp_path))

    def url_fetcher(request: httpx.Request) -> httpx.Response:
        m = re.search(rf"{re.escape(BASE)}/(\w+)", _val(request))
        if m:  # fetched the URL, but as itself — a library User-Agent, no nonce.
            collab.record(m.group(1), method="GET", remote_addr="10.1.2.3",
                          headers={"user-agent": "python-httpx/0.27"})
        return httpx.Response(200, text="pong", headers={"content-type": "text/html"})

    respx.route(host="app.example.com").mock(side_effect=url_fetcher)
    async with GuardedHttpEngine(manager) as engine:
        check = OobCommandInjectionCheck(collab, poll_delay=0.01)
        findings = await check.run(_inp(), Executor(engine))
    assert findings == []
