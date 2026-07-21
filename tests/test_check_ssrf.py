"""Out-of-band SSRF check and the collaborator.

The "vulnerable server" is simulated: the respx handler, on seeing the collaborator
URL in the parameter, records a callback against its token — exactly what a real
SSRF-vulnerable server does when it fetches our OOB URL.
"""

from __future__ import annotations

import httpx
import respx

from detection.checks import SsrfCheck
from oast import InMemoryCollaborator
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager

BASE = "http://collab.test/oast"


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


def _inp() -> InjectableInput:
    return InjectableInput(
        url="https://app.example.com/fetch",
        method="GET",
        location=InputLocation.QUERY,
        name="url",
        example_value="http://x/",
    )


def test_collaborator_probe_and_poll() -> None:
    c = InMemoryCollaborator(BASE)
    token, url = c.new_probe()
    assert url == f"{BASE}/{token}"
    assert c.poll(token) == []
    c.record(token, method="GET", remote_addr="10.0.0.9")
    hits = c.poll(token)
    assert len(hits) == 1 and hits[0].remote_addr == "10.0.0.9"


@respx.mock
async def test_ssrf_detected_via_callback(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    collab = InMemoryCollaborator(BASE)

    def vulnerable(request: httpx.Request) -> httpx.Response:
        url = _val(request)
        if url.startswith(BASE + "/"):  # server "fetches" our OOB URL
            token = url.rsplit("/", 1)[-1]
            collab.record(token, method="GET", path=f"/oast/{token}", remote_addr="203.0.113.7")
        return httpx.Response(200, text="fetched", headers={"content-type": "text/html"})

    respx.route(host="app.example.com").mock(side_effect=vulnerable)
    async with GuardedHttpEngine(manager) as engine:
        findings = await SsrfCheck(collab, poll_delay=0.01).run(_inp(), Executor(engine))

    assert len(findings) == 1
    assert findings[0].cwe == "CWE-918"
    assert findings[0].confidence >= 0.95
    assert findings[0].evidence["first_callback"]["remote_addr"] == "203.0.113.7"


@respx.mock
async def test_ssrf_no_callback_no_finding(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    collab = InMemoryCollaborator(BASE)
    # Server never fetches the URL → no callback → no finding.
    respx.route(host="app.example.com").mock(
        return_value=httpx.Response(200, text="ok", headers={"content-type": "text/html"})
    )
    async with GuardedHttpEngine(manager) as engine:
        findings = await SsrfCheck(collab, poll_delay=0.01).run(_inp(), Executor(engine))
    assert findings == []
