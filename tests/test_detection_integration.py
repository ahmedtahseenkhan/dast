"""Orchestrator: full detection pass over a vulnerable vs. a safe endpoint."""

from __future__ import annotations

import html

import httpx
import respx

from detection.orchestrator import build_default_engine
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager

SECURE = {
    "content-type": "text/html",
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()",
    "x-xss-protection": "0",  # OWASP-recommended value; keeps legacy-header check quiet
}


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


def _inp() -> InjectableInput:
    return InjectableInput(
        url="https://app.example.com/search",
        method="GET",
        location=InputLocation.QUERY,
        name="q",
        example_value="1",
    )


@respx.mock
async def test_vulnerable_app_produces_expected_findings(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")

    def handler(request: httpx.Request) -> httpx.Response:
        # Reflects unencoded (XSS) and sets no security headers.
        return httpx.Response(
            200, text=f"<html>q={_val(request)}</html>", headers={"content-type": "text/html"}
        )

    respx.route(host="app.example.com", path="/search").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as engine:
        findings = await build_default_engine().run(
            Executor(engine), [_inp()], ["https://app.example.com/search"]
        )

    ids = {f.check_id for f in findings}
    assert "reflected-xss" in ids
    assert "security-headers" in ids
    # Sorted by severity: the HIGH XSS finding should come before the LOW headers one.
    assert findings[0].severity == "high"


@respx.mock
async def test_safe_app_yields_zero_findings(manager: ScopeManager) -> None:
    """False-positive corpus: a correctly-defended app yields nothing reported.

    The whole host is mocked, not just ``/search``. The engine's site checks probe
    well-known paths (``/.well-known/security.txt``, ``robots.txt``, …); leaving those
    unmocked made the result depend on respx's unmatched-request behaviour and on
    routes leaked by other tests, which flaked this assertion under random ordering.
    Modelling a *fully* configured app — secure headers, a real security.txt, 404 for
    the rest — makes it hermetic and keeps the strict zero-findings guarantee honest:
    a well-run app publishes security.txt, so the hygiene checks correctly stay quiet.
    """
    manager.authorize("app.example.com", authorized_by="tester@corp")

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/search":
            body = f"<html>q={html.escape(_val(request))}</html>"
            return httpx.Response(200, text=body, headers=SECURE)
        if path == "/.well-known/security.txt":
            return httpx.Response(
                200,
                text="Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z",
                headers={"content-type": "text/plain"},
            )
        return httpx.Response(404, text="<html>not found</html>", headers=SECURE)

    respx.route(host="app.example.com").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as engine:
        findings = await build_default_engine().run(
            Executor(engine), [_inp()], ["https://app.example.com/search"]
        )

    assert findings == [], [f"{f.severity}:{f.check_id}" for f in findings]
