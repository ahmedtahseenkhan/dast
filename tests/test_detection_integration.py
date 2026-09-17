"""Orchestrator: full detection pass over a vulnerable vs. a safe endpoint."""

from __future__ import annotations

import html
import json
import re
from urllib.parse import unquote

import httpx
import respx

from detection.checks import ReflectedXssCheck, SqlInjectionCheck, SstiCheck
from detection.orchestrator import LocalDetectionEngine, build_default_engine
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager
from scanner.transport import mutate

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


# --------------------------------------------------- non-QUERY input locations


def _cookie_value(request: httpx.Request, name: str) -> str:
    raw = request.headers.get("cookie", "")
    for part in raw.split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return ""


@respx.mock
async def test_path_cookie_and_json_inputs_are_each_tested(manager: ScopeManager) -> None:
    """The crawler now emits PATH, COOKIE and JSON_POINTER inputs. Drive one of each
    through the engine against a target that is vulnerable at exactly that location,
    and confirm the right check fires with the right param and location:

      * a numeric PATH segment ``/item/{id}`` throws a SQL error on a stray quote;
      * a COOKIE ``lang`` is reflected unescaped into HTML;
      * a JSON body field ``name`` is evaluated as a template expression.
    """
    manager.authorize("app.example.com", authorized_by="tester@corp")
    HTML = {"content-type": "text/html"}

    def handler(request: httpx.Request) -> httpx.Response:
        path = unquote(request.url.path)
        if path.startswith("/item/"):
            # SQL-injectable: an odd number of single quotes breaks the query.
            if path.count("'") % 2 == 1:
                return httpx.Response(
                    200, headers=HTML,
                    text="<html>You have an error in your SQL syntax near '''</html>",
                )
            return httpx.Response(200, headers=HTML, text="<html>item view</html>")
        if path == "/page":
            # Reflects the lang cookie verbatim into the HTML body.
            lang = _cookie_value(request, "lang")
            return httpx.Response(200, headers=HTML, text=f"<html><body>{lang}</body></html>")
        if path == "/api/greet":
            body = json.loads(request.content.decode() or "{}")
            name = str(body.get("name", ""))
            m = re.search(r"(\d+)\*(\d+)", name)
            # Template engine: evaluate the arithmetic; the literal expression does
            # NOT survive in the output (that gap is what the SSTI oracle keys on).
            rendered = str(int(m.group(1)) * int(m.group(2))) if m else html.escape(name)
            return httpx.Response(200, headers=HTML, text=f"<html>Hello {rendered}</html>")
        return httpx.Response(404, text="<html>not found</html>", headers=HTML)

    respx.route(host="app.example.com").mock(side_effect=handler)

    inputs = [
        InjectableInput(
            url="https://app.example.com/item/{id}", method="GET",
            location=InputLocation.PATH, name="id", example_value="42",
        ),
        InjectableInput(
            url="https://app.example.com/page", method="GET",
            location=InputLocation.COOKIE, name="lang", example_value="en",
        ),
        InjectableInput(
            url="https://app.example.com/api/greet", method="POST",
            location=InputLocation.JSON_POINTER, name="name", example_value="bob",
        ),
    ]
    engine = LocalDetectionEngine(
        active_checks=[SqlInjectionCheck(), ReflectedXssCheck(), SstiCheck()],
        passive_checks=[],
    )
    async with GuardedHttpEngine(manager) as http:
        findings = await engine.run(Executor(http), inputs, [])

    by_id = {f.check_id: f for f in findings}
    assert "sql-injection" in by_id, [f.check_id for f in findings]
    assert by_id["sql-injection"].param == "id"
    assert by_id["sql-injection"].location == str(InputLocation.PATH)

    assert "reflected-xss" in by_id, [f.check_id for f in findings]
    assert by_id["reflected-xss"].param == "lang"
    assert by_id["reflected-xss"].location == str(InputLocation.COOKIE)

    assert "ssti" in by_id, [f.check_id for f in findings]
    assert by_id["ssti"].param == "name"
    assert by_id["ssti"].location == str(InputLocation.JSON_POINTER)


# ----------------------------------------------- header input budget & progress


class _RecordingProber:
    """Records every probe's URL; returns an empty (non-ok) result."""

    def __init__(self) -> None:
        self.urls: list[str] = []

    async def send(self, probe):  # type: ignore[no-untyped-def]
        self.urls.append(probe.url)

        class _R:
            ok = False
            transaction = None

        return _R()


class _HeaderOnlyCheck:
    check_id = "hdr"
    cvss = None

    def applies_to(self, inp: InjectableInput) -> bool:
        return inp.location == InputLocation.HEADER

    async def run(self, inp, prober):  # type: ignore[no-untyped-def]
        await prober.send(mutate(inp, "x"))
        return []


def _header_inputs(n: int) -> list[InjectableInput]:
    return [
        InjectableInput(
            url=f"https://app.example.com/e{i}", method="GET",
            location=InputLocation.HEADER, name="User-Agent", example_value="ua",
        )
        for i in range(n)
    ]


async def test_header_inputs_capped_to_budget_of_distinct_endpoints(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_MAX_HEADER_INPUT_ENDPOINTS", "3")
    engine = LocalDetectionEngine(active_checks=[_HeaderOnlyCheck()], passive_checks=[])
    inputs = _header_inputs(10)
    prober = _RecordingProber()

    findings = await engine.run(prober, inputs, [])

    assert findings == []
    # Only the first 3 distinct endpoints' header inputs were probed.
    assert prober.urls == [f"https://app.example.com/e{i}" for i in range(3)]
    # work_units matches the capped, applicable pairs (3), not the raw 10 inputs.
    assert engine.work_units(inputs, []) == 3


async def test_progress_counts_only_applicable_pairs(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("DAST_MAX_HEADER_INPUT_ENDPOINTS", raising=False)
    engine = LocalDetectionEngine(active_checks=[_HeaderOnlyCheck()], passive_checks=[])
    # A query input the header-only check does NOT apply to must not add work.
    inputs = [
        InjectableInput(
            url="https://app.example.com/q", method="GET",
            location=InputLocation.QUERY, name="q", example_value="1",
        ),
        *_header_inputs(2),
    ]
    ticks: list[int] = []
    await engine.run(
        _RecordingProber(), inputs, [],
        on_progress=lambda done, total: ticks.append(done),
    )
    # 2 applicable header pairs; the query input contributes nothing.
    assert engine.work_units(inputs, []) == 2
    assert ticks == [1, 2]
