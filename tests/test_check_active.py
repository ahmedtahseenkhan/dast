"""Active checks (XSS + SQLi) against simulated vulnerable and safe endpoints.

The *safe* cases are the false-positive corpus: an app that encodes output and uses
prepared statements must produce ZERO findings.
"""

from __future__ import annotations

import html

import httpx
import respx

from detection.checks import ReflectedXssCheck, SqlInjectionCheck
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager

HTML = {"content-type": "text/html"}


def _inp(name: str = "q") -> InjectableInput:
    return InjectableInput(
        url="https://app.example.com/search",
        method="GET",
        location=InputLocation.QUERY,
        name=name,
        example_value="1",
    )


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


def _authorized(manager: ScopeManager) -> ScopeManager:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    return manager


# --------------------------------------------------------------------- XSS
@respx.mock
async def test_reflected_xss_detected(manager: ScopeManager) -> None:
    _authorized(manager)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=f"<html>results for {_val(request)}</html>", headers=HTML)

    respx.route(host="app.example.com", path="/search").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as engine:
        findings = await ReflectedXssCheck().run(_inp(), Executor(engine))

    assert len(findings) == 1
    assert findings[0].cwe == "CWE-79"
    assert findings[0].confidence >= 0.9


@respx.mock
async def test_encoded_output_is_not_flagged_as_xss(manager: ScopeManager) -> None:
    _authorized(manager)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text=f"<html>results for {html.escape(_val(request))}</html>", headers=HTML
        )

    respx.route(host="app.example.com", path="/search").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as engine:
        findings = await ReflectedXssCheck().run(_inp(), Executor(engine))

    assert findings == []  # correct output encoding → no finding


@respx.mock
async def test_no_reflection_is_not_flagged_as_xss(manager: ScopeManager) -> None:
    _authorized(manager)
    respx.route(host="app.example.com", path="/search").mock(
        return_value=httpx.Response(200, text="<html>static page</html>", headers=HTML)
    )
    async with GuardedHttpEngine(manager) as engine:
        findings = await ReflectedXssCheck().run(_inp(), Executor(engine))
    assert findings == []


# --------------------------------------------------------------------- SQLi
@respx.mock
async def test_sqli_error_based_detected(manager: ScopeManager) -> None:
    _authorized(manager)

    def handler(request: httpx.Request) -> httpx.Response:
        v = _val(request)
        if v.count("'") % 2 == 1:  # a stray quote breaks the query
            return httpx.Response(
                200, text="You have an error in your SQL syntax; check the manual", headers=HTML
            )
        return httpx.Response(200, text="<html>product 1</html>", headers=HTML)

    respx.route(host="app.example.com", path="/search").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as engine:
        findings = await SqlInjectionCheck().run(_inp("id"), Executor(engine))

    assert len(findings) == 1
    assert findings[0].cwe == "CWE-89"
    assert findings[0].evidence["technique"] == "error-based"

    # Regression: the finding must carry the transaction that actually proved it.
    # The report used to reconstruct this request by looking for an evidence key
    # named "payload" — which this check does not emit (it emits "quote_payload"),
    # so the rendered request contained no injection at all and could not be
    # replayed. The proof is now captured rather than guessed at.
    tx = findings[0].transaction
    assert tx is not None
    assert "%27" in tx.url or "'" in tx.url  # the injected quote is in the request
    assert "SQL syntax" in tx.text  # the error is in the response
    assert tx.status_code == 200


@respx.mock
async def test_sqli_boolean_based_detected(manager: ScopeManager) -> None:
    _authorized(manager)

    def handler(request: httpx.Request) -> httpx.Response:
        v = _val(request)
        if "'1'='2" in v or "1=2" in v:  # always-false → different page
            return httpx.Response(200, text="<html>no results found</html>", headers=HTML)
        return httpx.Response(
            200, text="<html>product 1 details, lots of stable content here</html>", headers=HTML
        )

    respx.route(host="app.example.com", path="/search").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as engine:
        findings = await SqlInjectionCheck().run(_inp("id"), Executor(engine))

    assert len(findings) == 1
    assert findings[0].evidence["technique"] == "boolean-based"


@respx.mock
async def test_sqli_stable_safe_endpoint_yields_no_finding(manager: ScopeManager) -> None:
    _authorized(manager)
    respx.route(host="app.example.com", path="/search").mock(
        return_value=httpx.Response(
            200, text="<html>always the same product page</html>", headers=HTML
        )
    )
    async with GuardedHttpEngine(manager) as engine:
        findings = await SqlInjectionCheck().run(_inp("id"), Executor(engine))
    assert findings == []
