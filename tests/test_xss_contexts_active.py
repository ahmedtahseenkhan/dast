"""Context-aware reflected XSS, driven through the real check and engine.

The classifier is unit-tested in test_xss_context.py; here the whole check runs
against mocked apps that reflect into each context, to prove the end-to-end path —
benign probe, classify, targeted break-out, verify — flags the vulnerable ones and,
critically, leaves the safe ones alone.
"""

from __future__ import annotations

import html

import httpx
import respx

from detection.checks import ReflectedXssCheck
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
        example_value="hello",
    )


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


async def _run(manager: ScopeManager, render) -> list:  # type: ignore[no-untyped-def]
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.route(host="app.example.com", path="/search").mock(
        side_effect=lambda request: httpx.Response(200, text=render(_val(request)), headers=HTML)
    )
    async with GuardedHttpEngine(manager) as engine:
        return await ReflectedXssCheck().run(_inp(), Executor(engine))


# ------------------------------------------------------ each context, when vulnerable
@respx.mock
async def test_attribute_double_quoted_context(manager: ScopeManager) -> None:
    findings = await _run(manager, lambda v: f'<input type="text" value="{v}">')
    assert len(findings) == 1
    assert findings[0].evidence["context"] == "attr_double_quoted"


@respx.mock
async def test_attribute_single_quoted_context(manager: ScopeManager) -> None:
    findings = await _run(manager, lambda v: f"<input value='{v}'>")
    assert len(findings) == 1
    assert findings[0].evidence["context"] == "attr_single_quoted"


@respx.mock
async def test_js_string_context(manager: ScopeManager) -> None:
    findings = await _run(manager, lambda v: f'<script>var q = "{v}";</script>')
    assert len(findings) == 1
    assert findings[0].evidence["context"] == "js_string_double"


@respx.mock
async def test_url_attribute_context(manager: ScopeManager) -> None:
    findings = await _run(manager, lambda v: f'<a href="{v}">link</a>')
    assert len(findings) == 1
    assert findings[0].evidence["context"] == "url_attr"


@respx.mock
async def test_html_comment_context(manager: ScopeManager) -> None:
    findings = await _run(manager, lambda v: f"<!-- last search: {v} -->")
    assert len(findings) == 1
    assert findings[0].evidence["context"] == "html_comment"


# --------------------------------------------------- each context, when safely encoded
@respx.mock
async def test_encoded_attribute_is_not_flagged(manager: ScopeManager) -> None:
    """The attribute value is entity-encoded, so the closing quote cannot survive.
    This is the false-positive control for the attribute contexts."""
    findings = await _run(
        manager, lambda v: f'<input value="{html.escape(v, quote=True)}">'
    )
    assert findings == []


@respx.mock
async def test_js_string_escaped_quote_is_not_flagged(manager: ScopeManager) -> None:
    findings = await _run(
        manager, lambda v: f'<script>var q = "{v.replace(chr(34), chr(92) + chr(34))}";</script>'
    )
    assert findings == []


@respx.mock
async def test_url_attribute_properly_encoded_is_not_flagged(
    manager: ScopeManager,
) -> None:
    """A correctly-defended href both entity-encodes the quote (defeating attribute
    break-out) and sits our value after a fixed path prefix (defeating the
    javascript: scheme). Both defences together must read as clean.

    Note the subtlety this pins: forcing the value to a path *alone* is not enough —
    if the quote is left unencoded, ``href="/go?to=X"`` is still break-out-able. Only
    encoding the quote closes it."""
    findings = await _run(
        manager, lambda v: f'<a href="/go?to={html.escape(v, quote=True)}">link</a>'
    )
    assert findings == []


@respx.mock
async def test_reflection_that_is_fully_encoded_everywhere_is_clean(
    manager: ScopeManager,
) -> None:
    findings = await _run(
        manager,
        lambda v: f"<div>{html.escape(v)}</div>"
        f'<input value="{html.escape(v, quote=True)}">',
    )
    assert findings == []


@respx.mock
async def test_no_reflection_is_clean(manager: ScopeManager) -> None:
    findings = await _run(manager, lambda v: "<html>static, ignores input</html>")
    assert findings == []


# --------------------------------------------------------------- request efficiency
@respx.mock
async def test_probe_count_is_bounded(manager: ScopeManager) -> None:
    """Context-aware detection must not cost more requests than the old shotgun. One
    benign probe, then two break-outs for the one matching context = 3 for a
    single-context reflection — not one-per-payload-per-context."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, text=f"<div>{_val(request)}</div>", headers=HTML)

    respx.route(host="app.example.com", path="/search").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as engine:
        findings = await ReflectedXssCheck().run(_inp(), Executor(engine))

    assert len(findings) == 1
    assert calls["n"] <= 3, f"used {calls['n']} requests for one reflection"
