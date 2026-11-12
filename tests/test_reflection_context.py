"""A reflection is evidence only where it lands: in the context the break-out was built
for, in a response a browser renders as HTML, from the application.

Before, the break-out's proof was matched anywhere in any response. These are the
shapes that turned that into findings: a validator's JSON 400 echoing the raw value, a
raw echo inside an HTML comment, a stored value served in a JSON API, and CSS
characters surviving in a <p> while the <style> block escaped them.
"""

from __future__ import annotations

import json
from html import escape
from urllib.parse import parse_qs, urlsplit

import pytest

from detection.checks import CssInjectionCheck, ReflectedXssCheck, StoredXssCheck
from detection.payloads.xss_context import Breakout, Context, broke_out, context_at
from detection.verify import reverify
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult, merge_query

_HTML = {"content-type": "text/html; charset=utf-8"}


def _inp() -> InjectableInput:
    return InjectableInput(url="https://app.example.com/search", method="GET",
                           location=InputLocation.QUERY, name="q", example_value="shoes")


def _q(probe: ProbeRequest) -> str:
    url = merge_query(probe.url, probe.params)
    return (parse_qs(urlsplit(url).query).get("q") or [""])[0]


class _Page:
    """``render(q) -> (status, headers, body)`` answers /search?q=."""

    def __init__(self, render) -> None:  # type: ignore[no-untyped-def]
        self.render = render

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        status, headers, body = self.render(_q(probe))
        url = merge_query(probe.url, probe.params)
        return ProbeResult(probe, HttpTransaction(probe.method, url, status, headers, body, 1.0))


# --------------------------------------------------------------------- the helper
def test_context_is_decided_by_what_precedes_the_value() -> None:
    body = '<p>hi</p><!-- x --><input value="x"><style>a{}</style>'
    assert context_at(body, body.index("hi")) is Context.HTML_TEXT
    assert context_at(body, body.index(" x ") + 1) is Context.HTML_COMMENT
    assert context_at(body, body.index('"x"') + 1) is Context.ATTR_DOUBLE_QUOTED
    assert context_at(body, body.index("a{}")) is Context.CSS


def test_a_proof_counts_only_in_its_own_context() -> None:
    proof = 'tok"><svg onload=alert(1)>'
    bo = Breakout(proof, proof)
    in_comment = f"<p>safe</p><!-- debug {proof} -->"
    in_attr = f'<input value="{proof}">'
    assert broke_out(bo, in_comment)  # anywhere: the old reading
    assert not broke_out(bo, in_comment, Context.ATTR_DOUBLE_QUOTED)
    assert broke_out(bo, in_attr, Context.ATTR_DOUBLE_QUOTED)


# ------------------------------------------------------------------ reflected XSS
async def test_raw_echo_in_a_json_400_is_not_reflected_xss() -> None:
    """The audit's simulation: the page encodes q safely, but the validator rejects
    a value containing '<' with a JSON 400 that quotes it raw. JSON is not rendered."""
    def render(q: str):  # type: ignore[no-untyped-def]
        if "<" in q:
            return 400, {"content-type": "application/json"}, json.dumps(
                {"error": "invalid q", "value": q}, ensure_ascii=False).replace("\\", "")
        return 200, _HTML, f"<p>Results for {escape(q)}</p>"
    assert await ReflectedXssCheck().run(_inp(), _Page(render)) == []


async def test_raw_echo_inside_a_comment_does_not_prove_an_attribute_break_out() -> None:
    """The value is attribute-escaped where it renders. A debug comment also echoes it
    raw but defuses "--", so nothing can leave the comment. The attribute break-out's
    bytes are in the comment, where they are inert."""
    def render(q: str):  # type: ignore[no-untyped-def]
        debug = q.replace("--", "- -")
        return 200, _HTML, (f'<form><input name="q" value="{escape(q, quote=True)}"></form>'
                            f"<!-- debug q={debug} -->")
    assert await ReflectedXssCheck().run(_inp(), _Page(render)) == []


async def test_a_waf_page_quoting_the_request_is_not_the_application() -> None:
    def render(q: str):  # type: ignore[no-untyped-def]
        if "<" in q or '"' in q:
            return 403, {**_HTML, "server": "cloudflare"}, (
                f"<html><body>Sorry, you have been blocked. Request: {q}</body></html>")
        return 200, _HTML, f"<p>Results for {escape(q)}</p>"
    assert await ReflectedXssCheck().run(_inp(), _Page(render)) == []


@pytest.mark.parametrize("render", [
    lambda q: (200, _HTML, f"<p>Results for {q}</p>"),
    lambda q: (200, _HTML, f'<input value="{q}">'),
    # A real XSS on the error page: an HTML 400 that reflects raw is still executable.
    lambda q: ((400, _HTML, f"<h1>Bad query: {q}</h1>") if "<" in q
               else (200, _HTML, f"<h1>{escape(q)}</h1><p>Bad query: {q}</p>")),
], ids=["html-text", "attribute", "html-error-page"])
async def test_real_reflected_xss_is_still_found(render) -> None:  # type: ignore[no-untyped-def]
    findings = await ReflectedXssCheck().run(_inp(), _Page(render))
    assert [f.check_id for f in findings] == ["reflected-xss"]


# --------------------------------------------------------------------- stored XSS
_COMMENT = InjectableInput(url="https://app.example.com/comment", method="POST",
                           location=InputLocation.BODY, name="msg")
_SINKS = ["https://app.example.com/board"]


class _Board:
    """Stores posted values and renders them on /board via ``render(stored)``."""

    def __init__(self, render) -> None:  # type: ignore[no-untyped-def]
        self.render, self.store = render, []

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.data:
            self.store.extend(probe.data.values())
            return ProbeResult(probe, HttpTransaction("POST", probe.url, 200, _HTML, "saved", 1.0))
        status, headers, body = self.render(self.store)
        return ProbeResult(probe, HttpTransaction("GET", probe.url, status, headers, body, 1.0))


@pytest.mark.parametrize("render", [
    # An API: the stored value raw inside JSON. A browser never renders it as markup.
    lambda s: (200, {"content-type": "application/json"},
               json.dumps({"comments": s}, ensure_ascii=False).replace("\\", "")),
    # A page that only keeps it inside an HTML comment, defused.
    lambda s: (200, _HTML, "<p>Board</p><!-- last: " + " ".join(x.replace("--", "- -")
                                                            for x in s) + " -->"),
    # A limiter answering the sweep, quoting nothing of the app.
    lambda s: (429, {"retry-after": "1", **_HTML}, "Too many requests " + " ".join(s)),
], ids=["json-api", "html-comment", "throttled"])
async def test_stored_value_where_it_cannot_run_is_not_stored_xss(render) -> None:  # type: ignore[no-untyped-def]
    assert await StoredXssCheck().run([_COMMENT], _SINKS, _Board(render)) == []


async def test_stored_xss_carries_its_sink_page_and_replays() -> None:
    board = _Board(lambda s: (200, _HTML, "<div>" + "".join(s) + "</div>"))
    findings = await StoredXssCheck().run([_COMMENT], _SINKS, board)
    assert [f.check_id for f in findings] == ["stored-xss"]
    f = findings[0]
    assert f.transaction is not None and f.evidence["verification_proof"] in f.transaction.text
    assert (await reverify(findings, board))[0].verified is True


# ------------------------------------------------------------------ CSS injection
async def test_css_characters_surviving_outside_the_style_block_are_not_css_injection() -> None:
    """The audit's case: the <style> block CSS-escapes the value, the <p> HTML-escapes
    it, and html.escape leaves { } : ( ) / . alone, so the payload is verbatim in the
    <p>, as text."""
    def css_escape(v: str) -> str:
        return "".join(c if c.isalnum() else f"\\{ord(c):x} " for c in v)

    def render(q: str):  # type: ignore[no-untyped-def]
        return 200, _HTML, (f"<style>.hl-{css_escape(q)}{{color:red}}</style>"
                            f"<p>You searched for {escape(q)}</p>")
    assert await CssInjectionCheck().run(_inp(), _Page(render)) == []


async def test_css_injection_in_the_style_block_is_still_found() -> None:
    def render(q: str):  # type: ignore[no-untyped-def]
        return 200, _HTML, f"<style>.hl-{q}{{color:red}}</style><p>hi</p>"
    findings = await CssInjectionCheck().run(_inp(), _Page(render))
    assert [f.check_id for f in findings] == ["css-injection"]
