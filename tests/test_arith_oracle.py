"""The arithmetic-evaluation oracle behind ssti, php-code-injection and js-code-injection.

The defect it replaces: a fixed ``191*7 = 1337`` / ``193*7 = 1351`` oracle reported
Critical code execution on a static SPA shell whose hashed chunk names contain those
digits. The shell never read the input.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit

import pytest

from detection.checks import (
    AspxCookielessXssCheck,
    JsCodeInjectionCheck,
    PhpCodeInjectionCheck,
    SstiCheck,
)
from detection.checks._arith import Arithmetic, random_arithmetic
from detection.verify import reverify
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult, merge_query

_CHECKS = [SstiCheck, PhpCodeInjectionCheck, JsCodeInjectionCheck]
_MUL = re.compile(r"(\d+)\*(\d+)")


def _inp() -> InjectableInput:
    return InjectableInput(
        url="https://app.example.com/render", method="GET",
        location=InputLocation.QUERY, name="name", example_value="Guest",
    )


def _param(url: str) -> str:
    """``name`` from the URL: a check's probe and a replay rebuilt from the stored
    transaction both carry it there."""
    return (parse_qs(urlsplit(url).query).get("name") or [""])[0]


class _Server:
    """Answers ``/render?name=``. ``evaluate`` computes any N*M in the value and
    prints the product (``fmt`` formats it); otherwise the value is echoed."""

    def __init__(self, *, evaluate: bool = True, fmt=str, page: str = "",  # type: ignore[no-untyped-def]
                 status: int = 200, headers: dict | None = None) -> None:
        self.evaluate, self.fmt, self.page = evaluate, fmt, page
        self.status, self.headers = status, headers or {"content-type": "text/html"}
        self.values: list[str] = []

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        url = merge_query(probe.url, probe.params)
        value = _param(url)
        self.values.append(value)
        m = _MUL.search(value)
        shown = self.fmt(int(m[1]) * int(m[2])) if (self.evaluate and m) else value
        body = f"<html><body>{self.page}<p>Hello {shown}</p></body></html>"
        return ProbeResult(probe, HttpTransaction("GET", url, self.status, self.headers,
                                                  body, 1.0))


_SHELL_CHUNKS = ("<script src='/_next/static/chunks/app-9f1337ab.js'></script>"
                 "<script src='/_next/static/chunks/main-c1351e0d.js'></script>")


@pytest.mark.parametrize("check", _CHECKS, ids=lambda c: c.check_id)
async def test_evaluating_sink_is_found(check) -> None:  # type: ignore[no-untyped-def]
    server = _Server()
    findings = await check().run(_inp(), server)
    assert [f.check_id for f in findings] == [check.check_id]
    ev = findings[0].evidence
    expr, product = ev["verification_result"].split(" -> ")
    a, b = map(int, expr.split("*"))
    assert a * b == int(product) and ev["verification_proof"] == product
    assert ev["verification_proof"] in findings[0].transaction.text


@pytest.mark.parametrize("check", _CHECKS, ids=lambda c: c.check_id)
async def test_static_page_carrying_the_old_products_is_not_evaluation(check) -> None:  # type: ignore[no-untyped-def]
    # The page never reads the input; it just happens to contain 1337 and 1351.
    server = _Server(evaluate=False, page=_SHELL_CHUNKS + " 1337 1351 ")

    class _Ignores(_Server):
        async def send(self, probe):  # type: ignore[no-untyped-def]
            body = f"<html><head>{_SHELL_CHUNKS}</head><body><div id=root></div></body></html>"
            return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, body, 1.0))

    assert await check().run(_inp(), server) == []
    assert await check().run(_inp(), _Ignores()) == []


async def test_a_fixed_oracle_would_report_that_page(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Teeth: with the operands pinned to the old 191*7 / 193*7, the same static shell
    becomes "SSTI, expression evaluated". It is the randomness that rules it out."""
    import detection.checks._arith as arith

    fixed = iter([Arithmetic("191*7", "1337"), Arithmetic("193*7", "1351")])
    monkeypatch.setattr(arith, "random_arithmetic", lambda: next(fixed))

    class _Ignores:
        async def send(self, probe):  # type: ignore[no-untyped-def]
            body = f"<html><head>{_SHELL_CHUNKS}</head><body></body></html>"
            return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, body, 1.0))

    assert await SstiCheck().run(_inp(), _Ignores()) != []


async def test_each_probe_gets_new_operands() -> None:
    server = _Server(evaluate=False)
    await SstiCheck().run(_inp(), server)
    exprs = [_MUL.search(v)[0] for v in server.values]
    assert len(exprs) == len(set(exprs)) > 1


def test_products_stay_inside_32_bit_integers() -> None:
    for _ in range(2000):
        arith = random_arithmetic()
        a, b = map(int, arith.expr.split("*"))
        assert 1000 <= a <= 9999 and 10000 <= b <= 99999
        assert int(arith.product) == a * b < 2**31
        assert 8 <= len(arith.product) <= 9


@pytest.mark.parametrize("fmt", [
    lambda n: f"{n:,}",                       # Freemarker's default: 276,257,763
    lambda n: f"{n:,}".replace(",", "."),     # de-DE
    lambda n: f"{n:,}".replace(",", " "),  # fr-FR narrow no-break space
])
async def test_locale_formatted_products_count_and_replay(fmt) -> None:  # type: ignore[no-untyped-def]
    server = _Server(fmt=fmt)
    findings = await SstiCheck().run(_inp(), server)
    assert findings, "a grouped product is still the engine's output"
    proof = findings[0].evidence["verification_proof"]
    assert not proof.isdigit()  # the response's own spelling, so a replay matches it
    replayed = await reverify(findings, server)
    assert replayed[0].verified is True


def test_reflected_expression_is_not_evaluation() -> None:
    arith = Arithmetic("4821*57303", "276257763")
    assert arith.evaluated_in("you said 4821*57303 = 276257763") is None
    assert arith.evaluated_in("total 276,257,763") == "276,257,763"
    assert arith.evaluated_in("total 27625776") is None


async def test_product_on_a_waf_page_is_not_the_application() -> None:
    # A WAF that blocks the request but echoes it in an "incident" page computes
    # nothing; neither does a limiter. Their pages are not the app's output.
    waf = _Server(status=403, headers={"content-type": "text/html", "server": "cloudflare"},
                  page="Sorry, you have been blocked")
    assert await SstiCheck().run(_inp(), waf) == []


async def test_verification_goes_through_the_template_that_worked() -> None:
    # Only the ERB syntax reaches the evaluator here.
    class _ErbOnly(_Server):
        async def send(self, probe):  # type: ignore[no-untyped-def]
            value = _param(merge_query(probe.url, probe.params))
            self.values.append(value)
            m = _MUL.search(value)
            shown = str(int(m[1]) * int(m[2])) if value.startswith("<%=") and m else value
            tx = HttpTransaction("GET", probe.url, 200, {}, f"<p>{shown}</p>", 1.0)
            return ProbeResult(probe, tx)

    server = _ErbOnly()
    findings = await SstiCheck().run(_inp(), server)
    ev = findings[0].evidence
    assert ev["detection_payload"].startswith("<%=")
    assert ev["verification_payload"].startswith("<%=")
    assert server.values[-2:] == [ev["detection_payload"], ev["verification_payload"]]


# ------------------------------------------------------ ASP.NET cookieless XSS needle
async def test_cookieless_needle_on_a_static_page_is_not_reflection() -> None:
    """The breakout needle is a well-known string. A page about XSS shows it whatever
    the request was; only the probe's own random marker ties it to the request."""
    page = ("<html><head><title>ASP.NET security notes</title></head><body>__VIEWSTATE"
            '<pre>")&gt;<svg onload=alert(1)></pre><pre>")><svg onload=alert(1)></pre>'
            "</body></html>")

    class _Static:
        async def send(self, probe):  # type: ignore[no-untyped-def]
            return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, page, 1.0))

    assert await AspxCookielessXssCheck().scan(
        "https://site.example/app/page.aspx", [], _Static()) == []
