"""Flow check: DOM-based XSS (CWE-79), browser-confirmed.

Unlike reflected/stored XSS, DOM XSS never touches the server's HTML — a client-side
source (``location.hash``/``search``) flows into a sink (``innerHTML``, ``eval``…)
and executes. Proving it needs a real browser, so this check drives one through a
:class:`DomRenderer`: it loads a URL carrying a payload that calls a unique sentinel
binding, and the renderer reports whether that binding actually fired in the page.

The renderer is injected so the check's logic is testable without a browser; the
real one (:class:`PlaywrightDomRenderer`) is used only when dynamic mode is on and
Playwright is installed. Execution is genuine (browser-confirmed), so confidence is
high.

Proof run (2026-11-16): DVWA's DOM page and Juice Shop's search were both missed.
The payloads went into the query fully percent-encoded and guarded with ``&&``; a page
that decodes its URL with ``decodeURI`` keeps ``%26``, ``%3D`` and ``%2F`` as they
are, so no payload ever ran there. A link carries ``<script>`` as typed and the
browser encodes what it must, so the probe URL does the same. And a hash-routed app's
parameters (``/#/search?q=``) were not a source the check tried: they never reach the
server, so this is the only check that can test them.
"""

from __future__ import annotations

import uuid
from functools import partial
from typing import Any, Protocol, runtime_checkable
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint
from scanner.transport import Prober, ProbeRequest

from ..cvss import REFLECTED_XSS
from ..engine import Finding, Severity
from ._browser import TargetMemo, run_targets
from .base import FlowCheck

_MAX_TARGETS = 40


@runtime_checkable
class DomRenderer(Protocol):
    async def probe(self, url: str, sentinel: str) -> bool:
        """Load ``url`` in a browser; return True iff the sentinel binding fired
        (i.e. injected script executed in the DOM)."""
        ...


def _payloads(sentinel: str) -> list[str]:
    # A bare call: ``&&`` would end the value in a query (and ``%26`` is never decoded
    # by decodeURI). The renderer always exposes the binding.
    call = f"__dastdom('{sentinel}')"
    return [
        f'"><img src=x onerror="{call}">',
        f"<img src=x onerror={call}>",
        f"<script>{call}</script>",
        f"';{call};//",
    ]


#: What a payload keeps as typed in a URL: all but the characters that would end or
#: change the value (``&``, ``#``, ``+``, ``%``) and what a URL cannot carry (spaces,
#: controls, non-ASCII). The browser encodes the rest as it does for a clicked link.
_AS_TYPED = "!$'()*,/:;=?@<>\"[]{}|\\^`"


def _pair(name: str, value: str, *, typed: bool = False) -> str:
    return f"{quote(name, safe='')}={quote(value, safe=_AS_TYPED if typed else '')}"


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       _pair(name, value, typed=True), parts.fragment))


def route_query(url: str) -> tuple[str, list[tuple[str, str]]] | None:
    """The route and parameters of a hash-routed URL: ``/#/search?q=apple`` →
    ``("/search", [("q", "apple")])``. None for any other URL."""
    fragment = urlsplit(url).fragment
    if not fragment.startswith(("/", "!/")) or "?" not in fragment:
        return None
    route, _, query = fragment.partition("?")
    pairs = parse_qsl(query, keep_blank_values=True)
    return (route, pairs) if pairs else None


def _with_route_param(endpoint: str, route: str, pairs: list[tuple[str, str]],
                      name: str, value: str) -> str:
    query = "&".join(_pair(k, value, typed=True) if k == name else _pair(k, v)
                     for k, v in pairs)
    return f"{endpoint}#{route}?{query}"


def _with_fragment(url: str, value: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, value))


async def _server_wrote(prober: Prober | None, url: str, payload: str) -> bool:
    """Whether the server's own page carries the payload as sent. A browser runs a
    reflected payload as readily as a DOM one, so DVWA's reflected-XSS page was also
    reported as DOM-based (proof run, 2026-11-16); the reflected check reports it."""
    if prober is None:
        return False
    try:
        result = await prober.send(ProbeRequest("GET", url, marker="dom-xss-reflection"))
    except Exception:  # noqa: BLE001 — unknown: keep the browser's verdict
        return False
    tx = result.transaction
    return tx is not None and payload in (tx.text or "")


def renders_page(renderer: object, url: str) -> bool:
    """Whether the browser checks should render ``url``: not one of the app's API
    calls (a renderer without the distinction renders everything)."""
    check = getattr(renderer, "renders_page", None)
    return True if check is None else bool(check(url))


_REMEDIATION = (
    "Avoid passing untrusted data from client-side sources (location.hash/search, "
    "postMessage) into dangerous sinks (innerHTML, document.write, eval, "
    "settimeout-string). Use textContent / safe DOM APIs and a strict CSP."
)


class DomXssCheck(FlowCheck):
    check_id = "dom-xss"
    name = "DOM-based Cross-Site Scripting"
    cwe = "CWE-79"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = REFLECTED_XSS

    def __init__(self, renderer: DomRenderer | None = None) -> None:
        self._renderer = renderer
        self._memo = TargetMemo()

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        if self._renderer is None:
            return []
        # Each target: (key, job, where the finding is reported, its source, the
        # input whose server echo rules out a DOM finding). Built in the order and
        # under the cap they always were; detection/checks/_browser.py runs them a
        # few at a time and within the scan's limits.
        targets: list[tuple[str, Any, str, str, InjectableInput | None]] = []
        tested: set[str] = set()

        def add(key, make_url, report_url, source, server_input=None):  # type: ignore[no-untyped-def]
            if key in tested or len(tested) >= _MAX_TARGETS:
                return
            tested.add(key)
            targets.append((key, make_url, report_url, source, server_input))

        # 1) Hash-route parameters (/#/search?q=): only the page's script reads them,
        #    so no server-side check can test them. They go first.
        endpoints = [u for u in endpoints if renders_page(self._renderer, u)]
        for url in endpoints:
            parsed = route_query(url)
            if parsed is None:
                continue
            route, pairs = parsed
            endpoint = canonical_endpoint(url)
            for name in dict(pairs):
                add(f"{endpoint}#{route}?{name}",
                    lambda p, e=endpoint, r=route, ps=pairs, n=name:
                    _with_route_param(e, r, ps, n, p),
                    f"{endpoint}#{route}", f"route:{name}")

        # 2) Query-parameter sources on discovered inputs.
        for inp in inputs:
            if inp.location is not InputLocation.QUERY or not renders_page(
                self._renderer, inp.url
            ):
                continue
            add(f"{canonical_endpoint(inp.url)}?{inp.name}",
                lambda p, i=inp: _with_param(i.url, i.name, p),
                inp.url, f"query:{inp.name}", inp)

        # 3) Fragment source (location.hash) on each unique endpoint.
        for url in endpoints:
            endpoint = canonical_endpoint(url)
            add(f"{endpoint}#", lambda p, e=endpoint: _with_fragment(e, p),
                endpoint, "fragment")

        jobs = [(key, partial(self._probe, make_url)) for key, make_url, *_ in targets]
        results, _ = await run_targets(jobs, prober, self._memo)
        by_key = {key: (report_url, source, server_input)
                  for key, _, report_url, source, server_input in targets}
        findings: list[Finding] = []
        for key, hit in results:
            if hit is None:
                continue
            report_url, source, server_input = by_key[key]
            if server_input is not None and await _server_wrote(prober, *hit):
                continue  # the server wrote it into the page: reflected, not DOM
            findings.append(self._finding(report_url, source, hit[0]))
        return findings

    async def _probe(self, make_url) -> tuple[str, str] | None:  # type: ignore[no-untyped-def]
        """The URL and payload that ran in the browser, or None."""
        for payload in _payloads(sentinel := "dd" + uuid.uuid4().hex[:10]):
            url = make_url(payload)
            if await self._renderer.probe(url, sentinel):  # type: ignore[union-attr]
                return url, payload
        return None

    def _finding(self, url: str, source: str, proof_url: str) -> Finding:
        return Finding(
            check_id=self.check_id,
            title="DOM-based XSS — client-side sink executed injected script",
            severity=Severity.HIGH,
            confidence=0.95,
            cwe=self.cwe,
            target_url=url,
            location=source,
            method="GET",
            owasp=self.owasp,
            evidence={
                "source": source,
                "proof_url": proof_url,
                "note": "A browser executed the injected sentinel — DOM XSS confirmed.",
            },
            remediation=_REMEDIATION,
            verified=True,
        )
