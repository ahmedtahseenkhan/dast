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
"""

from __future__ import annotations

import uuid
from typing import Protocol, runtime_checkable
from urllib.parse import urlencode, urlsplit, urlunsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint
from scanner.transport import Prober

from ..cvss import REFLECTED_XSS
from ..engine import Finding, Severity
from .base import FlowCheck

_MAX_TARGETS = 40


@runtime_checkable
class DomRenderer(Protocol):
    async def probe(self, url: str, sentinel: str) -> bool:
        """Load ``url`` in a browser; return True iff the sentinel binding fired
        (i.e. injected script executed in the DOM)."""
        ...


def _payloads(sentinel: str) -> list[str]:
    call = f"window.__dastdom&&window.__dastdom('{sentinel}')"
    return [
        f'"><img src=x onerror="{call}">',
        f"<img src=x onerror={call}>",
        f"<script>{call}</script>",
        f"';{call};//",
    ]


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode({name: value}), parts.fragment)
    )


def _with_fragment(url: str, value: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, value))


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

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        if self._renderer is None:
            return []
        findings: list[Finding] = []
        tested: set[str] = set()

        # 1) Query-parameter sources on discovered inputs.
        for inp in inputs:
            if inp.location is not InputLocation.QUERY:
                continue
            key = f"{canonical_endpoint(inp.url)}?{inp.name}"
            if key in tested or len(tested) >= _MAX_TARGETS:
                continue
            tested.add(key)
            hit = await self._probe(lambda p, i=inp: _with_param(i.url, i.name, p))
            if hit is not None:
                findings.append(self._finding(inp.url, f"query:{inp.name}", hit))

        # 2) Fragment source (location.hash) on each unique endpoint.
        for url in endpoints:
            endpoint = canonical_endpoint(url)
            key = f"{endpoint}#"
            if key in tested or len(tested) >= _MAX_TARGETS:
                continue
            tested.add(key)
            hit = await self._probe(lambda p, e=endpoint: _with_fragment(e, p))
            if hit is not None:
                findings.append(self._finding(endpoint, "fragment", hit))
        return findings

    async def _probe(self, make_url) -> str | None:  # type: ignore[no-untyped-def]
        for payload in _payloads(sentinel := "dd" + uuid.uuid4().hex[:10]):
            url = make_url(payload)
            if await self._renderer.probe(url, sentinel):  # type: ignore[union-attr]
                return url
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
