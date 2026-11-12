"""Active check: CSS injection (WSTG-CLNT-05, CWE-79/CWE-116).

Distinct from reflected XSS. The XSS check breaks *out* of a ``<style>`` block into
HTML (``</style><svg …>``); this one tests injection that stays *inside* the CSS
context — the attack that steals data with attribute selectors and
``background:url(…)`` callbacks, or defaces via injected rules, without ever leaving
the stylesheet. An app that filters ``<``/``>`` (defeating the XSS break-out) but
leaves CSS metacharacters intact is still vulnerable here.

Method mirrors the context-aware XSS check: a benign marker locates the reflection;
if it lands in a CSS context, a payload carrying CSS control characters (``{ } : ;``
and a ``url()``) is sent, and a finding requires those characters to survive
**unencoded** — an app that entity-encodes them is doing its job and is not flagged.
Verified with a second, independent token.
"""

from __future__ import annotations

import uuid

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, mutate

from ..cvss import CvssMetrics, Impact, UserInteraction
from ..engine import Finding, Severity
from ..payloads.xss_context import Breakout, Context, broke_out, find_reflections
from ..responder import is_application
from .base import ActiveCheck, finding_for_input
from .reflected_xss import parsed_as_html

_CSS_INJECT = CvssMetrics(
    user_interaction=UserInteraction.REQUIRED,
    confidentiality=Impact.LOW,
    integrity=Impact.LOW,
)

_REMEDIATION = (
    "Never place user input inside a <style> block or a style attribute without "
    "strict allowlisting. CSS injection enables data exfiltration via attribute "
    "selectors and url() callbacks even when HTML/script injection is blocked — "
    "encode CSS-significant characters or, better, keep user data out of stylesheets."
)


def _marker() -> str:
    return "dastc" + uuid.uuid4().hex[:8]


class CssInjectionCheck(ActiveCheck):
    check_id = "css-injection"
    name = "CSS Injection"
    cwe = "CWE-79"
    owasp = "A03:2021 Injection"
    severity = Severity.MEDIUM
    cvss = _CSS_INJECT

    def applies_to(self, inp: InjectableInput) -> bool:
        return inp.location in {InputLocation.QUERY, InputLocation.BODY}

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        # 1. Probe with a benign marker; only proceed if it lands in a CSS context.
        marker = _marker()
        probe = await prober.send(mutate(inp, marker, marker=marker))
        if not probe.ok or probe.transaction is None:
            return []
        if not is_application(probe.transaction) or not parsed_as_html(probe.transaction):
            return []
        if not any(
            r.context is Context.CSS
            for r in find_reflections(probe.transaction.text, marker)
        ):
            return []

        # 2. Inject CSS control characters; require them to survive unencoded.
        detected = await self._css_survives(inp, prober)
        if detected is None:
            return []
        confirmed = await self._css_survives(inp, prober)
        if confirmed is None:
            return []
        payload, tx = confirmed
        return [
            finding_for_input(
                self,
                inp,
                title="CSS injection — input reflected unencoded inside a stylesheet context",
                confidence=0.8,
                evidence={
                    "context": "css",
                    "payload": payload,
                    "note": "CSS control characters ({ } : ; url()) survived unencoded "
                    "inside a <style> context, twice — CSS injection is possible without "
                    "breaking out to HTML.",
                },
                remediation=_REMEDIATION,
                transaction=tx,
            )
        ]

    async def _css_survives(self, inp, prober):  # type: ignore[no-untyped-def]
        token = _marker()
        # Stays in-context: closes the current rule, adds one with a url() callback.
        payload = f"{token}}}*{{background:url(//{token}.dast.invalid/x)}}"
        r = await prober.send(mutate(inp, payload, marker=token))
        tx = r.transaction
        if not r.ok or tx is None or not is_application(tx) or not parsed_as_html(tx):
            return None
        # Inside the <style> block, not anywhere: a page that CSS-escapes the value in
        # its stylesheet and HTML-escapes it in a <p> leaves { } : ( ) intact in the
        # <p>, where they are text.
        if broke_out(Breakout(payload, payload), tx.text, Context.CSS):
            return payload, tx
        return None
