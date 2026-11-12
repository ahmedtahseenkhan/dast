"""Flow check: stored (persistent) XSS (CWE-79).

Two phases, spanning inputs and pages:

  1. **Spray** — inject a uniquely-tokened tag-breaking payload into every injectable
     input (mostly POST form fields), carrying the form context so the app stores it.
  2. **Sweep** — re-fetch every crawled endpoint and look for any injected payload
     surfacing *unencoded*. A hit means input X's payload was persisted and served
     verbatim on page Y — stored XSS, with the source→sink pair as evidence.

Because each token is unique and random, its appearance on a *different* page proves
persistence, not reflection. Like reflected XSS, browser-level execution isn't
proven here (Phase 7 Playwright), so confidence caps below 1.0.
"""

from __future__ import annotations

import uuid

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint
from scanner.transport import HttpTransaction, Prober, ProbeRequest, mutate

from ..cvss import STORED_XSS
from ..engine import Finding, Severity
from ..payloads.xss_context import polyglot, polyglot_broke_out
from ..responder import is_application
from .base import FlowCheck
from .reflected_xss import parsed_as_html

_MAX_INPUTS = 60  # bound the spray/sweep so a huge crawl can't explode traffic
_MAX_ENDPOINTS = 60

_REMEDIATION = (
    "Encode user content on output everywhere it is rendered (not just on input), "
    "and store it as data, never as markup. A strict Content-Security-Policy is "
    "defense in depth. Stored XSS is higher impact than reflected — it hits every "
    "viewer of the page."
)


class StoredXssCheck(FlowCheck):
    check_id = "stored-xss"
    name = "Stored Cross-Site Scripting"
    cwe = "CWE-79"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = STORED_XSS

    async def run(
        self, inputs: list[InjectableInput], endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        targets = [
            i for i in inputs if i.location in {InputLocation.BODY, InputLocation.QUERY}
        ][:_MAX_INPUTS]
        # Phase 1 — spray: one uniquely-tokened polyglot per input. Stored XSS injects
        # before it knows where the value will surface, so a single-context payload
        # (the old HTML-tag-only one) missed anything persisted into an attribute or
        # other context. The polyglot escapes HTML text and both quoted-attribute
        # contexts at once, so the sweep can catch it wherever it lands.
        injected: dict[str, tuple[InjectableInput, str]] = {}
        for inp in targets:
            token = "dasts" + uuid.uuid4().hex[:10]
            payload = polyglot(token)
            result = await prober.send(mutate(inp, payload, marker=token))
            if result.ok:
                injected[token] = (inp, payload)
        if not injected:
            return []

        # Phase 2 — sweep: look for any token surfacing unencoded on any page.
        findings: list[Finding] = []
        matched: set[str] = set()
        seen_urls: set[str] = set()
        for url in endpoints:
            endpoint = canonical_endpoint(url)
            if endpoint in seen_urls:
                continue
            seen_urls.add(endpoint)
            if len(seen_urls) > _MAX_ENDPOINTS:
                break
            res = await prober.send(ProbeRequest("GET", endpoint, marker="stored-xss-sweep"))
            tx = res.transaction
            if not res.ok or tx is None:
                continue
            if not is_application(tx) or not parsed_as_html(tx):
                continue  # a JSON or text body is not rendered; a limiter's page is not the app
            body = tx.text
            for token, (inp, payload) in injected.items():
                if token in matched:
                    continue
                # A hit means the polyglot's break-out characters survived unencoded
                # on this page — the injected value is served as markup, not data.
                if polyglot_broke_out(token, body):
                    matched.add(token)
                    findings.append(self._finding(inp, endpoint, payload, token, tx))
        return findings

    def _finding(
        self, source: InjectableInput, sink_url: str, payload: str, token: str,
        sink: HttpTransaction,
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title="Stored XSS — injected payload persisted and served unencoded",
            severity=Severity.HIGH,
            confidence=0.9,
            cwe=self.cwe,
            target_url=sink_url,
            param=source.name,
            location=str(source.location),
            method=(source.method or "GET").upper(),
            owasp=self.owasp,
            evidence={
                "source_input": source.name,
                "source_url": source.url,
                "sink_url": sink_url,
                "payload": payload,
                # What a replay of the sink GET must show (verify.py): the stored value,
                # still unencoded. The token is random, so no other page carries it.
                "verification_proof": polyglot(token),
                "note": "Payload injected at the source input surfaced unencoded on the "
                "sink page, in HTML text or an attribute; browser execution not confirmed "
                "(see Phase 7).",
            },
            remediation=_REMEDIATION,
            # The sink page as fetched: the stored payload in it, unencoded.
            transaction=sink,
            verified=True,
        )
