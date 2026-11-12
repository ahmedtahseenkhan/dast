"""Active check: reflected XSS (CWE-79), context-aware.

The method mirrors how a human tests XSS, and is what lets this catch reflections
that land somewhere other than HTML text — inside an attribute, a JS string, a URL
attribute, a comment:

  1. Send a **benign alphanumeric marker** (no metacharacters, so the app encodes
     nothing and reveals exactly where our input surfaces).
  2. **Classify the context** at each reflection point.
  3. Send the **one break-out that escapes that context** and confirm the escaping
     character survived **unencoded**. An app that entity-encodes it is safe and is
     never flagged.
  4. **Verify** with a second, structurally different break-out and a fresh token, so
     a single fluke cannot produce a finding.

Browser-level execution still isn't proven here (that is the Playwright/DOM tier), so
confidence caps below 1.0; the evidence records the exact break-out and reflected
snippet so a reviewer confirms it in seconds — and the reproduction command (see
``reports/reproduction.py``) lets them replay it.
"""

from __future__ import annotations

import uuid

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import HttpTransaction, Prober, mutate

from ..cvss import REFLECTED_XSS
from ..engine import Finding, Severity
from ..payloads.xss_context import (
    Breakout,
    Context,
    Reflection,
    breakouts,
    broke_out,
    find_reflections,
)
from ..responder import is_application
from .base import ActiveCheck, finding_for_input

_REMEDIATION = (
    "Contextually encode all user-controlled output for the context it lands in "
    "(HTML-entity-encode in HTML/attribute contexts, JS-string-escape in scripts, "
    "and allowlist URL schemes for href/src). Prefer a framework auto-escaping "
    "template engine and a strict Content-Security-Policy as defense in depth."
)

#: Benign probe: pure alphanumeric, so nothing about it triggers output encoding and
#: it reflects wherever the app places our input.
def _marker() -> str:
    return "dastx" + uuid.uuid4().hex[:10]


def _snippet(body: str, needle: str, span: int = 40) -> str:
    idx = body.find(needle)
    if idx < 0:
        return ""
    return body[max(0, idx - span) : idx + len(needle) + span]


#: Content types a browser parses as HTML (so a reflection in one can execute).
_HTML_TYPES = ("text/html", "application/xhtml+xml", "image/svg+xml")


def parsed_as_html(tx) -> bool:  # type: ignore[no-untyped-def]
    """Whether the response is parsed as HTML. An unset content-type is allowed, so a
    vulnerable app that simply omits the header is not missed; an explicit non-HTML
    type (text/plain, application/json) is excluded."""
    ctype = ""
    for name, value in tx.response_headers.items():
        if name.lower() == "content-type":
            ctype = value.lower()
            break
    if not ctype:
        return True
    return any(t in ctype for t in _HTML_TYPES)


class ReflectedXssCheck(ActiveCheck):
    check_id = "reflected-xss"
    name = "Reflected Cross-Site Scripting"
    cwe = "CWE-79"
    owasp = "A03:2021 Injection"
    severity = Severity.HIGH
    cvss = REFLECTED_XSS

    def applies_to(self, inp: InjectableInput) -> bool:
        """Reflected XSS accepts query/body, path segments, JSON fields and cookies —
        any value the app may echo into an HTML response. For HEADER inputs it accepts
        only Referer and User-Agent: those are the headers apps commonly reflect
        (analytics pages, "you came from" banners, error pages), whereas the
        forwarding headers are not. The ``run`` method still requires the marker to
        actually reflect into an HTML context before reporting, so a non-reflected
        header simply yields nothing."""
        if inp.location in {
            InputLocation.QUERY,
            InputLocation.BODY,
            InputLocation.PATH,
            InputLocation.JSON_POINTER,
            InputLocation.COOKIE,
        }:
            return True
        return inp.location == InputLocation.HEADER and inp.name.lower() in {
            "referer",
            "user-agent",
        }

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        # 1. Probe with a benign marker and see where — and whether — it reflects.
        marker = _marker()
        probe = await prober.send(mutate(inp, marker, marker=marker))
        if not probe.ok or probe.transaction is None:
            return []
        if not parsed_as_html(probe.transaction) or not is_application(probe.transaction):
            # Reflected XSS needs the reflection to be parsed as HTML. A value echoed
            # into text/plain or application/json is not executable in a browser, and
            # flagging it is a false positive — a real one the detection benchmark
            # caught. An unset content-type is treated as possibly-HTML so a
            # misconfigured-but-vulnerable app is not missed.
            return []
        reflections = find_reflections(probe.transaction.text, marker)
        if not reflections:
            return []  # not reflected at all → not reflected XSS

        # 2. Try to break out of each distinct context the marker landed in. The first
        #    context that yields a confirmed, reproduced break-out is reported.
        for reflection in reflections:
            finding = await self._break_out_of(inp, prober, reflection)
            if finding is not None:
                return [finding]
        return []

    async def _break_out_of(
        self, inp: InjectableInput, prober: Prober, reflection: Reflection
    ) -> Finding | None:
        # Detection: send the primary break-out with its own token; require its escape
        # to survive unencoded.
        primary = breakouts(reflection, _marker())[0]
        detected = await self._send_and_check(inp, prober, primary, reflection.context)
        if detected is None:
            return None

        # Verification: a second, structurally different break-out with a fresh token
        # must also survive — the false-positive control.
        verify_options = breakouts(reflection, _marker())
        verifier = verify_options[1] if len(verify_options) > 1 else verify_options[0]
        confirmed = await self._send_and_check(inp, prober, verifier, reflection.context)
        if confirmed is None:
            return None

        label = _label(reflection.context)
        return finding_for_input(
            self,
            inp,
            title=f"Reflected XSS — input reflected unencoded in {label}",
            confidence=0.9,
            evidence={
                "context": str(reflection.context),
                "attribute": reflection.attr_name,
                "detection_payload": primary.payload,
                "detection_reflection": _snippet(detected.text, primary.proof),
                "verification_payload": verifier.payload,
                # The exact substring a replay must show verbatim (see verify.py).
                "verification_proof": verifier.proof,
                "verification_reflection": _snippet(confirmed.text, verifier.proof),
                "note": (
                    f"Two independent break-outs of the {label} context survived "
                    "unencoded; browser execution not confirmed (see the DOM-XSS check)."
                ),
            },
            remediation=_REMEDIATION,
            # The verification response carries the second break-out's escape verbatim.
            transaction=confirmed,
        )

    async def _send_and_check(
        self, inp: InjectableInput, prober: Prober, breakout: Breakout, context: Context
    ) -> HttpTransaction | None:
        """Send a break-out; return the proving transaction if its escape survived in
        ``context``, in a response a browser parses as HTML, from the application.

        The break-out's response is held to the same bar as the marker's. A value the
        page encodes safely can still come back raw in a validator's JSON 400 (not
        HTML, so not executable), in a WAF's block page quoting the request, or raw in
        some other spot on the page than the context the break-out was built for."""
        result = await prober.send(mutate(inp, breakout.payload, marker=breakout.payload))
        tx = result.transaction
        if not result.ok or tx is None or not is_application(tx) or not parsed_as_html(tx):
            return None
        if broke_out(breakout, tx.text, context):
            return tx
        return None


def _label(context: Context) -> str:
    return {
        "html_text": "HTML text",
        "attr_double_quoted": "a double-quoted attribute",
        "attr_single_quoted": "a single-quoted attribute",
        "attr_unquoted": "an unquoted attribute",
        "url_attr": "a URL attribute (javascript: scheme)",
        "js_string_double": "a JavaScript double-quoted string",
        "js_string_single": "a JavaScript single-quoted string",
        "js_template": "a JavaScript template literal",
        "js_block": "an inline script block",
        "css": "a stylesheet block",
        "html_comment": "an HTML comment",
    }.get(str(context), str(context))
