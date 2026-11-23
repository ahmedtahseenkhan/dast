"""Active check: HTTP Parameter Pollution (CWE-235).

Supplying the same parameter twice (``?p=A&p=B``) is parsed differently by different
layers — first-wins, last-wins, or merged — and where a front-end and back-end
disagree, that split enables validation/WAF bypass. Proving it blindly is noisy, so
this reports only two high-signal behaviours, each with two unique markers so
coincidence is ruled out:

  * **Server-side merge** — the response contains ``A,B`` (or ``B,A``): the server
    concatenated the duplicate values (classic ASP.NET / PHP array behaviour). Strong
    evidence, higher confidence.
  * **Both values consumed** — both markers surface separately *and* the response is
    not merely echoing the raw query string. Weaker, reported at lower confidence.

Query inputs only (the classic HPP surface); body/JSON pollution is out of scope here.
"""

from __future__ import annotations

import re
import uuid
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import Prober, ProbeRequest

from ..cvss import WEAK_HARDENING
from ..engine import Finding, Severity
from .base import ActiveCheck, finding_for_input

_REMEDIATION = (
    "Canonicalise duplicate parameters consistently across every tier (edge, app, "
    "back-end): reject or collapse repeated parameters the same way everywhere, and "
    "validate the canonical value. Do not let the WAF and the app disagree on which "
    "occurrence wins."
)


def _marker() -> str:
    return "hpp" + uuid.uuid4().hex[:8]


#: How a page writes the ``&`` of an echoed URL: raw, as an HTML entity, escaped
#: inside a script's JSON string, or percent-encoded.
_AMPERSAND = r"(?:&|&amp;|&#0?38;|\\u0026|\\\\u0026|%26)"


def _echoes_query(text: str, name: str, first: str, second: str) -> bool:
    """Whether the page echoes the polluted query itself, in any of the ways a page
    writes a URL — not two values the application used. Next.js puts the request URL
    in its HTML (``&amp;``) and its RSC payload (``\\u0026``); read only verbatim,
    that echo made every page of analytics.shaheenom.com a "both values consumed"
    finding on its own ``_rsc`` parameter (23 Low)."""
    pair = (re.escape(f"{name}={first}") + _AMPERSAND
            + re.escape(f"{name}={second}"))
    return re.search(pair, text) is not None


def _polluted_url(inp: InjectableInput, first: str, second: str) -> str:
    parts = urlsplit(inp.url)
    pairs = list(parse_qsl(parts.query, keep_blank_values=True))
    pairs += list(inp.siblings.items())
    pairs.append((inp.name, first))
    pairs.append((inp.name, second))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), ""))


class HttpParameterPollutionCheck(ActiveCheck):
    check_id = "http-parameter-pollution"
    name = "HTTP Parameter Pollution"
    cwe = "CWE-235"
    owasp = "A03:2021 Injection"
    severity = Severity.LOW
    cvss = WEAK_HARDENING

    def applies_to(self, inp: InjectableInput) -> bool:
        return inp.location == InputLocation.QUERY

    async def run(self, inp: InjectableInput, prober: Prober) -> list[Finding]:
        a, b = _marker(), _marker()
        res = await prober.send(ProbeRequest("GET", _polluted_url(inp, a, b), marker=a))
        if not res.ok or res.transaction is None:
            return []
        text = res.transaction.text or ""

        merged = f"{a},{b}" in text or f"{b},{a}" in text
        both = a in text and b in text
        # Guard: an app that echoes the raw query string shows both markers without any
        # server-side pollution. If the verbatim duplicate query is present, it is a raw
        # echo, not proof — unless the comma-merge (which a raw echo never produces) is.
        raw_echo = _echoes_query(text, inp.name, a, b)
        if not merged and (not both or raw_echo):
            return []

        confidence = 0.8 if merged else 0.5
        behaviour = "server merged duplicate values (A,B)" if merged else "both values consumed"
        evidence = {
            "behaviour": behaviour,
            "first_marker": a,
            "second_marker": b,
            "merged": merged,
            "note": "Duplicate occurrences of the parameter were not collapsed to a "
            "single canonical value; tiers that disagree on precedence enable bypass.",
        }
        if not merged:
            evidence["verification"] = (
                "Both markers surfaced separately, which a plain echo of each value "
                "could also produce; confirm a front-end/back-end precedence split "
                "(e.g. a WAF sees the first value, the app the second)."
            )
        return [
            finding_for_input(
                self,
                inp,
                title="HTTP Parameter Pollution — duplicate parameter is not canonicalised",
                confidence=confidence,
                evidence=evidence,
                remediation=_REMEDIATION,
                transaction=res.transaction,
                # The comma-merge is a positive server-side signal; "both consumed" is
                # a weaker inference.
                verified=merged,
            )
        ]
