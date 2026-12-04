"""Passive check: weaknesses *inside* a present Content-Security-Policy.

The security-headers check flags a *missing* CSP. This one parses a CSP that is
present and reports what the browser will actually allow, applying CSP Level 3's rules
rather than reading directive strings:

* **Which directive governs.** Scripts are governed by ``script-src``, falling back to
  ``default-src`` only when it is absent; styles likewise with ``style-src``.
  ``base-uri`` and ``frame-ancestors`` have no fallback.
* **What a browser ignores.** ``'unsafe-inline'`` is ignored in a directive that also
  carries a nonce or a hash (and, for scripts, ``'strict-dynamic'``). Under
  ``'strict-dynamic'`` host and scheme sources (``https:``) are ignored as well. This is
  the backward-compatible "strict CSP" Google recommends: it lists the weak sources for
  old browsers, and current browsers do not use them.
* **Several policies.** A response can carry more than one policy (httpx joins them with
  ", "). A resource must pass *every* policy, so a weakness one policy shows is real
  only if no other policy blocks it.

Deterministic (header parsing), so no verification pass is needed.
"""

from __future__ import annotations

import re

from scanner.transport import HttpTransaction

from ..cvss import WEAK_HARDENING
from ..engine import Finding, Severity
from .base import PassiveCheck

#: Sources that let a script load from anywhere. ``data:`` included: a ``data:`` script
#: is attacker-written code.
_ARBITRARY_SCRIPT = {"*", "http:", "https:", "data:", "http://*", "https://*"}
#: For styles, ``data:`` does not open loading to other origins.
_ARBITRARY_STYLE = {"*", "http:", "https:", "http://*", "https://*"}
#: For base-uri / frame-ancestors.
_ARBITRARY_ANY = {"*", "http:", "https:", "data:", "http://*", "https://*"}
_NONCE_OR_HASH = re.compile(r"^'(?:nonce-|sha256-|sha384-|sha512-)")
_REMEDIATION = (
    "Tighten the Content-Security-Policy: use nonces or hashes (with 'strict-dynamic') "
    "instead of 'unsafe-inline' / 'unsafe-eval' and wildcard sources, and set explicit "
    "base-uri and frame-ancestors directives."
)

Policy = dict[str, list[str]]


def _parse_csp(value: str) -> Policy:
    directives: Policy = {}
    for part in value.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        # The first occurrence of a directive wins; later duplicates are ignored.
        directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def policies(raw: str) -> list[Policy]:
    """Each policy in a (possibly merged) Content-Security-Policy value. Source
    expressions never contain a comma, so a comma always separates policies."""
    return [p for p in (_parse_csp(part) for part in raw.split(",")) if p]


def _governing(policy: Policy, resource: str) -> tuple[str, list[str]] | None:
    """The directive that governs ``resource`` ("script" / "style") in ``policy``, or
    None when the policy does not restrict it at all."""
    for name in (f"{resource}-src", "default-src"):
        if name in policy:
            return name, policy[name]
    return None


def _allows_inline(sources: list[str], resource: str) -> bool:
    if "'unsafe-inline'" not in sources:
        return False
    if any(_NONCE_OR_HASH.match(s) for s in sources):
        return False  # ignored by every browser that supports nonces/hashes
    return not (resource == "script" and "'strict-dynamic'" in sources)


def _arbitrary_sources(sources: list[str], resource: str) -> list[str]:
    if resource == "script" and "'strict-dynamic'" in sources:
        return []  # host and scheme sources are ignored under 'strict-dynamic'
    allowed = _ARBITRARY_SCRIPT if resource == "script" else _ARBITRARY_STYLE
    return [s for s in sources if s in allowed]


class CspAnalysisCheck(PassiveCheck):
    check_id = "csp-weak-directive"
    name = "Weak Content Security Policy directive"
    cwe = "CWE-693"
    also_cwes = ("CWE-1021",)
    also_emits = (
        "csp-arbitrary-source",
        "csp-base-uri",
        "csp-frame-ancestors",
        "csp-unsafe-eval",
        "csp-unsafe-inline",
    )
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = WEAK_HARDENING

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        raw = tx.response_headers.get("content-security-policy", "")
        if not raw.strip():
            return []  # a missing CSP is the security-headers check's job
        pols = policies(raw)
        if not pols:
            return []
        findings: list[Finding] = []

        def emit(check_id: str, title: str, cwe: str, evidence: dict) -> None:
            findings.append(
                Finding(
                    check_id=check_id,
                    title=title,
                    severity=Severity.LOW,
                    confidence=0.9,
                    cwe=cwe,
                    target_url=tx.url,
                    location="header",
                    method=tx.method,
                    owasp=self.owasp,
                    evidence={"policy": raw, **evidence},
                    remediation=_REMEDIATION,
                    verified=True,  # read straight off the policy header
                )
            )

        def weakness(resource: str, holds) -> tuple[str, list[str]] | None:  # type: ignore[no-untyped-def]
            """The (directive, sources) of a policy showing a weakness for
            ``resource``, provided no other policy that governs it blocks it."""
            shown = None
            for p in pols:
                gov = _governing(p, resource)
                if gov is None:
                    continue  # this policy does not restrict the resource
                if not holds(gov[1]):
                    return None  # this policy blocks it, whatever the others allow
                shown = shown or gov
            return shown

        for resource, noun in (("script", "scripts"), ("style", "styles")):
            hit = weakness(resource, lambda s, r=resource: _allows_inline(s, r))
            if hit:
                emit("csp-unsafe-inline",
                     f"Content Security Policy allows inline {noun} ('unsafe-inline')",
                     "CWE-693",
                     {"directive": hit[0], "resource": resource, "value": " ".join(hit[1])})
            hit = weakness(resource, lambda s, r=resource: bool(_arbitrary_sources(s, r)))
            if hit:
                emit("csp-arbitrary-source",
                     f"Content Security Policy lets {noun} load from any origin",
                     "CWE-693",
                     {"directive": hit[0], "resource": resource, "value": " ".join(hit[1]),
                      "arbitrary_sources": _arbitrary_sources(hit[1], resource)})

        hit = weakness("script", lambda s: "'unsafe-eval'" in s)
        if hit:
            emit("csp-unsafe-eval",
                 "Content Security Policy allows eval() ('unsafe-eval')",
                 "CWE-693",
                 {"directive": hit[0], "resource": "script", "value": " ".join(hit[1])})

        # base-uri has no fallback: unset, an injected <base> retargets every relative
        # script URL. That matters only where scripts are trusted by nonce or
        # 'strict-dynamic': the nonce'd <script src="app.js"> then loads from the
        # attacker's origin and runs. Under an allowlist ('self') the retargeted load
        # is blocked anyway, so a missing base-uri there is not reported.
        bases = [p["base-uri"] for p in pols if "base-uri" in p]
        nonce_trust = any(
            any(s.startswith("'nonce-") or s == "'strict-dynamic'" for s in gov[1])
            for gov in (_governing(p, "script") for p in pols) if gov is not None
        )
        if not bases:
            if nonce_trust:
                emit("csp-base-uri",
                     "Content Security Policy does not restrict base-uri",
                     "CWE-693", {"directive": "base-uri", "issue": "missing", "value": ""})
        elif all(any(s in _ARBITRARY_ANY for s in b) for b in bases):
            emit("csp-base-uri",
                 "Arbitrary values allowed for the base-uri directive in the "
                 "Content Security Policy",
                 "CWE-693",
                 {"directive": "base-uri", "issue": "arbitrary", "value": " ".join(bases[0])})

        # frame-ancestors has no fallback; a missing one is security-headers' framing
        # item. Only a wildcard that no other policy narrows is reported here.
        frames = [p["frame-ancestors"] for p in pols if "frame-ancestors" in p]
        if frames and all(any(s in _ARBITRARY_ANY for s in f) for f in frames):
            emit("csp-frame-ancestors",
                 "Frame-ancestors directive of the Content Security Policy allows "
                 "arbitrary values",
                 "CWE-1021",
                 {"directive": "frame-ancestors", "value": " ".join(frames[0])})

        return findings
