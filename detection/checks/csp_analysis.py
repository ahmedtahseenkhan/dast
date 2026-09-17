"""Passive check: weaknesses *inside* a present Content-Security-Policy.

The security-headers check flags a *missing* CSP. This one parses a CSP that is
present and flags directives that neuter it: ``unsafe-inline`` / ``unsafe-eval``,
wildcard or scheme-only sources, and permissive ``base-uri`` / ``frame-ancestors``.
Deterministic (header parsing), so no verification pass is needed.
"""

from __future__ import annotations

from scanner.transport import HttpTransaction

from ..cvss import WEAK_HARDENING
from ..engine import Finding, Severity
from .base import PassiveCheck

# Sources that let an attacker load script/style from anywhere.
_ARBITRARY_SOURCES = {"*", "http:", "https:", "data:", "http://*", "https://*"}
_FETCH_DIRECTIVES = ("script-src", "style-src", "default-src")


def _parse_csp(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


class CspAnalysisCheck(PassiveCheck):
    check_id = "csp-weak-directive"
    name = "Weak Content Security Policy directive"
    cwe = "CWE-693"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = WEAK_HARDENING

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        raw = tx.response_headers.get("content-security-policy", "")
        if not raw.strip():
            return []  # a missing CSP is the security-headers check's job
        csp = _parse_csp(raw)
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
                    remediation=(
                        "Tighten the Content-Security-Policy: drop 'unsafe-inline' / "
                        "'unsafe-eval' and wildcard sources, and set explicit "
                        "base-uri and frame-ancestors directives."
                    ),
                    verified=True,  # read straight off the policy header
                )
            )

        # unsafe-inline / unsafe-eval on a script or style directive.
        for directive in ("script-src", "style-src", "default-src"):
            sources = csp.get(directive)
            if sources is None:
                continue
            if "'unsafe-inline'" in sources or "unsafe-inline" in sources:
                emit(
                    "csp-unsafe-inline",
                    "Content Security Policy allows the use of insecure inline resources",
                    "CWE-693",
                    {"directive": directive, "value": " ".join(sources)},
                )
            if "'unsafe-eval'" in sources or "unsafe-eval" in sources:
                emit(
                    "csp-unsafe-eval",
                    "Content Security Policy allows unsafe-eval",
                    "CWE-693",
                    {"directive": directive, "value": " ".join(sources)},
                )

        # Wildcard / scheme-only fetch sources — arbitrary link loading.
        for directive in _FETCH_DIRECTIVES:
            sources = csp.get(directive)
            if sources and any(s in _ARBITRARY_SOURCES for s in sources):
                emit(
                    "csp-arbitrary-source",
                    "One of the Content Security Policy directives allows the use "
                    "of arbitrary links",
                    "CWE-693",
                    {"directive": directive, "value": " ".join(sources)},
                )

        # base-uri present but wildcard lets an attacker rewrite relative URLs.
        base = csp.get("base-uri")
        if base is not None and any(s in _ARBITRARY_SOURCES for s in base):
            emit(
                "csp-base-uri",
                "Arbitrary values allowed for the base-uri directive in the "
                "Content Security Policy",
                "CWE-693",
                {"directive": "base-uri", "value": " ".join(base)},
            )

        # frame-ancestors: wildcard allows clickjacking framing.
        frame = csp.get("frame-ancestors")
        if frame is not None and any(s in _ARBITRARY_SOURCES for s in frame):
            emit(
                "csp-frame-ancestors",
                "Frame-ancestors directive of the Content Security Policy allows arbitrary values",
                "CWE-1021",
                {"directive": "frame-ancestors", "value": " ".join(frame)},
            )

        return findings
