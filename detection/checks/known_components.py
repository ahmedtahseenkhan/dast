"""Passive check: known-vulnerable component versions (CWE-1035 / A06:2021).

Fingerprints server/framework versions from response headers and JS library versions
from ``<script src>`` filenames, then correlates them against the **intelligence feed**
(`detection/intel`) using proper version-range matching. The feed is a loadable,
versioned data file (bundled seed by default; swap it via a scheduled OSV/NVD ingest or
``DAST_INTEL_FEED``), so coverage grows without code changes.
"""

from __future__ import annotations

import re

from detection.intel import default_feed, parse_version
from scanner.transport import HttpTransaction

from ..engine import Finding, Severity
from .base import PassiveCheck

_SEVERITY_BY_NAME = {s.value: s for s in Severity}

# Which detected products are read from headers (→ location "header") vs the body.
_HEADER_FINGERPRINTS = (
    ("server", re.compile(r"apache/(\d[\d.]+)", re.I), "Apache httpd"),
    ("server", re.compile(r"openssl/(\d[\d.]+)", re.I), "OpenSSL"),
    ("server", re.compile(r"nginx/(\d[\d.]+)", re.I), "nginx"),
    ("x-powered-by", re.compile(r"php/(\d[\d.]+)", re.I), "PHP"),
)
_SCRIPT_FINGERPRINTS = (
    (re.compile(r"jquery[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "jQuery"),
    (re.compile(r"bootstrap[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "Bootstrap"),
    (re.compile(r"angular[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "AngularJS"),
    (re.compile(r"lodash[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "lodash"),
)
_HEADER_PRODUCTS = {p for _, _, p in _HEADER_FINGERPRINTS}


class KnownComponentsCheck(PassiveCheck):
    check_id = "known-vulnerable-component"
    name = "Known-vulnerable component"
    cwe = "CWE-1035"
    owasp = "A06:2021 Vulnerable and Outdated Components"

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        detected: list[tuple[str, str]] = []
        for header, pat, product in _HEADER_FINGERPRINTS:
            m = pat.search(tx.response_headers.get(header, ""))
            if m:
                detected.append((product, m.group(1)))
        for pat, product in _SCRIPT_FINGERPRINTS:
            for m in pat.finditer(tx.text or ""):
                detected.append((product, m.group(1)))

        feed = default_feed()
        findings: list[Finding] = []
        flagged: set[tuple[str, str, str]] = set()
        for product, version in detected:
            vt = parse_version(version)
            for rec in feed.matches(product, vt):
                key = (product, version, rec.cve)
                if key in flagged:
                    continue
                flagged.add(key)
                findings.append(self._finding(tx, product, version, rec, feed.version))
        return findings

    def _finding(self, tx, product, version, rec, feed_version) -> Finding:  # type: ignore[no-untyped-def]
        return Finding(
            check_id=self.check_id,
            title=f"Known-vulnerable component: {product} {version} ({rec.cve})",
            severity=_SEVERITY_BY_NAME.get(rec.severity, Severity.MEDIUM),
            confidence=0.8,
            cwe=self.cwe,
            target_url=tx.url,
            location="header" if product in _HEADER_PRODUCTS else "body",
            method=tx.method,
            owasp=self.owasp,
            evidence={
                "product": product,
                "version": version,
                "cve": rec.cve,
                "description": rec.summary,
                "references": list(rec.references),
                "feed_version": feed_version,
            },
            remediation=f"Upgrade {product} to a fixed release. Reference: {rec.cve}.",
        )
