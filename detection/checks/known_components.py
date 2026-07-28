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

from ..cvss import INFO_DISCLOSURE
from ..engine import Finding, Severity
from .base import PassiveCheck

_SEVERITY_BY_NAME = {s.value: s for s in Severity}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Which detected products are read from headers (→ location "header") vs the body.
# Server/infrastructure software announces itself in Server / X-Powered-By; the CVE
# data for these comes from NVD (see detection/intel/update.py).
_HEADER_FINGERPRINTS = (
    ("server", re.compile(r"apache/(\d[\d.]+)", re.I), "Apache httpd"),
    ("server", re.compile(r"openssl/(\d[\d.]+)", re.I), "OpenSSL"),
    ("server", re.compile(r"nginx/(\d[\d.]+)", re.I), "nginx"),
    ("server", re.compile(r"(?:apache-)?coyote/.*?tomcat/(\d[\d.]+)", re.I), "Apache Tomcat"),
    ("server", re.compile(r"tomcat/?(\d[\d.]+)", re.I), "Apache Tomcat"),
    ("server", re.compile(r"microsoft-iis/(\d[\d.]+)", re.I), "IIS"),
    ("x-powered-by", re.compile(r"php/(\d[\d.]+)", re.I), "PHP"),
    ("x-powered-by", re.compile(r"express/?(\d[\d.]+)", re.I), "Express"),
    ("x-powered-by", re.compile(r"next\.js/?(\d[\d.]+)", re.I), "Next.js"),
    ("x-powered-by", re.compile(r"servlet/(\d[\d.]+)", re.I), "Apache Tomcat"),
    ("x-generator", re.compile(r"drupal\s*(\d[\d.]+)", re.I), "Drupal"),
)

# Front-end libraries, fingerprinted from <script src> filenames. CVE data for these
# comes from OSV.dev (npm ecosystem).
_SCRIPT_FINGERPRINTS = (
    (re.compile(r"jquery-ui[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "jQuery UI"),
    (re.compile(r"jquery[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "jQuery"),
    (re.compile(r"bootstrap[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "Bootstrap"),
    (re.compile(r"angular[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "AngularJS"),
    (re.compile(r"lodash[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "lodash"),
    (re.compile(r"underscore[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "Underscore"),
    (re.compile(r"moment[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "Moment.js"),
    (re.compile(r"axios[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "Axios"),
    (re.compile(r"handlebars[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "Handlebars"),
    (re.compile(r"purify[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "DOMPurify"),
    (re.compile(r"\breact-dom[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "React DOM"),
    (re.compile(r"\breact[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "React"),
    (re.compile(r"\bvue[.-](\d[\d.]+)(?:\.min)?\.js", re.I), "Vue"),
    # CDN-style paths: /jquery/3.4.1/jquery.min.js, /npm/bootstrap@4.1.0/…
    (re.compile(r"/jquery/(\d[\d.]+)/", re.I), "jQuery"),
    (re.compile(r"/bootstrap@?/?(\d[\d.]+)[/.]", re.I), "Bootstrap"),
    (re.compile(r"/angularjs?/(\d[\d.]+)/", re.I), "AngularJS"),
    (re.compile(r"/lodash@?/?(\d[\d.]+)[/.]", re.I), "lodash"),
)

# CMS/app versions exposed in a <meta name="generator"> tag.
_GENERATOR_FINGERPRINTS = (
    (re.compile(r"wordpress\s*(\d[\d.]+)", re.I), "WordPress"),
    (re.compile(r"drupal\s*(\d[\d.]+)", re.I), "Drupal"),
    (re.compile(r"joomla!?\s*(\d[\d.]+)", re.I), "Joomla"),
)
_GENERATOR_META = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", re.I
)
_HEADER_PRODUCTS = {p for _, _, p in _HEADER_FINGERPRINTS}


class KnownComponentsCheck(PassiveCheck):
    check_id = "known-vulnerable-component"
    name = "Known-vulnerable component"
    cwe = "CWE-1035"
    owasp = "A06:2021 Vulnerable and Outdated Components"
    cvss = INFO_DISCLOSURE

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        detected: list[tuple[str, str]] = []
        for header, pat, product in _HEADER_FINGERPRINTS:
            m = pat.search(tx.response_headers.get(header, ""))
            if m:
                detected.append((product, m.group(1)))
        body = tx.text or ""
        for pat, product in _SCRIPT_FINGERPRINTS:
            for m in pat.finditer(body):
                detected.append((product, m.group(1)))
        for meta in _GENERATOR_META.finditer(body):
            content = meta.group(1)
            for pat, product in _GENERATOR_FINGERPRINTS:
                m = pat.search(content)
                if m:
                    detected.append((product, m.group(1)))

        feed = default_feed()
        findings: list[Finding] = []
        # One finding per outdated *component*, not per CVE. A single old Apache can
        # match 60+ CVEs; emitting one finding each buries the report in near-identical
        # cards. The CVE list travels in the evidence, so nothing is lost.
        for product, version in dict.fromkeys(detected):
            matches = feed.matches(product, parse_version(version))
            if matches:
                findings.append(self._finding(tx, product, version, matches, feed.version))
        return findings

    def _finding(self, tx, product, version, matches, feed_version) -> Finding:  # type: ignore[no-untyped-def]
        # Severity of the component = its worst known CVE.
        worst = min(matches, key=lambda r: _SEVERITY_RANK.get(r.severity, 9))
        severity = _SEVERITY_BY_NAME.get(worst.severity, Severity.MEDIUM)
        ranked = sorted(matches, key=lambda r: (_SEVERITY_RANK.get(r.severity, 9), r.cve))
        worst_ids = [r.cve for r in ranked if r.severity in ("critical", "high")]
        return Finding(
            check_id=self.check_id,
            title=f"Known-vulnerable component: {product} {version}",
            severity=severity,
            confidence=0.8,
            cwe=self.cwe,
            target_url=tx.url,
            location="header" if product in _HEADER_PRODUCTS else "body",
            method=tx.method,
            owasp=self.owasp,
            evidence={
                "product": product,
                "version": version,
                "cve_count": len(matches),
                "highest_severity": worst.severity,
                # Full list for triage; the detail table shows the worst first.
                "cves": [
                    {"cve": r.cve, "severity": r.severity, "summary": r.summary}
                    for r in ranked[:25]
                ],
                "critical_and_high": worst_ids[:20],
                "references": list(ranked[0].references)[:4],
                "feed_version": feed_version,
            },
            remediation=(
                f"Upgrade {product} from {version} to a current supported release. "
                f"{len(matches)} known CVE(s) affect this version"
                + (f", including {', '.join(worst_ids[:3])}." if worst_ids else ".")
            ),
        )
