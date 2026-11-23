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

from ..cvss import MINOR_EXPOSURE
from ..engine import Finding, Severity
from ._components import (
    CVE_VERIFICATION_NOTE,
    HEADER_PRODUCTS,
    cve_evidence,
    cvss_for_band,
    distribution,
    distribution_advice,
    header_components,
    worst_severity,
)
from .base import PassiveCheck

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


class KnownComponentsCheck(PassiveCheck):
    check_id = "known-vulnerable-component"
    name = "Known-vulnerable component"
    cwe = "CWE-1035"
    owasp = "A06:2021 Vulnerable and Outdated Components"
    cvss = MINOR_EXPOSURE

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        detected: list[tuple[str, str]] = list(header_components(tx.response_headers))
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
        distro = distribution(tx.response_headers)
        for product, version in dict.fromkeys(detected):
            matches = feed.matches(product, parse_version(version))
            if matches:
                findings.append(self._finding(
                    tx, product, version, matches, feed.version,
                    distro if product in HEADER_PRODUCTS else None))
        return findings

    def _finding(self, tx, product, version, matches, feed_version, distro=None) -> Finding:  # type: ignore[no-untyped-def]
        # Severity of the component = its worst known CVE, with a band-matched CVSS
        # preset so the vector cannot contradict the band (see _components).
        severity = worst_severity(matches)
        evidence = cve_evidence(matches)
        worst_ids = evidence["critical_and_high"]
        remediation = (
            f"Upgrade {product} from {version} to a current supported release. "
            f"{len(matches)} known CVE(s) affect this version"
            + (f", including {', '.join(worst_ids[:3])}." if worst_ids else ".")
        )
        extra: dict = {"verification": CVE_VERIFICATION_NOTE}
        title = f"Known-vulnerable component: {product} {version}"
        if distro is not None:
            # A distribution build: the version is not the patch level, so the CVE list
            # says what to check, not what is exploitable. Rated Low: an
            # "Apache/2.4.58 (Ubuntu)" banner was the Critical headline of a report
            # whose owner then found all 48 CVEs fixed by Ubuntu backports. The
            # advisories' own severity stays in the evidence.
            advice = distribution_advice(product, version, distro)
            remediation = advice.pop("remediation")
            extra = {**advice, "upstream_worst_severity": str(severity)}
            title = (f"Patch level unconfirmed: {product} {version} ({distro[0]} build) — "
                     f"{len(matches)} upstream CVE(s) to check against installed package")
            severity = Severity.LOW
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=severity,
            cvss=cvss_for_band(severity),
            confidence=0.4 if distro is not None else 0.8,
            cwe=self.cwe,
            target_url=tx.url,
            location="header" if product in HEADER_PRODUCTS else "body",
            method=tx.method,
            owasp=self.owasp,
            evidence={
                "product": product,
                "version": version,
                **evidence,
                "feed_version": feed_version,
                # The version string is observed; that the build is exploitable is
                # inferred from it (distro backports patch without bumping it).
                **extra,
            },
            remediation=remediation,
            verified=False,
        )
