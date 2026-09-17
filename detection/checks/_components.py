"""Shared component-version → CVE correlation for the passive checks.

Two checks read a product and version out of a response and ask the intelligence
feed what is known against it: :class:`~detection.checks.known_components.
KnownComponentsCheck` (headers, script filenames, generator tags) and the
server-banner check in :mod:`detection.checks.info_disclosure` (``Server`` /
``X-Powered-By`` / ``X-AspNet-Version``). Both must agree on how a version is
fingerprinted, how the worst CVE sets the band, and what the evidence looks like,
so that logic lives here once.
"""

from __future__ import annotations

import re
from typing import Any

from detection.intel import CveRecord, default_feed, parse_version

from ..cvss import (
    FULL_COMPROMISE,
    INFO_DISCLOSURE,
    REMOTE_FILE_READ,
    WEAK_HARDENING,
    CvssMetrics,
)
from ..engine import Severity
from ..references import cve_url

_SEVERITY_BY_NAME = {s.value: s for s in Severity}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

#: Server/infrastructure software announces itself in a response header. The CVE
#: data for these products comes from NVD (see ``detection/intel/update.py``).
#: ``(header, pattern-with-version-group, feed product name)``.
HEADER_FINGERPRINTS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("server", re.compile(r"apache/(\d[\d.]+)", re.I), "Apache httpd"),
    ("server", re.compile(r"openssl/(\d[\d.]+[a-z]?)", re.I), "OpenSSL"),
    ("server", re.compile(r"nginx/(\d[\d.]+)", re.I), "nginx"),
    ("server", re.compile(r"(?:apache-)?coyote/.*?tomcat/(\d[\d.]+)", re.I), "Apache Tomcat"),
    ("server", re.compile(r"tomcat/?(\d[\d.]+)", re.I), "Apache Tomcat"),
    ("server", re.compile(r"microsoft-iis/(\d[\d.]+)", re.I), "IIS"),
    ("x-powered-by", re.compile(r"php/(\d[\d.]+)", re.I), "PHP"),
    ("x-powered-by", re.compile(r"express/?(\d[\d.]+)", re.I), "Express"),
    ("x-powered-by", re.compile(r"next\.js/?(\d[\d.]+)", re.I), "Next.js"),
    ("x-powered-by", re.compile(r"servlet/(\d[\d.]+)", re.I), "Apache Tomcat"),
    ("x-powered-by", re.compile(r"asp\.net", re.I), "ASP.NET"),
    ("x-aspnet-version", re.compile(r"(\d[\d.]+)"), "ASP.NET"),
    ("x-aspnetmvc-version", re.compile(r"(\d[\d.]+)"), "ASP.NET MVC"),
    ("x-generator", re.compile(r"drupal\s*(\d[\d.]+)", re.I), "Drupal"),
)

#: Products that are fingerprinted from headers (→ finding location "header").
HEADER_PRODUCTS = frozenset(p for _, _, p in HEADER_FINGERPRINTS)

#: How many CVE detail rows to carry in the evidence.
_MAX_DETAILS = 25
_MAX_REFERENCES = 8


def header_components(headers: dict[str, str]) -> list[tuple[str, str]]:
    """``(product, version)`` pairs a response's headers disclose, in header order,
    de-duplicated. A pattern without a version group (a bare ``ASP.NET`` banner)
    yields nothing — there is no version to correlate."""
    lowered = {k.lower(): v for k, v in headers.items()}
    found: list[tuple[str, str]] = []
    for header, pat, product in HEADER_FINGERPRINTS:
        m = pat.search(lowered.get(header, ""))
        if m and m.groups() and m.group(1):
            found.append((product, m.group(1)))
    return list(dict.fromkeys(found))


def _ranked(matches: list[CveRecord]) -> list[CveRecord]:
    return sorted(matches, key=lambda r: (_SEVERITY_RANK.get(r.severity, 9), r.cve))


def cve_matches(product: str, version: str) -> list[CveRecord]:
    """Feed records affecting ``product`` at ``version``, worst first."""
    return _ranked(default_feed().matches(product, parse_version(version)))


def worst_severity(matches: list[CveRecord]) -> Severity:
    """The band of the worst CVE in ``matches`` (Medium when the feed's label is
    unknown). Callers guarantee ``matches`` is non-empty."""
    worst = min(matches, key=lambda r: _SEVERITY_RANK.get(r.severity, 9))
    return _SEVERITY_BY_NAME.get(worst.severity, Severity.MEDIUM)


def cvss_for_band(severity: Severity) -> CvssMetrics:
    """A representative CVSS preset for a CVE band, so a finding raised to that band
    does not ship with a vector that contradicts it. The feed carries a severity
    label per CVE, not a vector, so the preset stands in for the class of impact
    typical at that band; the CVE ids in the evidence lead to the exact scores."""
    return {
        Severity.CRITICAL: FULL_COMPROMISE,
        Severity.HIGH: REMOTE_FILE_READ,
        Severity.MEDIUM: INFO_DISCLOSURE,
        Severity.LOW: WEAK_HARDENING,
    }.get(severity, INFO_DISCLOSURE)


def cve_evidence(matches: list[CveRecord]) -> dict[str, Any]:
    """The evidence block both checks attach when a version matches the feed.

    ``cves`` is the flat id list (worst first) reports and
    :attr:`Finding.references` read; ``cve_details`` carries severity and summary
    per id for the triage table; ``references`` are NVD links for the worst ids
    plus whatever the feed record itself cites.
    """
    ranked = _ranked(matches)
    ids = [r.cve for r in ranked]
    worst = ranked[0]
    references: list[str] = [cve_url(c) for c in ids[:_MAX_REFERENCES]]
    references.extend(list(worst.references)[:4])
    return {
        "cves": ids,
        "cve_count": len(ids),
        "highest_severity": worst.severity,
        "cve_details": [
            {"cve": r.cve, "severity": r.severity, "summary": r.summary}
            for r in ranked[:_MAX_DETAILS]
        ],
        "critical_and_high": [r.cve for r in ranked if r.severity in ("critical", "high")][:20],
        "references": list(dict.fromkeys(references)),
        "feed_version": default_feed().version,
    }


#: What would move a version-inferred CVE finding from inferred to verified.
CVE_VERIFICATION_NOTE = (
    "Inferred from the disclosed version string, not proven exploitable: confirm the "
    "running build is not a distribution backport that patched these CVEs, or replay "
    "a CVE-specific probe against the endpoint."
)
