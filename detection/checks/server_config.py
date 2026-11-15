"""Site check: server-configuration recon findings that live off the host root.

One :class:`SiteCheck` covering five checklist items that share the same shape —
fetch a well-known path (or send a specific method) once per host and judge the
response:

  * **robots.txt (CWE-200)** — enumerates ``Disallow:`` entries, which routinely
    leak admin/backup/internal paths the operator wanted hidden from crawlers.
  * **Cross-domain policy files (CWE-942)** — ``crossdomain.xml`` /
    ``clientaccesspolicy.xml`` with a wildcard grant let any origin's Flash/Silverlight
    read authenticated responses.
  * **Directory listing (CWE-548)** — an autoindex page exposes the file inventory of
    a directory.
  * **TRACE / TRACK enabled (CWE-16)** — debug methods that echo the request; a lever
    for Cross-Site Tracing and header reflection.
  * **security.txt missing (CWE-200, INFO)** — no ``/.well-known/security.txt`` means
    no documented channel for vulnerability disclosure. Best-practice, reported as INFO.

Every probe is read-only and host-root scoped, so this stays high-precision and
cheap. Findings are built directly (each carries its own CVSS metrics) because the
five shapes score differently.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from scanner.transport import Prober, ProbeRequest

from ..cvss import INFO_DISCLOSURE, MINOR_EXPOSURE, NO_IMPACT, WEAK_HARDENING
from ..engine import Finding, Severity
from ..responder import is_application
from .base import SiteCheck

# Directory-listing signatures — Apache autoindex, nginx, Python http.server, IIS.
_DIRLIST_SIG = re.compile(
    r"<title>Index of /|<h1>Index of /|Directory listing for |"
    r"\[To Parent Directory\]",
    re.IGNORECASE,
)
# Wildcard cross-domain grants.
_CROSSDOMAIN_WILDCARD = re.compile(
    r"""allow-access-from\s+domain\s*=\s*["']\*["']|<allow-from-any>""", re.IGNORECASE
)
_CLIENTACCESS_WILDCARD = re.compile(
    r"""<domain\s+uri\s*=\s*["']\*["']|<allow-from[^>]*>\s*<domain\s+uri=["']\*""",
    re.IGNORECASE | re.DOTALL,
)
_DISALLOW = re.compile(r"(?im)^\s*Disallow:\s*(\S+)")

# A handful of paths worth checking for an exposed directory index. The crawler's
# discovered directories would be a richer source, but this fixed set catches the
# common cases without needing the endpoint list.
_DIRLIST_PATHS = ("", "uploads/", "files/", "images/", "assets/", "backup/", "static/")


class ServerConfigCheck(SiteCheck):
    check_id = "server-config"
    name = "Server configuration recon"
    cwe = "CWE-16"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.LOW
    cvss = MINOR_EXPOSURE

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        parts = urlsplit(base_url)
        root = f"{parts.scheme}://{parts.netloc}/"
        findings: list[Finding] = []
        findings += await self._robots(root, prober)
        findings += await self._cross_domain(root, prober)
        findings += await self._dir_listing(root, prober)
        findings += await self._trace(root, prober)
        findings += await self._security_txt(root, prober)
        return findings

    async def _robots(self, root: str, prober: Prober) -> list[Finding]:
        url = urljoin(root, "robots.txt")
        res = await prober.send(ProbeRequest("GET", url))
        if not res.ok or res.transaction is None:
            return []
        tx = res.transaction
        if tx.status_code != 200 or "text/html" in tx.response_headers.get("content-type", ""):
            return []  # a soft-404 HTML page is not a robots file
        disallowed = _DISALLOW.findall(tx.text or "")
        if not disallowed:
            return []
        return [
            Finding(
                check_id="robots-disclosure",
                title="robots.txt discloses paths",
                severity=Severity.INFO,
                confidence=0.95,
                cwe="CWE-200",
                cvss=INFO_DISCLOSURE,
                target_url=url,
                location="path",
                method="GET",
                owasp=self.owasp,
                evidence={
                    "disallowed": disallowed[:40],
                    "count": len(disallowed),
                    "note": "Disallow entries name paths the operator wanted hidden; "
                    "review them as attack surface, not as protection.",
                },
                remediation=(
                    "robots.txt is not an access control. Do not list sensitive paths "
                    "in it; protect them with authentication/authorization instead."
                ),
                transaction=tx,
                verified=True,
            )
        ]

    async def _cross_domain(self, root: str, prober: Prober) -> list[Finding]:
        findings: list[Finding] = []
        for path, sig, label in (
            ("crossdomain.xml", _CROSSDOMAIN_WILDCARD, "Flash cross-domain policy"),
            ("clientaccesspolicy.xml", _CLIENTACCESS_WILDCARD, "Silverlight client-access policy"),
        ):
            url = urljoin(root, path)
            res = await prober.send(ProbeRequest("GET", url))
            if not res.ok or res.transaction is None:
                continue
            tx = res.transaction
            if tx.status_code != 200 or not tx.text or not sig.search(tx.text):
                continue
            findings.append(
                Finding(
                    check_id="permissive-cross-domain-policy",
                    title=f"Wildcard {label}",
                    # Only Flash and Silverlight honour these files, and no current
                    # browser runs either; flash-content-present rates the plugin the
                    # same way. A MEDIUM "any origin can read your responses" claimed
                    # an exposure that needs a plugin nobody's browser has.
                    severity=Severity.INFO,
                    confidence=0.9,
                    cwe="CWE-942",
                    cvss=NO_IMPACT,
                    target_url=url,
                    location="path",
                    method="GET",
                    owasp="A05:2021 Security Misconfiguration",
                    evidence={
                        "path": path,
                        "snippet": tx.text[:200],
                        "note": "A wildcard grant would let any origin read responses "
                        "through the Flash or Silverlight plugin. Neither runs in a "
                        "current browser, so this matters only to a legacy plugin client "
                        "still in use.",
                    },
                    remediation=(
                        "Restrict the policy to specific trusted domains, or remove the "
                        "file entirely if no Flash/Silverlight client needs it."
                    ),
                    transaction=tx,
                    verified=True,
                )
            )
        return findings

    async def _dir_listing(self, root: str, prober: Prober) -> list[Finding]:
        findings: list[Finding] = []
        seen_dirs: set[str] = set()
        for rel in _DIRLIST_PATHS:
            url = urljoin(root, rel)
            res = await prober.send(ProbeRequest("GET", url))
            if not res.ok or res.transaction is None:
                continue
            tx = res.transaction
            if tx.status_code != 200 or not tx.text or not _DIRLIST_SIG.search(tx.text):
                continue
            if url in seen_dirs:
                continue
            seen_dirs.add(url)
            findings.append(
                Finding(
                    check_id="directory-listing",
                    title="Directory listing enabled",
                    severity=Severity.LOW,
                    confidence=0.9,
                    cwe="CWE-548",
                    cvss=MINOR_EXPOSURE,
                    target_url=url,
                    location="path",
                    method="GET",
                    owasp=self.owasp,
                    evidence={
                        "path": rel or "/",
                        "snippet": tx.text[:200],
                        "note": "The server returns an autoindex, exposing the "
                        "directory's file inventory.",
                    },
                    remediation=(
                        "Disable automatic directory indexing (Apache: 'Options "
                        "-Indexes'; nginx: 'autoindex off') and serve an explicit index "
                        "file or a 403/404."
                    ),
                    transaction=tx,
                    verified=True,
                )
            )
        return findings

    async def _trace(self, root: str, prober: Prober) -> list[Finding]:
        findings: list[Finding] = []
        for method in ("TRACE", "TRACK"):
            res = await prober.send(ProbeRequest(method, root, headers={"X-Dast-Trace": "probe"}))
            if not res.ok or res.transaction is None:
                continue
            tx = res.transaction
            # Enabled = 200 and the server echoed the request back (TRACE semantics).
            echoed = "x-dast-trace" in (tx.text or "").lower() or method in (tx.text or "")[:64]
            if tx.status_code == 200 and echoed:
                findings.append(
                    Finding(
                        check_id="http-trace-enabled",
                        title=f"HTTP {method} method enabled",
                        severity=Severity.LOW,
                        confidence=0.9,
                        cwe="CWE-16",
                        cvss=WEAK_HARDENING,
                        target_url=root,
                        location="transport",
                        method=method,
                        owasp=self.owasp,
                        evidence={
                            "method": method,
                            "status": tx.status_code,
                            "note": "The server echoes the request (Cross-Site Tracing "
                            "lever); debug methods should be disabled in production.",
                        },
                        remediation=(
                            f"Disable the {method} method at the web server / proxy "
                            "(Apache: 'TraceEnable off'; deny TRACE/TRACK at the WAF)."
                        ),
                        transaction=tx,
                        verified=True,
                    )
                )
        return findings

    async def _security_txt(self, root: str, prober: Prober) -> list[Finding]:
        # RFC 9116 puts the file at /.well-known/security.txt; the bare /security.txt is
        # only a legacy fallback. "Missing" is only safe to assert once the canonical
        # location got a real application response — a throttle/challenge/edge answer
        # there means we never actually checked, so we must not conclude anything.
        canonical_checked = False
        for path in (".well-known/security.txt", "security.txt"):
            res = await prober.send(ProbeRequest("GET", urljoin(root, path)))
            if not res.ok or res.transaction is None:
                continue  # probe errored — no evidence either way
            tx = res.transaction
            if not is_application(tx):
                continue  # a CDN/WAF/challenge answered — we did not reach the origin
            if path == ".well-known/security.txt":
                canonical_checked = True
            if tx.status_code == 200 and "contact:" in (tx.text or "").lower():
                return []  # a real security.txt is present — nothing to report
        if not canonical_checked:
            return []  # the canonical path never reached the app; don't claim it's missing
        return [
            Finding(
                check_id="security-txt-missing",
                title="security.txt not published",
                severity=Severity.INFO,
                confidence=0.9,
                cwe="CWE-200",
                cvss=INFO_DISCLOSURE,
                target_url=urljoin(root, ".well-known/security.txt"),
                location="path",
                method="GET",
                owasp=self.owasp,
                evidence={
                    "note": "No /.well-known/security.txt was found; there is no "
                    "documented channel for vulnerability disclosure.",
                },
                remediation=(
                    "Publish a security.txt at /.well-known/security.txt with at least a "
                    "Contact field (see RFC 9116) so researchers can report issues."
                ),
                verified=True,  # observed: both well-known locations were probed
            )
        ]
