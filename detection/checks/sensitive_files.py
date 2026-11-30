"""Site check: exposure of well-known sensitive files (CWE-538/CWE-200).

Requests a small, curated list of paths that must never be world-readable — VCS
metadata, dotenv files, database dumps, editor/OS droppings. To avoid false
positives from catch-all 200 pages and SPA fallbacks, a hit only counts when the
body matches a **content signature** specific to that file, not merely status 200.
Runs once per host, off the site root.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import CONFIG_FILE_READ, MINOR_EXPOSURE, REMOTE_FILE_READ, CvssMetrics
from ..engine import Finding, Severity
from ..responder import is_application, same_page
from .base import SiteCheck


@dataclass(frozen=True)
class SensitivePath:
    path: str
    title: str
    signature: re.Pattern
    severity: Severity
    #: What makes this file worse than its name suggests. When set, ``severity`` is the
    #: rating for a file that holds this (credentials, keys), and a copy that does not
    #: is rated Low: ``web.config`` was Medium whatever it held, so one that served only
    #: URL-rewrite rules was rated above ``.htaccess`` holding the same (a client
    #: report, 2026-11-30). The rating follows what the file exposes, not its filename.
    secret_signature: re.Pattern | None = None

    def severity_for(self, text: str) -> Severity:
        """This file's rating given what it actually contains."""
        if self.secret_signature is not None and not self.secret_signature.search(text):
            return Severity.LOW
        return self.severity

    @property
    def cvss(self) -> CvssMetrics:
        return self.cvss_for(self.severity)

    @staticmethod
    def cvss_for(severity: Severity) -> CvssMetrics:
        """Metrics for *this* file, not for the check as a whole.

        The list spans key material (total confidentiality loss) and layout hints
        such as ``.htaccess`` (partial). Sharing one class-level preset meant a Low
        finding was published with a 7.5/High vector, which reads as a contradiction
        to anyone who checks the arithmetic — and clients do check.
        """
        return {Severity.HIGH: REMOTE_FILE_READ,
                Severity.LOW: MINOR_EXPOSURE}.get(severity, CONFIG_FILE_READ)


def _sig(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


# Curated + bounded. Signatures are deliberately narrow to stay high-precision.
_PATHS: tuple[SensitivePath, ...] = (
    SensitivePath(".git/config", "Git repository exposed",
                  _sig(r"\[core\]|\[remote "), Severity.HIGH),
    SensitivePath(".git/HEAD", "Git repository exposed",
                  _sig(r"ref:\s*refs/"), Severity.HIGH),
    SensitivePath(".env", "Environment file exposed",
                  _sig(r"(?m)^\s*[A-Z0-9_]+\s*=|APP_KEY|DB_PASSWORD|SECRET"), Severity.HIGH),
    SensitivePath(".svn/entries", "Subversion metadata exposed",
                  _sig(r"svn|dir\n"), Severity.MEDIUM),
    SensitivePath("backup.sql", "Database dump exposed",
                  _sig(r"INSERT INTO|CREATE TABLE|DROP TABLE"), Severity.HIGH),
    SensitivePath("database.sql", "Database dump exposed",
                  _sig(r"INSERT INTO|CREATE TABLE|DROP TABLE"), Severity.HIGH),
    SensitivePath("backup.zip", "Backup archive exposed",
                  _sig(r"^PK\x03\x04"), Severity.MEDIUM),
    SensitivePath("wp-config.php.bak", "WordPress config backup exposed",
                  _sig(r"DB_PASSWORD|DB_NAME|AUTH_KEY"), Severity.HIGH),
    SensitivePath("config.php.bak", "Source/config backup exposed",
                  _sig(r"<\?php|password|db_"), Severity.HIGH),
    SensitivePath("web.config", "IIS configuration exposed",
                  _sig(r"<configuration|<system\.web"), Severity.MEDIUM,
                  secret_signature=_sig(
                      r"connectionString|machineKey|validationKey|decryptionKey"
                      r"|(?:password|pwd|secret|apikey|api[-_]key)\s*=\s*[\"'][^\"']+")),
    SensitivePath(".htaccess", "Apache .htaccess exposed",
                  _sig(r"RewriteEngine|AuthType|Deny from|Require "), Severity.LOW),
    SensitivePath(".DS_Store", "macOS .DS_Store exposed",
                  _sig(r"Bud1|\x00\x00\x00\x01Bud1"), Severity.LOW),
    SensitivePath("phpinfo.php", "phpinfo() page exposed",
                  _sig(r"phpinfo\(\)|PHP Version"), Severity.MEDIUM),
    # Private keys, certificates, and keystores — direct key material or the means to
    # impersonate the service. Signatures are the PEM armour / archive magic so a
    # generic 200 page cannot trip them.
    SensitivePath("server.key", "Private key exposed",
                  _sig(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
                  Severity.HIGH),
    SensitivePath("private.key", "Private key exposed",
                  _sig(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
                  Severity.HIGH),
    SensitivePath("id_rsa", "SSH private key exposed",
                  _sig(r"-----BEGIN (?:RSA |OPENSSH )?PRIVATE KEY-----"), Severity.HIGH),
    SensitivePath("server.pem", "Private key / certificate bundle exposed",
                  _sig(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), Severity.HIGH),
    SensitivePath("keystore.jks", "Java keystore exposed",
                  _sig(r"^\xfe\xed\xfe\xed|\xce\xce\xce\xce"), Severity.HIGH),
    SensitivePath("keystore.p12", "PKCS#12 keystore exposed",
                  _sig(r"^\x30\x82"), Severity.HIGH),
    SensitivePath("certificate.pfx", "PKCS#12 keystore exposed",
                  _sig(r"^\x30\x82"), Severity.HIGH),
    # Additional archive/backup shapes beyond backup.zip above.
    SensitivePath("backup.tar.gz", "Backup archive exposed",
                  _sig(r"^\x1f\x8b"), Severity.MEDIUM),
    SensitivePath("backup.tar", "Backup archive exposed",
                  _sig(r"ustar"), Severity.MEDIUM),
    SensitivePath("www.zip", "Source archive exposed",
                  _sig(r"^PK\x03\x04"), Severity.MEDIUM),
    SensitivePath("server-status", "Apache server-status exposed",
                  _sig(r"Apache Server Status"), Severity.MEDIUM),
    # Prometheus metrics left public: process, runtime and request counters, often
    # with route names and internal labels (OWASP Juice Shop, recall suite 2026-11-28).
    # The signature is the exposition format's own comment lines, so a page that is
    # merely called "metrics" does not match.
    SensitivePath("metrics", "Prometheus metrics endpoint exposed",
                  re.compile(r"(?m)^# (?:HELP|TYPE) [a-zA-Z_:][a-zA-Z0-9_:]* "),
                  Severity.LOW),
)

_REMEDIATION = (
    "Remove the file from the web root or block it at the server/CDN. Never deploy "
    "VCS metadata (.git/.svn), environment files, backups, or database dumps to a "
    "web-accessible location."
)


class SensitiveFilesCheck(SiteCheck):
    check_id = "sensitive-file-exposure"
    name = "Disclosure of potentially sensitive files"
    cwe = "CWE-538"
    owasp = "A05:2021 Security Misconfiguration"
    severity = Severity.MEDIUM
    cvss = CONFIG_FILE_READ

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints  # sensitive-file probing is host-root scoped, not per-endpoint
        parts = urlsplit(base_url)
        root = f"{parts.scheme}://{parts.netloc}/"
        # How the host answers a path that cannot exist. A single-page-app shell, a
        # catch-all route or a login wall answers 200 with the same page for every
        # path; a keyword in *that* page (a login form says "password") is not the
        # file. Learned once per host.
        absent = await self._absent_page(root, prober)
        findings: list[Finding] = []
        for entry in _PATHS:
            url = urljoin(root, entry.path)
            result = await prober.send(ProbeRequest("GET", url))
            if not result.ok or result.transaction is None:
                continue
            tx = result.transaction
            if tx.status_code != 200 or not tx.text:
                continue
            if not is_application(tx):
                continue  # a CDN/WAF/challenge page, not the file
            if absent is not None and same_page(absent, tx):
                continue  # the host's answer to every path, not this file
            if not entry.signature.search(tx.text):
                continue
            severity = entry.severity_for(tx.text)
            findings.append(
                Finding(
                    check_id=self.check_id,
                    title=entry.title,
                    severity=severity,
                    cvss=entry.cvss_for(severity),
                    confidence=0.9,
                    cwe=self.cwe,
                    target_url=url,
                    location="path",
                    method="GET",
                    owasp=self.owasp,
                    evidence={
                        "path": entry.path,
                        "status": tx.status_code,
                        "snippet": tx.text[:160],
                    },
                    remediation=_REMEDIATION,
                    verified=True,
                )
            )
        return findings

    @staticmethod
    async def _absent_page(root: str, prober: Prober) -> HttpTransaction | None:
        """The host's 200 answer to a path that cannot exist, or None when it answers
        such paths with a real error (the normal, well-behaved case)."""
        res = await prober.send(ProbeRequest("GET", urljoin(root, "dast-absent-7c41e2/x.cfg")))
        if not res.ok or res.transaction is None:
            return None
        tx = res.transaction
        return tx if tx.status_code == 200 and is_application(tx) else None
