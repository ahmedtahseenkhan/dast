"""Passive checks: information disclosure in responses.

All body-pattern based, so confidence is moderate (a match is strong evidence but
regexes see false positives). Each category emits at most one finding per endpoint,
carrying a few example matches as evidence.
"""

from __future__ import annotations

import re
from typing import Any

from scanner.transport import HttpTransaction

from ..engine import Finding, Severity
from .base import PassiveCheck

# High-signal framework / language error and stack-trace markers.
_ERROR_MARKERS = re.compile(
    r"(Traceback \(most recent call last\)|Fatal error:|Warning:\s|Notice:\s|"
    r"Parse error:|Uncaught \w+Error|Uncaught Exception|SQL syntax|"
    r"SQLSTATE\[|ORA-\d{5}|mysqli?_\w+\(\)|pg_query\(\)|"
    r"System\.\w+Exception|at [\w.$]+\([\w.]+\.java:\d+\)|"
    r"in <b>.*?</b> on line <b>\d+|Microsoft OLE DB Provider|"
    r"Whitespace-only|org\.springframework|java\.lang\.\w+Exception)",
    re.IGNORECASE,
)
_UNIX_PATH = re.compile(
    r"(/var/www/[\w./-]+|/home/[\w][\w./-]+|/usr/(?:local|share|lib)/[\w./-]+|"
    r"/etc/[\w][\w./-]+|/opt/[\w./-]+|/srv/[\w./-]+)"
)
_WIN_PATH = re.compile(r"[A-Za-z]:\\(?:[\w .()$~-]+\\){1,}[\w .()$~-]+")
_INTERNAL_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"127\.0\.0\.1)\b"
)


def _dedupe(matches: list[str], limit: int = 8) -> list[str]:
    seen: list[str] = []
    for m in matches:
        if m not in seen:
            seen.append(m)
        if len(seen) >= limit:
            break
    return seen


class ErrorMessageDisclosureCheck(PassiveCheck):
    check_id = "error-message-disclosure"
    name = "Error message data disclosure"
    cwe = "CWE-209"
    owasp = "A05:2021 Security Misconfiguration"

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        hits = _ERROR_MARKERS.findall(tx.text)
        if not hits:
            return []
        return [
            Finding(
                check_id=self.check_id,
                title="Error message data disclosure",
                severity=Severity.LOW,
                confidence=0.7,
                cwe=self.cwe,
                target_url=tx.url,
                location="body",
                method=tx.method,
                owasp=self.owasp,
                evidence={"markers": _dedupe([h if isinstance(h, str) else h[0] for h in hits])},
                remediation=(
                    "Return generic error pages to clients and log details server-side. "
                    "Disable framework debug/verbose error output in production."
                ),
            )
        ]


class PathDisclosureCheck(PassiveCheck):
    check_id = "path-disclosure"
    name = "Filesystem path disclosure"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        unix = _UNIX_PATH.findall(tx.text)
        win = _WIN_PATH.findall(tx.text)
        findings: list[Finding] = []
        if unix:
            findings.append(self._finding(tx, "Unix path disclosure", _dedupe(unix)))
        if win:
            findings.append(self._finding(tx, "Windows path disclosure", _dedupe(win)))
        return findings

    def _finding(self, tx: HttpTransaction, title: str, paths: list[str]) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=Severity.LOW,
            confidence=0.6,
            cwe=self.cwe,
            target_url=tx.url,
            location="body",
            method=tx.method,
            owasp=self.owasp,
            evidence={"paths": paths},
            remediation=(
                "Suppress absolute filesystem paths in responses and error output; "
                "they reveal the server layout and aid path-traversal/LFI attacks."
            ),
        )


class InternalIpDisclosureCheck(PassiveCheck):
    check_id = "internal-ip-disclosure"
    name = "Internal IP address disclosure"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        ips = _INTERNAL_IP.findall(tx.text)
        if not ips:
            return []
        return [
            Finding(
                check_id=self.check_id,
                title="IP address disclosure",
                severity=Severity.LOW,
                confidence=0.6,
                cwe=self.cwe,
                target_url=tx.url,
                location="body",
                method=tx.method,
                owasp=self.owasp,
                evidence={"addresses": _dedupe(ips)},
                remediation=(
                    "Avoid leaking internal/private IP addresses in responses, headers, "
                    "or error pages; they disclose internal network topology."
                ),
            )
        ]


class ServerBannerCheck(PassiveCheck):
    check_id = "server-version-disclosure"
    name = "Server / technology version disclosure"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"

    _HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
    _HAS_VERSION = re.compile(r"\d+\.\d+")

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        disclosed = {
            k: tx.response_headers[k]
            for k in self._HEADERS
            if k in tx.response_headers and self._HAS_VERSION.search(tx.response_headers[k])
        }
        if not disclosed:
            return []
        return [
            Finding(
                check_id=self.check_id,
                title="Server version disclosure",
                severity=Severity.LOW,
                confidence=0.85,
                cwe=self.cwe,
                target_url=tx.url,
                location="header",
                method=tx.method,
                owasp=self.owasp,
                evidence={"headers": disclosed},
                remediation=(
                    "Strip version details from Server / X-Powered-By and similar "
                    "headers so attackers cannot map known-CVE versions."
                ),
            )
        ]


class PhpInfoDisclosureCheck(PassiveCheck):
    check_id = "phpinfo-disclosure"
    name = "PHP information disclosure (phpinfo)"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"

    # phpinfo renders each directive as <td class="e">name</td><td class="v">local</td>…
    _ROW = re.compile(
        r'<tr><td class="e">\s*([^<]+?)\s*</td><td class="v">\s*([^<]*?)\s*</td>',
        re.IGNORECASE,
    )
    _EMPTY = ("", "no value")
    # (directive, value-is-insecure predicate, competitor-style label)
    _RULES: tuple[tuple[str, Any, str], ...] = (
        ("allow_url_fopen", lambda v: v == "On", "Enabled allow_url_fopen setting in php.ini"),
        ("allow_url_include", lambda v: v == "On", "Enabled allow_url_include setting in php.ini"),
        ("display_errors", lambda v: v == "On", "Enabled display_errors setting in php.ini"),
        ("display_startup_errors", lambda v: v == "On",
         "Enabled display_startup_errors setting in php.ini"),
        ("expose_php", lambda v: v == "On", "Enabled expose_php setting in php.ini"),
        ("log_errors", lambda v: v == "Off", "Disabled log_errors setting in php.ini"),
        ("open_basedir", lambda v: v in ("", "no value"),
         "Open_basedir setting is not set in php.ini"),
        ("disable_functions", lambda v: v in ("", "no value"),
         "Disable_functions setting does not disable insecure functions"),
        ("session.cookie_httponly", lambda v: v in ("Off", "", "no value", "0"),
         "Disabled session.cookie_httponly setting in php.ini"),
        ("session.cookie_samesite", lambda v: v in ("", "no value"),
         "Session.cookie_samesite setting is not set to a secure value"),
        ("session.use_strict_mode", lambda v: v in ("Off", "0"),
         "Disabled session.use_strict_mode setting in php.ini"),
    )

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        body = tx.text
        if "phpinfo()" not in body and "PHP Version" not in body:
            return []
        if 'class="phpinfo"' not in body and "phpinfo()" not in body:
            return []
        values = {m.group(1).lower(): m.group(2).strip() for m in self._ROW.finditer(body)}
        insecure = [
            label for name, is_bad, label in self._RULES if name in values and is_bad(values[name])
        ]
        return [
            Finding(
                check_id=self.check_id,
                title="PHP information disclosure",
                severity=Severity.MEDIUM,
                confidence=0.9,
                cwe=self.cwe,
                target_url=tx.url,
                location="body",
                method=tx.method,
                owasp=self.owasp,
                # Sub-items the report itemizes into per-setting rows in the By-type panel.
                evidence={"insecure_settings": insecure, "directives_parsed": len(values)},
                remediation=(
                    "Remove phpinfo() pages from production. They expose full PHP "
                    "configuration, loaded modules, paths, and environment variables."
                ),
            )
        ]
