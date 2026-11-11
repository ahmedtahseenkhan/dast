"""Passive checks: information disclosure in responses.

All body-pattern based, so confidence is moderate (a match is strong evidence but
regexes see false positives). Each category emits at most one finding per endpoint,
carrying a few example matches as evidence.
"""

from __future__ import annotations

import re
from typing import Any

from scanner.transport import HttpTransaction

from ..cvss import CLIENT_SCOPED_KEY, INFO_DISCLOSURE, REMOTE_FILE_READ, CvssMetrics
from ..engine import Finding, Severity
from ._components import CVE_VERIFICATION_NOTE, cve_evidence, cve_matches, header_components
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
    cvss = INFO_DISCLOSURE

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
                verified=True,  # the error text is in the response — an observed fact
            )
        ]


class PathDisclosureCheck(PassiveCheck):
    check_id = "path-disclosure"
    name = "Filesystem path disclosure"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"
    cvss = INFO_DISCLOSURE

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
            verified=True,
        )


class InternalIpDisclosureCheck(PassiveCheck):
    check_id = "internal-ip-disclosure"
    name = "Internal IP address disclosure"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"
    cvss = INFO_DISCLOSURE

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
                verified=True,
            )
        ]


class HtmlCommentDisclosureCheck(PassiveCheck):
    """HTML comments that leak developer intent — TODOs, credentials, internal URLs,
    debug notes. Low confidence by nature (a comment is not proof of a live issue),
    so only comments carrying a suspicious token are reported, capped per page."""

    check_id = "html-comment-disclosure"
    name = "Sensitive data in HTML comments"
    cwe = "CWE-615"
    owasp = "A05:2021 Security Misconfiguration"
    cvss = INFO_DISCLOSURE

    _COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
    _SUSPICIOUS = re.compile(
        r"\b(TODO|FIXME|HACK|XXX|BUG|password|passwd|pwd|secret|api[_\-]?key|token|"
        r"credential|username|backdoor|debug|disable[d]?|staging|internal|deprecated|"
        r"do not (?:commit|deploy)|remove before)\b",
        re.IGNORECASE,
    )

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        ctype = tx.response_headers.get("content-type", "")
        if "html" not in ctype and "<html" not in tx.text[:512].lower():
            return []
        flagged: list[str] = []
        for raw in self._COMMENT.findall(tx.text):
            comment = raw.strip()
            # Skip conditional-comment / templating noise and empties.
            if not comment or comment.startswith(("[if", "/[if", "[endif")):
                continue
            if self._SUSPICIOUS.search(comment):
                flagged.append(comment[:200])
            if len(flagged) >= 8:
                break
        if not flagged:
            return []
        return [
            Finding(
                check_id=self.check_id,
                title="Sensitive data in HTML comments",
                severity=Severity.INFO,
                confidence=0.5,
                cwe=self.cwe,
                target_url=tx.url,
                location="body",
                method=tx.method,
                owasp=self.owasp,
                evidence={
                    "comments": flagged,
                    "count": len(flagged),
                    "verification": "Keyword match only — review the flagged comments "
                    "for an actual credential, internal URL or exploitable hint.",
                },
                remediation=(
                    "Strip developer comments from production markup during the build. "
                    "Never leave credentials, internal URLs, or TODOs in client-served HTML."
                ),
                verified=False,
            )
        ]


def _luhn_ok(digits: str) -> bool:
    """Luhn checksum — cuts credit-card false positives from arbitrary digit runs."""
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


# A Firebase web config ships the API key next to these fields. Google documents the
# Web API key as a project *identifier* that is expected to be public — access is
# governed by Security Rules, App Check and per-key API restrictions, not by keeping
# the string secret. Reporting it as a leaked credential ("rotate immediately") is
# wrong on the facts and costs us credibility on the findings that are real.
_FIREBASE_CONTEXT = re.compile(
    r"authDomain|firebaseapp\.com|messagingSenderId|firebasejs|firebaseio\.com"
    r"|storageBucket|databaseURL",
    re.IGNORECASE,
)

# Ad-tech and analytics identifiers that are digit-shaped but are never PANs. Luhn
# alone does not save us here: roughly one in ten arbitrary digit runs passes it, and
# ad slot ids / epoch-millisecond timestamps are everywhere in page markup.
_NON_PAN_IDENTIFIER = re.compile(
    r"(?:ca-pub-|ca-app-pub-|pub-|gpt-ad-|div-gpt-ad-|UA-|GTM-|G-|AW-|DC-)[\d-]*$",
    re.IGNORECASE,
)

#: Issuer prefixes for the brands that actually exist, with their valid lengths. A PAN
#: is not merely "13-16 Luhn-valid digits" — it begins with an assigned IIN, and
#: requiring one removes almost every coincidental match.
_PAN_BRANDS: tuple[tuple[re.Pattern[str], frozenset[int]], ...] = (
    (re.compile(r"^4"), frozenset({13, 16})),                       # Visa
    (re.compile(r"^5[1-5]"), frozenset({16})),                      # Mastercard
    (re.compile(r"^2(?:22[1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)"), frozenset({16})),
    (re.compile(r"^3[47]"), frozenset({15})),                       # American Express
    (re.compile(r"^6(?:011|5\d\d|4[4-9]\d|22[1-9])"), frozenset({16})),  # Discover
    (re.compile(r"^35(?:2[89]|[3-8]\d)"), frozenset({16})),          # JCB
    (re.compile(r"^3(?:0[0-5]|[68]\d)"), frozenset({14})),           # Diners Club
)


def _is_pan(digits: str) -> bool:
    """True only for a digit run that looks like a real card number.

    Brand prefix *and* brand-appropriate length *and* Luhn. Requiring all three is
    what separates a cardholder-data finding from a timestamp.
    """
    if not _luhn_ok(digits):
        return False
    return any(
        pattern.match(digits) and len(digits) in lengths
        for pattern, lengths in _PAN_BRANDS
    )


def _drop_known_identifiers(body: str, matches: list[str]) -> list[str]:
    """Discard digit runs immediately preceded by a known ad/analytics id prefix."""
    kept: list[str] = []
    for m in matches:
        idx = body.find(m)
        if idx > 0 and _NON_PAN_IDENTIFIER.search(body[max(0, idx - 20) : idx]):
            continue
        kept.append(m)
    return kept


class SensitiveDataExposureCheck(PassiveCheck):
    """High-signal secrets and PII surfacing in a response body (CWE-200).

    Every pattern is precise by construction — provider-prefixed API keys, PEM key
    armour, JWTs, and Luhn-validated card numbers — so a hit is strong evidence rather
    than a guess. Bulk email exposure (a likely data dump) is flagged only past a high
    count threshold to avoid tripping on a contact page.
    """

    check_id = "sensitive-data-exposure"
    name = "Secrets or PII exposed in response"
    cwe = "CWE-200"
    owasp = "A01:2021 Broken Access Control"
    # Both are the *defaults* for this check's headline shape — leaked key material —
    # and every emit path below overrides them together. They are declared as a pair
    # so a new branch cannot inherit a Low band alongside a 7.5 vector.
    severity = Severity.HIGH
    cvss = REMOTE_FILE_READ  # confidentiality-high: leaked key material / PII

    # (label, pattern, severity). Ordered high-value first. Each carries its own
    # metrics via _secret_cvss so the vector describes the credential actually found.
    _SECRETS: tuple[tuple[str, re.Pattern[str], Severity], ...] = (
        ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
         Severity.HIGH),
        ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.HIGH),
        ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), Severity.HIGH),
        ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b"), Severity.HIGH),
        ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"), Severity.HIGH),
        ("Stripe secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b"), Severity.HIGH),
        ("Google OAuth client secret", re.compile(r"\bGOCSPX-[0-9A-Za-z_\-]{20,}\b"),
         Severity.HIGH),
        ("JSON Web Token",
         re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
         Severity.MEDIUM),
    )

    #: Label used when an ``AIza`` key sits inside a Firebase web config.
    _FIREBASE_LABEL = "Firebase Web API key"
    _FIREBASE_REMEDIATION = (
        "This is a browser-scoped project identifier, not a secret — rotating it alone "
        "achieves nothing. Confirm the key is restricted in the Google Cloud console "
        "(HTTP referrer allow-list plus an explicit API allow-list so it cannot be "
        "replayed against billable APIs), and that the data it fronts is protected by "
        "Firebase Security Rules and App Check rather than by the key's obscurity."
    )
    _EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
    # Either 4-digit groups separated by a single space/dash, or one contiguous run.
    # The lookarounds stop us reaching into a longer id such as
    # `div-gpt-ad-1761920329905-0`, whose digits are Luhn-valid by coincidence.
    _CARD = re.compile(
        r"(?<![\w.-])(?:\d{4}[ -]){2,4}\d{1,4}(?![\w-])"
        r"|(?<![\w.-])\d{13,16}(?![\w-])"
    )

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        body = tx.text
        if not body:
            return []
        findings: list[Finding] = []
        firebase_ctx = bool(_FIREBASE_CONTEXT.search(body))
        for label, pattern, severity in self._SECRETS:
            hits = pattern.findall(body)
            if not hits:
                continue
            # A Google API key inside a Firebase web config is a public identifier by
            # design; report it as a restriction/rules question, not a leaked secret.
            if label == "Google API key" and firebase_ctx:
                findings.append(
                    self._secret_finding(
                        tx, self._FIREBASE_LABEL, len(hits), Severity.LOW,
                        cvss=CLIENT_SCOPED_KEY,
                        remediation=self._FIREBASE_REMEDIATION,
                        note=(
                            "Found in a Firebase web config. Google documents this key as "
                            "safe to expose; the risk is unrestricted key usage or "
                            "permissive Security Rules, both of which need console "
                            "confirmation and cannot be proven from the response alone."
                        ),
                    )
                )
                continue
            findings.append(self._secret_finding(tx, label, len(hits), severity))

        # Bulk PII — many distinct emails suggest a listing/dump, not a contact link.
        emails = {e.lower() for e in self._EMAIL.findall(body)}
        if len(emails) >= 10:
            findings.append(
                self._pii_finding(
                    tx, "Bulk email address exposure",
                    {"distinct_emails": len(emails), "sample": sorted(emails)[:5]},
                )
            )
        # Luhn-valid card numbers, minus ad/analytics identifiers that are merely
        # PAN-shaped (an AdSense ca-pub-… id is 16 digits and often starts with a 4).
        cards = [c for c in self._CARD.findall(body) if _is_pan(re.sub(r"[ -]", "", c))]
        cards = _drop_known_identifiers(body, cards)
        if cards:
            findings.append(
                self._pii_finding(
                    tx, "Possible card number exposure",
                    {
                        "count": len(cards),
                        "note": "Luhn-valid PAN-shaped digit sequences.",
                        "verification": "Confirm the digit runs are cardholder data, not "
                        "order/asset identifiers that happen to pass Luhn.",
                    },
                    verified=False,
                )
            )
        return findings

    def _secret_finding(
        self,
        tx: HttpTransaction,
        label: str,
        count: int,
        severity: Severity,
        *,
        cvss: CvssMetrics | None = None,
        remediation: str | None = None,
        note: str | None = None,
    ) -> Finding:
        evidence: dict[str, Any] = {"secret_type": label, "occurrences": count}
        # A provider-prefixed key, PEM armour or JWT in the body is an observed fact;
        # a Firebase web key is public by design, so what is *reported* — that it may
        # be unrestricted — is inferred and needs the console to confirm.
        verified = cvss is not CLIENT_SCOPED_KEY
        if note:
            evidence["note"] = note
        if not verified:
            evidence["verification"] = (
                "Confirm in the Google Cloud console that the key is restricted by "
                "referrer and API, and that Security Rules/App Check guard the data."
            )
        return Finding(
            check_id=self.check_id,
            title=f"{label} exposed in response",
            severity=severity,
            # Defaults to the check's key-material metrics; overridden for credentials
            # that are public by design, whose score must not claim total data loss.
            cvss=cvss or self.cvss,
            confidence=0.85,
            cwe=self.cwe,
            target_url=tx.url,
            location="body",
            method=tx.method,
            owasp=self.owasp,
            evidence=evidence,
            remediation=remediation or (
                "Never return secret material to clients. Rotate the exposed credential "
                "immediately, remove it from the response, and move secrets to a server-"
                "side secret store."
            ),
            verified=verified,
        )

    def _pii_finding(
        self, tx: HttpTransaction, title: str, evidence: dict, *, verified: bool = True
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=Severity.MEDIUM,
            cvss=REMOTE_FILE_READ,  # PII reaching an unauthenticated client
            confidence=0.6,
            cwe=self.cwe,
            target_url=tx.url,
            location="body",
            method=tx.method,
            owasp=self.owasp,
            evidence=evidence,
            remediation=(
                "Do not return bulk PII to unauthenticated or over-broad clients. Apply "
                "authorization and field-level minimization on data endpoints."
            ),
            verified=verified,
        )


class ServerBannerCheck(PassiveCheck):
    """``Server`` / ``X-Powered-By`` / ``X-AspNet-Version`` disclose a product and
    version. The disclosure is Low, and stays Low when the version matches the
    intelligence feed: the CVE ids ride along in the evidence and the remediation,
    but the CVE *band* is reported once, by ``KnownComponentsCheck`` on the same
    header. Rating the banner by it too made every vulnerable PHP or Apache build two
    Critical findings per URL, and the banner — ``verified``, because the header is an
    observed fact — then outranked the component finding that actually carries the
    CVE analysis. ZAP, Burp and Nuclei all rate the banner itself Info/Low.
    """

    check_id = "server-version-disclosure"
    name = "Server / technology version disclosure"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"
    cvss = INFO_DISCLOSURE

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

        evidence: dict[str, Any] = {"headers": disclosed}
        matches = []
        components = header_components(disclosed)
        for product, version in components:
            matches.extend(cve_matches(product, version))
        if matches:
            evidence["components"] = [f"{p} {v}" for p, v in components]
            evidence.update(cve_evidence(matches))
            evidence["verification"] = CVE_VERIFICATION_NOTE
        remediation = (
            "Strip version details from Server / X-Powered-By and similar headers so "
            "attackers cannot map known-CVE versions."
        )
        if matches:
            top = evidence["critical_and_high"][:3] or evidence["cves"][:3]
            remediation += (
                f" The disclosed version matches {len(matches)} known CVE(s)"
                + (f", including {', '.join(top)}" if top else "")
                + " — upgrade to a current supported release. The Known-vulnerable "
                "component finding for this header carries their severity."
            )
        return [
            Finding(
                check_id=self.check_id,
                title="Server version disclosure",
                severity=Severity.LOW,
                cvss=self.cvss,
                confidence=0.85,
                cwe=self.cwe,
                target_url=tx.url,
                location="header",
                method=tx.method,
                owasp=self.owasp,
                evidence=evidence,
                remediation=remediation,
                # The version string in the header is an observed fact. (Whether the
                # matched CVEs are exploitable on this build is not — see
                # evidence["verification"] when CVEs are attached.)
                verified=True,
            )
        ]


class PhpInfoDisclosureCheck(PassiveCheck):
    check_id = "phpinfo-disclosure"
    name = "PHP information disclosure (phpinfo)"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"
    cvss = INFO_DISCLOSURE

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
                verified=True,
            )
        ]
