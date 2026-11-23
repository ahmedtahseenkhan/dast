"""Passive checks: information disclosure in responses.

All body-pattern based, so confidence is moderate (a match is strong evidence but
regexes see false positives). Each category emits at most one finding per endpoint,
carrying a few example matches as evidence.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

from scanner.transport import HttpTransaction

from ..cvss import (
    CLIENT_SCOPED_KEY,
    INFO_DISCLOSURE,
    MINOR_EXPOSURE,
    REMOTE_FILE_READ,
    CvssMetrics,
)
from ..engine import Finding, Severity
from ._components import (
    CVE_VERIFICATION_NOTE,
    cve_evidence,
    cve_matches,
    distribution,
    header_components,
)
from ._reader_text import reader_text
from .base import PassiveCheck

# Framework / language error output, matched against the text the reader sees
# (_reader_text). Each marker is a runtime's own error format. PHP's "Warning:" /
# "Notice:" prefixes count only with PHP's "… on line N" tail: alone they are ordinary
# words ("Warning: this cannot be undone").
_ERROR_MARKERS = re.compile(
    r"(Traceback \(most recent call last\)|"
    r"(?:Fatal error|Parse error|Warning|Notice|Deprecated):\s.{0,300}?\bon line\s+\d+|"
    r"Uncaught \w+Error|Uncaught Exception|error in your SQL syntax|"
    r"SQLSTATE\[|ORA-\d{5}|mysqli?_\w+\(\)|pg_query\(\)|"
    r"System\.\w+Exception|at [\w.$]+\([\w.]+\.java:\d+\)|"
    r"Microsoft OLE DB Provider|"
    r"Whitespace-only|org\.springframework|java\.lang\.\w+Exception)",
    re.IGNORECASE,
)
# Server filesystem paths in the reader's text. The left boundary keeps out the path
# part of a URL ("example.com/home/…", "https://x/var/…"); attribute values such as
# href="/home/…" never reach the pattern. /etc/ is left out: it is mostly prose
# ("edit /etc/hosts") and rarely what an application's error output shows.
_UNIX_PATH = re.compile(
    r"(?<![\w/.:~-])(/var/www/[\w./-]+|/home/\w[\w.-]*/[\w./-]+|"
    r"/usr/(?:local|share|lib)/[\w./-]+|/opt/\w[\w./-]+|/srv/\w[\w./-]+)"
)
_WIN_PATH = re.compile(r"(?<![\w])[A-Za-z]:\\(?:[\w .()$~-]+\\){1,}[\w.()$~-]+")
# A dotted quad not inside a longer dotted number ("1.10.15.7.2").
_DOTTED_QUAD = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d]|\.\d)")
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in
                      ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"))
#: Words that make the next dotted quad a version, not an address: "Mac OS X 10.15.7.2",
#: "version 10.0.19045.2", "Chrome/120.0.6099.71".
_VERSION_CONTEXT = re.compile(
    r"(?:version|ver\.?|v|build|release|os ?x|macos|android|ios|chrome|firefox|safari|"
    r"edg[ea]?|msie|windows nt|kernel|linux|node|php|python|java)\s*[:=/]?\s*$",
    re.IGNORECASE,
)


def _internal_addresses(text: str) -> list[str]:
    """Private and loopback IPv4 addresses in ``text``, excluding version numbers."""
    out: list[str] = []
    for m in _DOTTED_QUAD.finditer(text):
        try:
            addr = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue  # an octet above 255: not an address
        if not any(addr in net for net in _PRIVATE_NETS):
            continue
        if _VERSION_CONTEXT.search(text[max(0, m.start() - 24) : m.start()]):
            continue
        out.append(m.group(0))
    return out


def _context(text: str, start: int, end: int, width: int = 80) -> str:
    """The matched text with a little of what surrounds it, on one line."""
    snippet = text[max(0, start - width) : min(len(text), end + width)]
    return re.sub(r"\s+", " ", snippet).strip()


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
    cvss = MINOR_EXPOSURE

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        # What the server said to the reader, not the scripts and attributes of the
        # page: framework bundles and RSC payloads carry these words as code.
        text = reader_text(tx)
        matches = list(_ERROR_MARKERS.finditer(text))
        if not matches:
            return []
        hits = [m.group(0) for m in matches]
        first = matches[0]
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
                evidence={"markers": _dedupe(hits),
                          "context": _context(text, first.start(), first.end())},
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
    cvss = MINOR_EXPOSURE

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        text = reader_text(tx)  # not href="/home/…", not a bundle's build paths
        unix = _UNIX_PATH.findall(text)
        win = _WIN_PATH.findall(text)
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
    cvss = MINOR_EXPOSURE

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        # The whole body, scripts included: an internal API address in an inline config
        # (apiBase: "http://10.1.2.3") is the leak this is for. And the headers, which
        # the remediation always named but the check never read (Location, Via,
        # X-Backend-Server …).
        where: dict[str, list[str]] = {}
        body = _internal_addresses(tx.text or "")
        if body:
            where["body"] = body
        for name, value in (tx.response_headers or {}).items():
            if name.lower() == "set-cookie":
                continue
            found = _internal_addresses(str(value))
            if found:
                where[f"header {name.lower()}"] = found
        # The address the site is served from is not a disclosure: an app reached by IP
        # writes it into every absolute URL and redirect. A clean Laravel app on
        # 127.0.0.1 was reported on all eight of its pages (precision suite,
        # 2026-11-22), and any staging server scanned by its 10.x address would be.
        own = (urlsplit(tx.url).hostname or "").lower()
        where = {k: kept for k, v in where.items() if (kept := [ip for ip in v if ip != own])}
        ips = [ip for found in where.values() for ip in found]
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
                evidence={"addresses": _dedupe(ips), "found_in": sorted(where)},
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
    cvss = MINOR_EXPOSURE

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


#: A page loading Google Maps, whose browser key is public by design (restricted by
#: referrer), unlike a server or Gemini key of the same AIza format.
_MAPS_CONTEXT = re.compile(
    r"maps\.googleapis\.com|maps\.google\.com|google\.maps\.|@googlemaps/|"
    r"googleMapsApiKey|mapsApiKey",
    re.IGNORECASE,
)
#: An address-shaped asset name: "logo@2x.png", "icon@3x.webp".
_ASSET_NAME = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|avif|ico|bmp|css|js|mjs|map|woff2?|ttf|otf|eot|mp4|webm)$",
    re.IGNORECASE,
)
_AWS_KEY_ID_REMEDIATION = (
    "An access key ID names an AWS key but does not authenticate on its own. Find out "
    "why it reaches clients and whether its secret access key is exposed alongside it; "
    "if the secret is, rotate the key pair immediately. Either way, remove it from the "
    "response."
)
_GOOGLE_KEY_REMEDIATION = (
    "Google API keys are not secret, so rotating one alone achieves nothing. Restrict it "
    "in the Google Cloud console: an HTTP referrer (or app) allow-list and an explicit "
    "API allow-list, so it cannot be replayed against billable APIs from elsewhere."
)
_SUPABASE_REMEDIATION = (
    "The anon key is meant to be public; what protects the data is Row Level Security. "
    "Enable RLS on every table and give the anon role only the policies it needs. Never "
    "ship the service_role key to clients."
)


def _jwt_claims(token: str) -> dict:
    """The payload of a JWT, or {} if it is not decodable JSON."""
    try:
        segment = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    except (IndexError, ValueError):
        return {}
    return claims if isinstance(claims, dict) else {}


def _mask(value: str) -> str:
    """Enough of a matched secret to find it in the response, not enough to use it."""
    value = value.strip()
    if value.startswith("-----BEGIN"):
        return value  # PEM armour carries no secret itself
    return value if len(value) <= 12 else f"{value[:6]}…{value[-4:]}"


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
        # The secret half of an AWS key pair, named as such next to its 40-char value.
        ("AWS secret access key",
         re.compile(r"(?i)aws.{0,20}secret.{0,20}['\":=\s]+[0-9A-Za-z/+]{40}(?![0-9A-Za-z/+])"),
         Severity.HIGH),
        # An access key *ID* names a key; it does not authenticate on its own.
        ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.MEDIUM),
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
        # What the scanner itself sent with this request. In an authenticated scan the
        # app renders the scanner's own session token back into the page; that is the
        # scanner's credential, not one the site exposed.
        sent = " ".join(str(v) for v in (tx.request_headers or {}).values())
        for label, pattern, severity in self._SECRETS:
            hits = [h for h in pattern.findall(body) if h not in sent]
            if not hits:
                continue
            # In a Firebase config or a Maps load, an AIza key is the browser key those
            # SDKs put in every page by design; what matters is whether it is
            # restricted, a console question rather than a leaked secret. Anywhere else
            # it may be a server or Gemini key, and stays a leaked credential.
            if label == "Google API key" and (firebase_ctx or _MAPS_CONTEXT.search(body)):
                findings.append(self._client_key_finding(tx, hits, firebase=firebase_ctx))
                continue
            if label == "JSON Web Token":
                # A JWT whose role is "anon" is Supabase's public anon key: it is meant
                # to be in the page, and Row Level Security is what protects the data.
                public = [h for h in hits if _jwt_claims(h).get("role") == "anon"]
                if public:
                    findings.append(self._secret_finding(
                        tx, "Supabase anon key", public, Severity.LOW,
                        cvss=CLIENT_SCOPED_KEY, remediation=_SUPABASE_REMEDIATION,
                        note="A JWT with role 'anon': a public client key by design.",
                        verification="Confirm Row Level Security is enabled on every table "
                        "the anon role can reach.",
                    ))
                hits = [h for h in hits if h not in public]
                if not hits:
                    continue
            findings.append(self._secret_finding(
                tx, label, hits, severity,
                remediation=_AWS_KEY_ID_REMEDIATION if label == "AWS access key id" else None,
            ))

        # Bulk PII — many distinct emails suggest a listing/dump, not a contact link.
        # "logo@2x.png" is a retina image name, not an address.
        emails = {e.lower() for e in self._EMAIL.findall(body) if not _ASSET_NAME.search(e)}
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
        hits: list[str],
        severity: Severity,
        *,
        cvss: CvssMetrics | None = None,
        remediation: str | None = None,
        note: str | None = None,
        verification: str | None = None,
    ) -> Finding:
        # What matched, masked: a reviewer can find it in the response without the
        # report becoming a second copy of the secret.
        evidence: dict[str, Any] = {"secret_type": label, "occurrences": len(hits),
                                    "sample": _mask(hits[0])}
        # A provider-prefixed key, PEM armour or JWT in the body is an observed fact;
        # a key that is public by design is reported for what may be wrong with it
        # (unrestricted, unprotected data), which is inferred and needs confirming.
        verified = cvss is not CLIENT_SCOPED_KEY
        if note:
            evidence["note"] = note
        if not verified:
            evidence["verification"] = verification or (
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

    def _client_key_finding(
        self, tx: HttpTransaction, hits: list[str], *, firebase: bool
    ) -> Finding:
        """A Google API key: browser-scoped by design (Maps, Firebase and the other
        web SDKs put it in every page). Reported as a restriction question at LOW."""
        if firebase:
            return self._secret_finding(
                tx, self._FIREBASE_LABEL, hits, Severity.LOW, cvss=CLIENT_SCOPED_KEY,
                remediation=self._FIREBASE_REMEDIATION,
                note=("Found in a Firebase web config. Google documents this key as safe to "
                      "expose; the risk is unrestricted key usage or permissive Security "
                      "Rules, both of which need console confirmation and cannot be proven "
                      "from the response alone."),
            )
        return self._secret_finding(
            tx, "Google Maps API key", hits, Severity.LOW, cvss=CLIENT_SCOPED_KEY,
            remediation=_GOOGLE_KEY_REMEDIATION,
            note=("Found where the page loads Google Maps, whose JavaScript API key is sent "
                  "to browsers by design. The risk is an unrestricted key replayed against "
                  "billable APIs, which the response alone cannot show."),
        )

    def _pii_finding(
        self, tx: HttpTransaction, title: str, evidence: dict, *, verified: bool = True
    ) -> Finding:
        return Finding(
            check_id=self.check_id,
            title=title,
            severity=Severity.MEDIUM,
            # Personal data reaching an unauthenticated client: a partial loss, the
            # check's Medium (it was scored 7.5, a High).
            cvss=INFO_DISCLOSURE,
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
    cvss = MINOR_EXPOSURE

    _HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
    #: Headers that exist only to advertise the stack. Without a version they are
    #: still worth removing (ZAP reports X-Powered-By on its own); a bare ``Server``
    #: is not, since nearly every server and CDN sends one.
    _ADVERTISING = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
    _HAS_VERSION = re.compile(r"\d+\.\d+")

    def inspect(self, tx: HttpTransaction) -> list[Finding]:
        disclosed = {
            k: tx.response_headers[k]
            for k in self._HEADERS
            if k in tx.response_headers and self._HAS_VERSION.search(tx.response_headers[k])
        }
        if not disclosed:
            return self._technology_only(tx)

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
            distro = distribution(tx.response_headers)
            remediation += (
                f" The disclosed version matches {len(matches)} known CVE(s)"
                + (f", including {', '.join(top)}" if top else "")
                + (f" — {distro[0]} builds carry fixes without a version change, so check "
                   "the installed package rather than the number." if distro else
                   " — upgrade to a current supported release.")
                + " The Known-vulnerable component finding for this header carries their "
                "severity."
            )
            if distro:
                evidence["distribution"] = distro[0]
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


    def _technology_only(self, tx: HttpTransaction) -> list[Finding]:
        """A note for ``X-Powered-By: Next.js`` and the like: the framework, without a
        version. A local Next.js app sent it on every page and nothing reported it."""
        named = {k: tx.response_headers[k] for k in self._ADVERTISING
                 if (tx.response_headers.get(k) or "").strip()}
        if not named:
            return []
        return [
            Finding(
                check_id=self.check_id,
                title="Technology disclosed in response headers",
                subject="technology " + ", ".join(
                    f"{k}: {v}".lower() for k, v in sorted(named.items())),
                severity=Severity.INFO,
                confidence=0.9,
                cwe=self.cwe,
                target_url=tx.url,
                location="header",
                method=tx.method,
                owasp=self.owasp,
                evidence={
                    "headers": named,
                    "note": "The header names the framework but no version, so it maps "
                    "to no known CVE; it only tells an attacker which exploits to try.",
                },
                remediation=(
                    "Remove the header (Next.js: poweredByHeader: false in next.config; "
                    "Express: app.disable('x-powered-by'); PHP: expose_php = Off)."
                ),
                verified=True,
            )
        ]


class PhpInfoDisclosureCheck(PassiveCheck):
    check_id = "phpinfo-disclosure"
    name = "PHP information disclosure (phpinfo)"
    cwe = "CWE-200"
    owasp = "A05:2021 Security Misconfiguration"
    cvss = MINOR_EXPOSURE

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
