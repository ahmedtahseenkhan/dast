"""STRIDE classification for findings — Microsoft's threat-modelling taxonomy.

NovaScan classifies confirmed findings by **CWE** and **OWASP Top 10** (the standard
vocabularies for *observed* vulnerabilities). Many client security programmes, however,
run on **STRIDE** (Spoofing, Tampering, Repudiation, Information disclosure, Denial of
service, Elevation of privilege) — a *design-time* threat-modelling framework. Emitting
a STRIDE tag alongside the CWE lets a client slot scan results straight into an existing
threat model without re-triaging every finding by hand.

This is a **reporting-layer derivation, not a new detection capability**: the mapping is
a pure function of the CWE a check already declares, so no check has to change and there
is a single place to audit the taxonomy. A finding maps to *one or more* STRIDE
categories (SQL injection both tampers with the query and discloses data), and an
unmapped CWE yields an empty tuple — the reports render that as "not determined" rather
than guessing.
"""

from __future__ import annotations

from enum import StrEnum


class Stride(StrEnum):
    """The six STRIDE threat categories."""

    SPOOFING = "spoofing"
    TAMPERING = "tampering"
    REPUDIATION = "repudiation"
    INFORMATION_DISCLOSURE = "information_disclosure"
    DENIAL_OF_SERVICE = "denial_of_service"
    ELEVATION_OF_PRIVILEGE = "elevation_of_privilege"

    @property
    def label(self) -> str:
        """Human-readable name for reports (e.g. ``Information Disclosure``)."""
        return _LABELS[self]

    @property
    def letter(self) -> str:
        """The STRIDE initial (S/T/R/I/D/E)."""
        return _LETTERS[self]


_LABELS: dict[Stride, str] = {
    Stride.SPOOFING: "Spoofing",
    Stride.TAMPERING: "Tampering",
    Stride.REPUDIATION: "Repudiation",
    Stride.INFORMATION_DISCLOSURE: "Information Disclosure",
    Stride.DENIAL_OF_SERVICE: "Denial of Service",
    Stride.ELEVATION_OF_PRIVILEGE: "Elevation of Privilege",
}

_LETTERS: dict[Stride, str] = {
    Stride.SPOOFING: "S",
    Stride.TAMPERING: "T",
    Stride.REPUDIATION: "R",
    Stride.INFORMATION_DISCLOSURE: "I",
    Stride.DENIAL_OF_SERVICE: "D",
    Stride.ELEVATION_OF_PRIVILEGE: "E",
}

# Canonical order for stable, STRIDE-ordered output regardless of insertion order.
_ORDER: dict[Stride, int] = {s: i for i, s in enumerate(Stride)}

# CWE → STRIDE. Keyed by the bare numeric id ("89"), so lookup is prefix-insensitive
# ("CWE-89" / "cwe-89" / "89" all resolve). Each entry lists every category the weakness
# realistically enables; the reports show all of them. Keep this the single source of
# truth — when a check introduces a new CWE, add it here.
_CWE_TO_STRIDE: dict[str, tuple[Stride, ...]] = {
    # --- Injection: attacker-controlled data alters a query/command/response -------
    "20": (Stride.TAMPERING,),                       # Improper input validation
    "78": (Stride.ELEVATION_OF_PRIVILEGE, Stride.TAMPERING),   # OS command injection
    "79": (Stride.TAMPERING, Stride.INFORMATION_DISCLOSURE),   # Reflected/stored XSS
    "89": (Stride.TAMPERING, Stride.INFORMATION_DISCLOSURE),   # SQL injection
    "90": (Stride.TAMPERING, Stride.INFORMATION_DISCLOSURE),   # LDAP injection
    "93": (Stride.TAMPERING,),                       # CRLF injection
    "94": (Stride.ELEVATION_OF_PRIVILEGE, Stride.TAMPERING),   # Code injection
    "98": (Stride.ELEVATION_OF_PRIVILEGE, Stride.INFORMATION_DISCLOSURE),  # PHP file inclusion
    "113": (Stride.TAMPERING,),                      # HTTP response splitting
    "116": (Stride.TAMPERING,),                      # Improper output encoding
    "643": (Stride.TAMPERING, Stride.INFORMATION_DISCLOSURE),  # XPath injection
    "943": (Stride.TAMPERING, Stride.INFORMATION_DISCLOSURE),  # NoSQL/query injection
    "1336": (Stride.ELEVATION_OF_PRIVILEGE, Stride.TAMPERING), # Server-side template injection
    # --- Path/resource abuse ------------------------------------------------------
    "22": (Stride.INFORMATION_DISCLOSURE, Stride.TAMPERING),   # Path traversal
    "611": (Stride.INFORMATION_DISCLOSURE, Stride.DENIAL_OF_SERVICE),  # XXE
    "918": (Stride.INFORMATION_DISCLOSURE, Stride.ELEVATION_OF_PRIVILEGE),  # SSRF
    "668": (Stride.INFORMATION_DISCLOSURE,),         # Resource exposed to wrong sphere
    # --- Deserialization / object mutation ----------------------------------------
    "502": (Stride.ELEVATION_OF_PRIVILEGE, Stride.TAMPERING),  # Insecure deserialization
    "915": (Stride.TAMPERING, Stride.ELEVATION_OF_PRIVILEGE),  # Mass assignment
    # --- File upload --------------------------------------------------------------
    "434": (Stride.ELEVATION_OF_PRIVILEGE, Stride.TAMPERING),  # Unrestricted file upload
    # --- Request forgery / integrity ----------------------------------------------
    "352": (Stride.SPOOFING, Stride.TAMPERING),      # CSRF
    "345": (Stride.TAMPERING, Stride.SPOOFING),      # Insufficient authenticity verification
    "347": (Stride.TAMPERING, Stride.SPOOFING),      # Improper signature verification
    "353": (Stride.TAMPERING,),                      # Missing integrity check
    "1021": (Stride.TAMPERING, Stride.SPOOFING),     # Clickjacking / UI redress
    "601": (Stride.SPOOFING,),                       # Open redirect (phishing)
    "350": (Stride.SPOOFING,),                       # Trusting reverse DNS
    # --- Authentication / session -------------------------------------------------
    "307": (Stride.SPOOFING,),                       # No brute-force protection
    "521": (Stride.SPOOFING,),                       # Weak password requirements
    "613": (Stride.SPOOFING, Stride.ELEVATION_OF_PRIVILEGE),   # Insufficient session expiration
    "620": (Stride.SPOOFING, Stride.ELEVATION_OF_PRIVILEGE),   # Unverified password change
    "640": (Stride.SPOOFING,),                       # Weak password recovery
    "1392": (Stride.SPOOFING, Stride.ELEVATION_OF_PRIVILEGE),  # Use of default credentials
    # --- Authorization ------------------------------------------------------------
    "269": (Stride.ELEVATION_OF_PRIVILEGE,),         # Improper privilege management
    "284": (Stride.ELEVATION_OF_PRIVILEGE,),         # Improper access control
    "639": (Stride.ELEVATION_OF_PRIVILEGE,),         # IDOR / authz bypass by key
    "650": (Stride.ELEVATION_OF_PRIVILEGE,),         # Trusting HTTP method for permission
    "840": (Stride.TAMPERING,),                      # Business-logic errors
    # --- Information disclosure ---------------------------------------------------
    "200": (Stride.INFORMATION_DISCLOSURE,),         # Information exposure
    "204": (Stride.INFORMATION_DISCLOSURE,),         # Response discrepancy disclosure
    "209": (Stride.INFORMATION_DISCLOSURE,),         # Error-message disclosure
    "213": (Stride.INFORMATION_DISCLOSURE,),         # Policy-mismatch disclosure
    "319": (Stride.INFORMATION_DISCLOSURE,),         # Cleartext transmission
    "388": (Stride.INFORMATION_DISCLOSURE,),         # Error handling disclosure
    "525": (Stride.INFORMATION_DISCLOSURE,),         # Sensitive data in browser cache
    "538": (Stride.INFORMATION_DISCLOSURE,),         # File/dir information exposure
    "548": (Stride.INFORMATION_DISCLOSURE,),         # Directory listing
    "598": (Stride.INFORMATION_DISCLOSURE,),         # Sensitive data in query string
    "614": (Stride.INFORMATION_DISCLOSURE,),         # Cookie without Secure flag
    "1004": (Stride.INFORMATION_DISCLOSURE, Stride.SPOOFING),  # Cookie without HttpOnly
    "1275": (Stride.SPOOFING, Stride.TAMPERING),     # Cookie without SameSite
    # --- Emitted CWEs that read "Not determined" (report-claims R28) ---------------
    "295": (Stride.SPOOFING, Stride.INFORMATION_DISCLOSURE),  # Untrusted certificate
    "306": (Stride.SPOOFING, Stride.ELEVATION_OF_PRIVILEGE),  # Missing authentication
    "327": (Stride.INFORMATION_DISCLOSURE, Stride.TAMPERING),  # Weak crypto (TLS)
    "330": (Stride.SPOOFING,),                       # Predictable token values
    "346": (Stride.SPOOFING, Stride.TAMPERING),      # Origin validation error
    "384": (Stride.SPOOFING,),                       # Session fixation
    "444": (Stride.TAMPERING, Stride.SPOOFING),      # Request smuggling / desync
    "837": (Stride.TAMPERING,),                      # Single-use action reused
    "1059": (Stride.INFORMATION_DISCLOSURE,),        # Old API version left reachable
    "1427": (Stride.TAMPERING, Stride.INFORMATION_DISCLOSURE),  # Prompt injection
    "615": (Stride.INFORMATION_DISCLOSURE,),         # Information in comments
    "540": (Stride.INFORMATION_DISCLOSURE,),         # Source code exposed (a public source map)
    "922": (Stride.INFORMATION_DISCLOSURE,),         # Insecure storage of sensitive info
    "942": (Stride.INFORMATION_DISCLOSURE,),         # Permissive CORS
    # --- Availability -------------------------------------------------------------
    "770": (Stride.DENIAL_OF_SERVICE,),              # No resource/rate limiting
    # --- Configuration / defence-in-depth -----------------------------------------
    "16": (Stride.TAMPERING, Stride.INFORMATION_DISCLOSURE),   # Configuration
    "235": (Stride.TAMPERING,),                      # Improper handling of extra params
    "693": (Stride.TAMPERING,),                      # Protection-mechanism failure (headers)
    "1035": (Stride.ELEVATION_OF_PRIVILEGE, Stride.TAMPERING), # Known-vulnerable components
    # --- Mobile (APK/IPA static analysis) ------------------------------------------
    "250": (Stride.ELEVATION_OF_PRIVILEGE,),         # Execution with unnecessary privileges
    "489": (Stride.TAMPERING, Stride.INFORMATION_DISCLOSURE),  # Active debug code
    "530": (Stride.INFORMATION_DISCLOSURE,),         # Exposure of backup file
    "732": (Stride.INFORMATION_DISCLOSURE, Stride.TAMPERING),  # Incorrect permission assignment
    "798": (Stride.SPOOFING, Stride.ELEVATION_OF_PRIVILEGE),   # Hard-coded credentials
    "926": (Stride.ELEVATION_OF_PRIVILEGE, Stride.TAMPERING),  # Exported Android component
}


def stride_for_cwe(cwe: str | None) -> tuple[Stride, ...]:
    """Map a CWE identifier to its STRIDE categories, in canonical STRIDE order.

    Accepts ``"CWE-89"``, ``"cwe-89"``, ``"89"`` or surrounding whitespace. Returns an
    empty tuple for an unknown, empty or ``None`` CWE — callers render that as "not
    determined" rather than inventing a category.
    """
    if not cwe:
        return ()
    key = cwe.strip().upper().removeprefix("CWE-").strip()
    cats = _CWE_TO_STRIDE.get(key)
    if not cats:
        return ()
    return tuple(sorted(cats, key=lambda s: _ORDER[s]))
