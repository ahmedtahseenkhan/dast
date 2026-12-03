"""Framework → control → CWE mapping tables.

Each :class:`Standard` is a named framework holding an ordered list of
:class:`Control` rows. A control declares the set of CWE identifiers that, if any
finding carries one, means the control has an observed gap. The tables are keyed on
CWE because every :class:`detection.Finding` carries a ``cwe`` field — that is the
only stable, framework-agnostic classifier we emit.

Provenance & caveats
--------------------
These mappings are **advisory**, hand-curated from the public control text of each
framework and MITRE's CWE catalog. They cover the CWEs this scanner can currently
emit (see ``detection/checks``); a CWE absent from a control simply means this tool
does not test that control's concern, not that the concern is satisfied. Renderers
must present unmapped findings explicitly so nothing is silently dropped.

A single CWE may map to several controls (e.g. broken access control touches PCI
access-control *and* GDPR confidentiality) — that fan-out is intentional.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Requirement(StrEnum):
    """Scan coverage a control needs before "no findings" means anything.

    A control whose requirement was not met in this scan is reported as
    *not assessed* rather than *no issues observed* — see ``model.py``.
    """

    #: The scan sent payloads (active checks ran). Injection, SSRF, access-control
    #: and authentication weaknesses are only ever found by probing.
    ACTIVE = "active"
    #: The scan had a working session. Anything behind a login — access control,
    #: session handling, authentication logic — is untested without one.
    AUTHENTICATED = "authenticated"
    #: JavaScript rendering was on. DOM-side weaknesses (DOM XSS, client-side
    #: integrity, WebSocket use) only exist once the client has executed.
    DYNAMIC = "dynamic"


@dataclass(frozen=True)
class Control:
    """One requirement/criterion within a framework.

    ``requires`` — coverage that must have been present for a clean result to be
    reported as "no issues observed"; any unmet entry makes the control *not
    assessed*. ``partial`` — coverage that widens the assessment but is not needed
    to assess the control at all; an unmet entry is rendered as a caveat only.
    """

    id: str
    title: str
    cwes: frozenset[str]
    requires: frozenset[Requirement] = field(default_factory=frozenset)
    partial: frozenset[Requirement] = field(default_factory=frozenset)


#: Every framework here is assessed the same way: a DAST scan of the web surface.
#: The wording is deliberate — a clean HIPAA table is not HIPAA compliance.
DEFAULT_SCOPE_NOTE = (
    "Scope: technical web-surface controls only, as observable by dynamic testing. "
    "Not an assessment of policy, process, physical or organisational controls, and "
    "not a compliance determination."
)


@dataclass(frozen=True)
class Standard:
    key: str
    name: str
    note: str
    controls: tuple[Control, ...]
    scope_note: str = DEFAULT_SCOPE_NOTE

    def control_for_cwe(self, cwe: str) -> list[Control]:
        return [c for c in self.controls if cwe in c.cwes]

    @property
    def mapped_cwes(self) -> frozenset[str]:
        out: set[str] = set()
        for c in self.controls:
            out |= c.cwes
        return frozenset(out)


# CWEs whose weakness lives in the client: only observable with JavaScript rendered.
_CLIENT_SIDE_CWES = frozenset({"CWE-79", "CWE-353", "CWE-1021", "CWE-346"})


def _c(
    id_: str,
    title: str,
    *cwes: str,
    requires: tuple[Requirement, ...] = (),
) -> Control:
    cwe_set = frozenset(cwes)
    partial: set[Requirement] = set()
    # A control that touches client-side CWEs is only fully assessed with JS
    # rendering; it is still *assessed* without it (its server-side CWEs were
    # tested), so this is a caveat, not a hard requirement.
    if cwe_set & _CLIENT_SIDE_CWES:
        partial.add(Requirement.DYNAMIC)
    # Likewise a control mixing passive and probed CWEs is partially assessed by a
    # passive-only scan.
    if cwe_set & _ACTIVE_CWES and Requirement.ACTIVE not in requires:
        partial.add(Requirement.ACTIVE)
    return Control(
        id=id_, title=title, cwes=cwe_set,
        requires=frozenset(requires), partial=frozenset(partial - set(requires)),
    )


# --- CWE groupings reused across frameworks (defined once, referenced below) ----
# Injection-family CWEs this scanner emits.
_INJECTION = (
    "CWE-89",  # SQL injection
    "CWE-943",  # NoSQL / improper neutralization in a data query
    "CWE-78",  # OS command injection
    "CWE-90",  # LDAP injection
    "CWE-643",  # XPath injection
    "CWE-1336",  # server-side template injection
    "CWE-113",  # HTTP response splitting / CRLF
    "CWE-611",  # XML external entity (XXE)
    "CWE-79",  # cross-site scripting
    "CWE-94",  # code injection (PHP / JavaScript eval)
    "CWE-98",  # remote file inclusion
    "CWE-235",  # improper handling of duplicate parameters (HPP)
    "CWE-93",  # CRLF into mail headers
    "CWE-1427",  # prompt injection into an LLM
)
# IDOR/BOLA, CSRF, path traversal, mass assignment, excessive data exposure (BOPLA),
# business-logic errors, single-use action not enforced (coupon reuse).
# Authorization bypass and vertical privilege escalation (CWE-284 / CWE-269) mapped to
# no control at all, so every framework read "no issues" beside them.
_ACCESS_CONTROL = ("CWE-639", "CWE-352", "CWE-22", "CWE-915", "CWE-213", "CWE-840", "CWE-837",
                   "CWE-284", "CWE-269")
# cleartext transport, insecure cookie, weak TLS protocol/cipher.
_CRYPTO_TRANSIT = ("CWE-319", "CWE-614", "CWE-327", "CWE-295")  # + untrusted certificate
_MISCONFIG = (
    "CWE-16",  # configuration
    "CWE-693",  # protection mechanism failure (missing security headers)
    "CWE-942",  # permissive CORS
    "CWE-1021",  # clickjacking / improper frame restriction
    "CWE-353",  # missing integrity check (SRI)
    "CWE-350",  # reliance on reverse DNS / host-header trust
    "CWE-346",  # origin validation error (Cross-Site WebSocket Hijacking)
    "CWE-345",  # data authenticity not verified (postMessage origin)
    "CWE-388",  # unhandled errors (malformed input, API 5xx)
    "CWE-650",  # write methods trusted at the server
    "CWE-1059",  # an old API version left reachable (inventory)
)
_INFO_EXPOSURE = (
    "CWE-200",  # exposure of sensitive information
    "CWE-209",  # error-message information leak
    "CWE-538",  # file/directory information exposure
    "CWE-548",  # directory listing / autoindex
    "CWE-598",  # information exposure through query string
    "CWE-615",  # information exposure through comments
    "CWE-525",  # sensitive response cacheable by the browser
    "CWE-922",  # secrets in client-side storage
    "CWE-668",  # a service exposed to the wrong network
)
_SSRF_REDIRECT = ("CWE-918", "CWE-601")  # SSRF, open redirect
_COMPONENTS = ("CWE-1035",)  # vulnerable/outdated components
_UPLOAD = ("CWE-434",)  # unrestricted file upload
_DESERIALIZE = ("CWE-502",)  # insecure deserialization / serialized object exposure
# JWT bypass, weak token expiry, user enumeration, default creds, missing lockout,
# session fixation.
_AUTH = ("CWE-347", "CWE-613", "CWE-204", "CWE-1392", "CWE-307", "CWE-384", "CWE-306",
         "CWE-330", "CWE-521", "CWE-640")  # + token randomness, password policy, reset

# CWEs that are only ever found by sending payloads (active checks).
_ACTIVE_CWES = frozenset(
    (*_INJECTION, *_ACCESS_CONTROL, *_SSRF_REDIRECT, *_UPLOAD, *_DESERIALIZE, *_AUTH)
)
# Requirement shorthands for the tables below.
_ACT = (Requirement.ACTIVE,)
_ACT_AUTH = (Requirement.ACTIVE, Requirement.AUTHENTICATED)


# ---------------------------------------------------------------- PCI DSS 4.0 ---
PCI_DSS = Standard(
    key="pci-dss",
    name="PCI DSS 4.0",
    note="Payment Card Industry Data Security Standard v4.0. Requirement mapping is "
    "advisory; a passing scan does not by itself establish PCI compliance.",
    scope_note=(
        "Scope: technical web-surface controls only, as observable by dynamic "
        "testing. A clean table is not a PCI DSS compliance determination — policy, "
        "process and organisational controls are out of scope of a scan."
    ),
    controls=(
        _c("6.2.4", "Software engineering techniques to prevent injection & scripting attacks",
           *_INJECTION, *_DESERIALIZE,
           requires=_ACT),
        _c("6.4.2", "Protection of public-facing web applications against request forgery",
           *_SSRF_REDIRECT, "CWE-444",
           requires=_ACT),
        _c("4.2.1", "Strong cryptography during transmission of cardholder data",
           *_CRYPTO_TRANSIT),
        _c("2.2", "Secure configuration of system components",
           *_MISCONFIG),
        _c("6.3.1", "Identify and manage vulnerabilities in bespoke and third-party software",
           *_COMPONENTS),
        _c("7.1", "Restrict access to system components and data by business need-to-know",
           *_ACCESS_CONTROL,
           requires=_ACT_AUTH),
        _c("8.3", "Strong authentication for users and administrators",
           *_AUTH,
           requires=_ACT_AUTH),
        _c("3.1", "Prevent unintended exposure of stored/returned account data",
           *_INFO_EXPOSURE, *_UPLOAD),
    ),
)

# --------------------------------------------------- HIPAA Security Rule (§164) --
HIPAA = Standard(
    key="hipaa",
    name="HIPAA Security Rule",
    note="45 CFR Part 164 Subpart C. Technical-safeguard mapping is advisory and "
    "addresses ePHI exposure risks a web scan can observe.",
    scope_note=(
        "Scope: technical web-surface controls only, as observable by dynamic "
        "testing. A clean table is not a HIPAA compliance determination — policy, "
        "process and organisational controls are out of scope of a scan."
    ),
    controls=(
        _c("164.312(a)(1)", "Access control — restrict ePHI to authorized users",
           *_ACCESS_CONTROL,
           requires=_ACT_AUTH),
        _c("164.312(e)(1)", "Transmission security — guard ePHI in transit",
           *_CRYPTO_TRANSIT, "CWE-942", "CWE-1021", "CWE-350"),
        _c("164.312(c)(1)", "Integrity — protect ePHI from improper alteration",
           *_INJECTION, *_SSRF_REDIRECT, "CWE-353", *_UPLOAD, *_DESERIALIZE,
           requires=_ACT),
        _c("164.312(d)", "Person or entity authentication — verify who is requesting access",
           *_AUTH,
           requires=_ACT_AUTH),
        _c("164.308(a)(1)", "Security management — risk analysis of exposure & misconfig",
           *_INFO_EXPOSURE, "CWE-16", "CWE-693", *_COMPONENTS),
    ),
)

# --------------------------------------------- SOC 2 (Trust Services Criteria) --
SOC2 = Standard(
    key="soc2",
    name="SOC 2 (Trust Services Criteria)",
    note="AICPA TSC 2017 (rev.). Findings are mapped to common-criteria references; "
    "SOC 2 attestation additionally requires operating-effectiveness evidence.",
    scope_note=(
        "Scope: technical web-surface controls only, as observable by dynamic "
        "testing. A clean table is not a SOC 2 compliance determination — policy, "
        "process and organisational controls are out of scope of a scan."
    ),
    controls=(
        _c("CC6.1", "Logical access controls restrict unauthorized access",
           *_ACCESS_CONTROL, *_AUTH,
           requires=_ACT_AUTH),
        _c("CC6.6", "Boundary protection & secure transmission of data",
           *_CRYPTO_TRANSIT, *_SSRF_REDIRECT, "CWE-942", "CWE-1021", "CWE-350"),
        _c("CC6.7", "Prevent unauthorized disclosure of information",
           *_INFO_EXPOSURE, *_UPLOAD),
        _c("CC7.1", "Detect configuration vulnerabilities & vulnerable components",
           "CWE-16", "CWE-693", "CWE-353", *_COMPONENTS),
        _c("CC8.1", "Application input handling prevents injection & scripting",
           *_INJECTION, *_DESERIALIZE,
           requires=_ACT),
    ),
)

# ------------------------------------------------------ GDPR (Art. 32 security) --
GDPR = Standard(
    key="gdpr",
    name="GDPR (Art. 32)",
    note="EU 2016/679 Article 32 — security of processing. Findings indicate risks to "
    "the confidentiality/integrity of personal data; not a lawful-basis assessment.",
    scope_note=(
        "Scope: technical web-surface controls only, as observable by dynamic "
        "testing. A clean table is not a GDPR compliance determination — policy, "
        "process and organisational controls are out of scope of a scan."
    ),
    controls=(
        _c("Art.32(1)(a)", "Encryption of personal data in transit",
           *_CRYPTO_TRANSIT),
        _c("Art.32(1)(b)-C", "Ensure ongoing confidentiality of processing systems",
           *_INJECTION, *_SSRF_REDIRECT, *_ACCESS_CONTROL, *_INFO_EXPOSURE, *_UPLOAD,
           requires=_ACT),
        _c("Art.32(1)(b)-I", "Ensure ongoing integrity of processing systems",
           "CWE-352", "CWE-353", "CWE-113", "CWE-1336", "CWE-942", "CWE-350",
           "CWE-1021", "CWE-614", "CWE-1004", "CWE-1275", *_AUTH, *_DESERIALIZE),
        _c("Art.32(1)(d)", "Process for regularly testing & assessing security",
           "CWE-16", "CWE-693", *_COMPONENTS),
    ),
)

# ------------------------------------------------- OWASP Top 10 (2021) mapping --
OWASP_TOP10 = Standard(
    key="owasp-top10",
    name="OWASP Top 10 (2021)",
    note="Findings grouped by OWASP Top 10 2021 category via CWE mapping.",
    scope_note=(
        "Scope: technical web-surface controls only, as observable by dynamic "
        "testing. A clean table is not a OWASP Top 10 compliance determination — policy, "
        "process and organisational controls are out of scope of a scan."
    ),
    # Each emitted CWE is filed where OWASP's Top 10:2021 CWE lists put it.
    # tests/test_mapping_coverage.py fails if the scanner emits a CWE none lists.
    # Two choices go by the category's text rather than its list, and say so below.
    controls=(
        _c("A01", "Broken Access Control",
           "CWE-639", "CWE-352", "CWE-22", "CWE-601", "CWE-538", "CWE-540", "CWE-598",
           "CWE-942", "CWE-350", "CWE-284", "CWE-200", "CWE-548", "CWE-668", "CWE-922",
           # OWASP's list files CWE-269 under A04, but A01 names "elevation of
           # privilege", which is what vertical-privilege-escalation found. Without it
           # A01 read "No issues observed" beside that finding.
           "CWE-269",
           requires=_ACT_AUTH),
        _c("A02", "Cryptographic Failures",
           "CWE-319", "CWE-614", "CWE-347", "CWE-327", "CWE-330"),
        _c("A03", "Injection",
           "CWE-89", "CWE-79", "CWE-78", "CWE-90", "CWE-643", "CWE-943",
           "CWE-1336", "CWE-113", "CWE-611", "CWE-93", "CWE-94", "CWE-98",
           # Not in the 2021 list (LLMs post-date it); prompt injection is an injection.
           "CWE-1427",
           requires=_ACT),
        _c("A04", "Insecure Design",
           "CWE-434", "CWE-213", "CWE-235", "CWE-525", "CWE-650", "CWE-840",
           # Not in the 2021 list: missing resource limits and a single-use action
           # not enforced are design flaws, like business logic (CWE-840).
           "CWE-770", "CWE-837",
           requires=_ACT),
        _c("A05", "Security Misconfiguration",
           "CWE-16", "CWE-693", "CWE-1021", "CWE-209", "CWE-444", "CWE-1004", "CWE-1275",
           # Unhandled errors, comments left in markup and an old API version left
           # reachable are configuration of what is deployed.
           "CWE-388", "CWE-615", "CWE-1059"),
        _c("A06", "Vulnerable and Outdated Components", "CWE-1035"),
        _c("A07", "Identification and Authentication Failures",
           "CWE-613", "CWE-204", "CWE-1392", "CWE-307", "CWE-384",
           "CWE-295", "CWE-306", "CWE-346", "CWE-521", "CWE-640",
           requires=_ACT_AUTH),
        _c("A08", "Software and Data Integrity Failures", "CWE-353", *_DESERIALIZE,
           "CWE-345", "CWE-915",
           requires=_ACT),
        _c("A10", "Server-Side Request Forgery", "CWE-918",
           requires=_ACT),
    ),
)

# ------------------------------------------ OWASP API Security Top 10 (2023) ----
OWASP_API_TOP10 = Standard(
    key="owasp-api-top10",
    name="OWASP API Security Top 10 (2023)",
    note="API-oriented grouping; most relevant where the scan covered API endpoints "
    "(e.g. via the OpenAPI importer).",
    scope_note=(
        "Scope: technical web-surface controls only, as observable by dynamic "
        "testing. A clean table is not a OWASP API Top 10 compliance determination — policy, "
        "process and organisational controls are out of scope of a scan."
    ),
    controls=(
        _c("API1", "Broken Object Level Authorization", "CWE-639",
           requires=_ACT_AUTH),
        _c("API2", "Broken Authentication", *_AUTH,
           requires=_ACT_AUTH),
        _c("API3", "Broken Object Property Level Authorization", "CWE-200", "CWE-598"),
        _c("API4", "Unrestricted Resource Consumption", "CWE-770"),
        _c("API5", "Broken Function Level Authorization", "CWE-639", "CWE-352",
           requires=_ACT_AUTH),
        _c("API7", "Server-Side Request Forgery", "CWE-918",
           requires=_ACT),
        _c("API8", "Security Misconfiguration",
           "CWE-16", "CWE-693", "CWE-942", "CWE-319", "CWE-1021", "CWE-614",
           "CWE-1004", "CWE-1275", "CWE-353", "CWE-209", "CWE-611", "CWE-79", "CWE-350"),
        _c("API10", "Unsafe Consumption / injection at integration boundaries",
           "CWE-89", "CWE-78", "CWE-943", "CWE-90", "CWE-643", "CWE-113",
           "CWE-1336", "CWE-434", "CWE-22", "CWE-601", *_DESERIALIZE,
           requires=_ACT),
    ),
)


def _scope(name: str) -> str:
    return (
        "Scope: technical web-surface controls only, as observable by dynamic "
        f"testing. A clean table is not a {name} compliance determination — policy, "
        "process and organisational controls are out of scope of a scan."
    )


# --------------------------------------------- ISO/IEC 27001:2022 Annex A ------
# Only Annex A controls a web scan can produce evidence for. The organisational,
# people and physical themes (A.5 bar access control and privacy, A.6, A.7) have
# no row: leaving them out says "not tested", a row with no CWEs would say "clean".
ISO_27001 = Standard(
    key="iso-27001",
    name="ISO/IEC 27001:2022 Annex A",
    note="Technological and access controls of ISO/IEC 27001:2022 Annex A that a web "
    "scan can evidence. Supports a risk assessment or an auditor's sampling; it is not "
    "a certification finding.",
    scope_note=_scope("ISO/IEC 27001"),
    controls=(
        _c("A.5.15", "Access control", *_ACCESS_CONTROL,
           requires=_ACT_AUTH),
        _c("A.5.34", "Privacy and protection of PII",
           "CWE-200", "CWE-213", "CWE-598", "CWE-922", "CWE-525"),
        _c("A.8.5", "Secure authentication", *_AUTH,
           requires=_ACT_AUTH),
        _c("A.8.8", "Management of technical vulnerabilities", *_COMPONENTS),
        _c("A.8.9", "Configuration management", *_MISCONFIG, "CWE-1004", "CWE-1275", "CWE-444"),
        _c("A.8.12", "Data leakage prevention", *_INFO_EXPOSURE, "CWE-213"),
        _c("A.8.20", "Networks security", "CWE-668", "CWE-918"),
        _c("A.8.24", "Use of cryptography", *_CRYPTO_TRANSIT, "CWE-330", "CWE-347"),
        _c("A.8.26", "Application security requirements",
           "CWE-352", "CWE-345", "CWE-346", "CWE-353", "CWE-840", "CWE-837", "CWE-915",
           "CWE-770", "CWE-650"),
        _c("A.8.28", "Secure coding", *_INJECTION, *_DESERIALIZE, *_UPLOAD, *_SSRF_REDIRECT,
           requires=_ACT),
    ),
)

# ------------------------------------------------------ OWASP ASVS 4.0.3 --------
# Chapter level (V1–V14). V1 (architecture) and V10 (malicious code) have no row:
# neither is observable from outside the application.
OWASP_ASVS = Standard(
    key="owasp-asvs",
    name="OWASP ASVS 4.0.3",
    note="Application Security Verification Standard, by chapter. A scan evidences "
    "failures against Level 1 requirements; Levels 2 and 3 need source and design review.",
    scope_note=_scope("OWASP ASVS"),
    controls=(
        _c("V2", "Authentication",
           "CWE-307", "CWE-521", "CWE-640", "CWE-204", "CWE-1392", "CWE-306",
           requires=_ACT),
        _c("V3", "Session Management",
           "CWE-613", "CWE-384", "CWE-614", "CWE-1004", "CWE-1275", "CWE-330", "CWE-347"),
        _c("V4", "Access Control",
           "CWE-639", "CWE-284", "CWE-269", "CWE-352", "CWE-915",
           requires=_ACT_AUTH),
        _c("V5", "Validation, Sanitization and Encoding",
           *_INJECTION, *_DESERIALIZE, "CWE-601",
           requires=_ACT),
        _c("V6", "Stored Cryptography", "CWE-330"),
        _c("V7", "Error Handling and Logging", "CWE-209", "CWE-388"),
        _c("V8", "Data Protection",
           "CWE-200", "CWE-213", "CWE-525", "CWE-598", "CWE-922"),
        _c("V9", "Communication", "CWE-319", "CWE-327", "CWE-295"),
        _c("V11", "Business Logic", "CWE-840", "CWE-837", "CWE-770",
           requires=_ACT),
        _c("V12", "Files and Resources", "CWE-22", "CWE-434", "CWE-98", "CWE-918",
           requires=_ACT),
        _c("V13", "API and Web Service", "CWE-650", "CWE-1059"),
        _c("V14", "Configuration",
           "CWE-16", "CWE-693", "CWE-942", "CWE-1021", "CWE-353", "CWE-350", "CWE-548",
           "CWE-538", "CWE-540", "CWE-615", "CWE-1035", "CWE-444", "CWE-668", "CWE-345",
           "CWE-346"),
    ),
)

# ------------------------------------------------ NIST SP 800-53 Rev. 5 ---------
NIST_800_53 = Standard(
    key="nist-800-53",
    name="NIST SP 800-53 Rev. 5",
    note="Security and privacy controls, at control level, for the AC, IA, CM, SC and "
    "SI families a web scan can evidence. Not a control assessment under SP 800-53A.",
    scope_note=_scope("NIST SP 800-53"),
    controls=(
        _c("AC-3", "Access Enforcement",
           "CWE-639", "CWE-284", "CWE-269", "CWE-22", "CWE-915", "CWE-213", "CWE-840", "CWE-837",
           requires=_ACT_AUTH),
        _c("AC-6", "Least Privilege", "CWE-269", "CWE-284",
           requires=_ACT_AUTH),
        _c("AC-7", "Unsuccessful Logon Attempts", "CWE-307",
           requires=_ACT),
        _c("IA-2", "Identification and Authentication (Organizational Users)",
           "CWE-306", "CWE-1392", "CWE-204", "CWE-347",
           requires=_ACT),
        _c("IA-5", "Authenticator Management", "CWE-521", "CWE-640", "CWE-1392",
           requires=_ACT),
        _c("CM-6", "Configuration Settings",
           "CWE-16", "CWE-693", "CWE-1021", "CWE-353", "CWE-345", "CWE-538", "CWE-540",
           "CWE-615", "CWE-1004", "CWE-1275"),
        _c("CM-7", "Least Functionality", "CWE-548", "CWE-650", "CWE-1059", "CWE-668"),
        _c("SC-5", "Denial-of-Service Protection", "CWE-770"),
        _c("SC-7", "Boundary Protection", "CWE-918", "CWE-668", "CWE-942", "CWE-350", "CWE-444"),
        _c("SC-8", "Transmission Confidentiality and Integrity", *_CRYPTO_TRANSIT),
        _c("SC-13", "Cryptographic Protection", "CWE-327", "CWE-330", "CWE-347"),
        _c("SC-23", "Session Authenticity",
           "CWE-384", "CWE-613", "CWE-352", "CWE-1004", "CWE-1275", "CWE-346"),
        _c("SI-2", "Flaw Remediation", *_COMPONENTS),
        _c("SI-10", "Information Input Validation",
           *_INJECTION, *_DESERIALIZE, *_UPLOAD, "CWE-601",
           requires=_ACT),
        _c("SI-11", "Error Handling", "CWE-209", "CWE-388"),
        _c("SI-15", "Information Output Filtering",
           "CWE-200", "CWE-213", "CWE-598", "CWE-615", "CWE-525", "CWE-922"),
    ),
)

# ----------------------------------------------- CWE Top 25 (2025) --------------
# Ranked as MITRE published it (cwe.mitre.org/top25, 2025 list). A row lists the
# entry's own CWE, plus a child CWE only where the scanner reports the narrower one
# (SSTI CWE-1336 under code injection CWE-94; privilege management CWE-269 under
# access control CWE-284). Entries a web scan cannot test, the memory-safety ones
# (787, 416, 125, 120, 476, 121, 122), and ones no check reports under that CWE
# (862, 863, 20, 77), have no row, so they read as not tested rather than clean.
CWE_TOP25 = Standard(
    key="cwe-top25",
    name="CWE Top 25 (2025)",
    note="MITRE's 2025 CWE Top 25 Most Dangerous Software Weaknesses, by rank. Entries "
    "a dynamic web scan cannot test (memory safety) or does not report are left out.",
    scope_note=(
        "Scope: technical web-surface controls only: the Top 25 entries a dynamic web "
        "scan can test. A clean table means no listed weakness was observed, not that "
        "the application is free of them."
    ),
    controls=(
        _c("#1 CWE-79", "Cross-site Scripting", "CWE-79", requires=_ACT),
        _c("#2 CWE-89", "SQL Injection", "CWE-89", requires=_ACT),
        _c("#3 CWE-352", "Cross-Site Request Forgery", "CWE-352", requires=_ACT),
        _c("#6 CWE-22", "Path Traversal", "CWE-22", requires=_ACT),
        _c("#9 CWE-78", "OS Command Injection", "CWE-78", requires=_ACT),
        _c("#10 CWE-94", "Code Injection", "CWE-94", "CWE-1336", requires=_ACT),
        _c("#12 CWE-434", "Unrestricted Upload of File with Dangerous Type", "CWE-434",
           requires=_ACT),
        _c("#15 CWE-502", "Deserialization of Untrusted Data", "CWE-502", requires=_ACT),
        _c("#19 CWE-284", "Improper Access Control", "CWE-284", "CWE-269",
           requires=_ACT_AUTH),
        _c("#20 CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor",
           "CWE-200"),
        _c("#21 CWE-306", "Missing Authentication for Critical Function", "CWE-306",
           requires=_ACT),
        _c("#22 CWE-918", "Server-Side Request Forgery", "CWE-918", requires=_ACT),
        _c("#24 CWE-639", "Authorization Bypass Through User-Controlled Key", "CWE-639",
           requires=_ACT_AUTH),
        _c("#25 CWE-770", "Allocation of Resources Without Limits or Throttling", "CWE-770"),
    ),
)


STANDARDS: dict[str, Standard] = {
    s.key: s
    for s in (PCI_DSS, HIPAA, SOC2, GDPR, ISO_27001, NIST_800_53, OWASP_TOP10, OWASP_API_TOP10,
              OWASP_ASVS, CWE_TOP25)
}


def standard_keys() -> list[str]:
    """All supported framework keys, in presentation order."""
    return list(STANDARDS.keys())
