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

from dataclasses import dataclass


@dataclass(frozen=True)
class Control:
    """One requirement/criterion within a framework."""

    id: str
    title: str
    cwes: frozenset[str]


@dataclass(frozen=True)
class Standard:
    key: str
    name: str
    note: str
    controls: tuple[Control, ...]

    def control_for_cwe(self, cwe: str) -> list[Control]:
        return [c for c in self.controls if cwe in c.cwes]

    @property
    def mapped_cwes(self) -> frozenset[str]:
        out: set[str] = set()
        for c in self.controls:
            out |= c.cwes
        return frozenset(out)


def _c(id_: str, title: str, *cwes: str) -> Control:
    return Control(id=id_, title=title, cwes=frozenset(cwes))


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
)
# IDOR/BOLA, CSRF, path traversal, mass assignment, excessive data exposure (BOPLA),
# business-logic errors.
_ACCESS_CONTROL = ("CWE-639", "CWE-352", "CWE-22", "CWE-915", "CWE-213", "CWE-840")
# cleartext transport, insecure cookie, weak TLS protocol/cipher.
_CRYPTO_TRANSIT = ("CWE-319", "CWE-614", "CWE-327")
_MISCONFIG = (
    "CWE-16",  # configuration
    "CWE-693",  # protection mechanism failure (missing security headers)
    "CWE-942",  # permissive CORS
    "CWE-1021",  # clickjacking / improper frame restriction
    "CWE-353",  # missing integrity check (SRI)
    "CWE-350",  # reliance on reverse DNS / host-header trust
    "CWE-346",  # origin validation error (Cross-Site WebSocket Hijacking)
)
_INFO_EXPOSURE = (
    "CWE-200",  # exposure of sensitive information
    "CWE-209",  # error-message information leak
    "CWE-538",  # file/directory information exposure
    "CWE-548",  # directory listing / autoindex
    "CWE-598",  # information exposure through query string
    "CWE-615",  # information exposure through comments
)
_SSRF_REDIRECT = ("CWE-918", "CWE-601")  # SSRF, open redirect
_COMPONENTS = ("CWE-1035",)  # vulnerable/outdated components
_UPLOAD = ("CWE-434",)  # unrestricted file upload
_DESERIALIZE = ("CWE-502",)  # insecure deserialization / serialized object exposure
# JWT bypass, weak token expiry, user enumeration, default creds, missing lockout,
# session fixation.
_AUTH = ("CWE-347", "CWE-613", "CWE-204", "CWE-1392", "CWE-307", "CWE-384")


# ---------------------------------------------------------------- PCI DSS 4.0 ---
PCI_DSS = Standard(
    key="pci-dss",
    name="PCI DSS 4.0",
    note="Payment Card Industry Data Security Standard v4.0. Requirement mapping is "
    "advisory; a passing scan does not by itself establish PCI compliance.",
    controls=(
        _c("6.2.4", "Software engineering techniques to prevent injection & scripting attacks",
           *_INJECTION, *_DESERIALIZE),
        _c("6.4.2", "Protection of public-facing web applications against request forgery",
           *_SSRF_REDIRECT, "CWE-444"),
        _c("4.2.1", "Strong cryptography during transmission of cardholder data",
           *_CRYPTO_TRANSIT),
        _c("2.2", "Secure configuration of system components",
           *_MISCONFIG),
        _c("6.3.1", "Identify and manage vulnerabilities in bespoke and third-party software",
           *_COMPONENTS),
        _c("7.1", "Restrict access to system components and data by business need-to-know",
           *_ACCESS_CONTROL),
        _c("8.3", "Strong authentication for users and administrators",
           *_AUTH),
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
    controls=(
        _c("164.312(a)(1)", "Access control — restrict ePHI to authorized users",
           *_ACCESS_CONTROL),
        _c("164.312(e)(1)", "Transmission security — guard ePHI in transit",
           *_CRYPTO_TRANSIT, "CWE-942", "CWE-1021", "CWE-350"),
        _c("164.312(c)(1)", "Integrity — protect ePHI from improper alteration",
           *_INJECTION, *_SSRF_REDIRECT, "CWE-353", *_UPLOAD, *_DESERIALIZE),
        _c("164.312(d)", "Person or entity authentication — verify who is requesting access",
           *_AUTH),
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
    controls=(
        _c("CC6.1", "Logical access controls restrict unauthorized access",
           *_ACCESS_CONTROL, *_AUTH),
        _c("CC6.6", "Boundary protection & secure transmission of data",
           *_CRYPTO_TRANSIT, *_SSRF_REDIRECT, "CWE-942", "CWE-1021", "CWE-350"),
        _c("CC6.7", "Prevent unauthorized disclosure of information",
           *_INFO_EXPOSURE, *_UPLOAD),
        _c("CC7.1", "Detect configuration vulnerabilities & vulnerable components",
           "CWE-16", "CWE-693", "CWE-353", *_COMPONENTS),
        _c("CC8.1", "Application input handling prevents injection & scripting",
           *_INJECTION, *_DESERIALIZE),
    ),
)

# ------------------------------------------------------ GDPR (Art. 32 security) --
GDPR = Standard(
    key="gdpr",
    name="GDPR (Art. 32)",
    note="EU 2016/679 Article 32 — security of processing. Findings indicate risks to "
    "the confidentiality/integrity of personal data; not a lawful-basis assessment.",
    controls=(
        _c("Art.32(1)(a)", "Encryption of personal data in transit",
           *_CRYPTO_TRANSIT),
        _c("Art.32(1)(b)-C", "Ensure ongoing confidentiality of processing systems",
           *_INJECTION, *_SSRF_REDIRECT, *_ACCESS_CONTROL, *_INFO_EXPOSURE, *_UPLOAD),
        _c("Art.32(1)(b)-I", "Ensure ongoing integrity of processing systems",
           "CWE-352", "CWE-353", "CWE-113", "CWE-1336", "CWE-942", "CWE-350",
           "CWE-1021", "CWE-614", *_AUTH, *_DESERIALIZE),
        _c("Art.32(1)(d)", "Process for regularly testing & assessing security",
           "CWE-16", "CWE-693", *_COMPONENTS),
    ),
)

# ------------------------------------------------- OWASP Top 10 (2021) mapping --
OWASP_TOP10 = Standard(
    key="owasp-top10",
    name="OWASP Top 10 (2021)",
    note="Findings grouped by OWASP Top 10 2021 category via CWE mapping.",
    controls=(
        _c("A01", "Broken Access Control",
           "CWE-639", "CWE-352", "CWE-22", "CWE-601", "CWE-538", "CWE-598",
           "CWE-942", "CWE-350"),
        _c("A02", "Cryptographic Failures", "CWE-319", "CWE-614", "CWE-347", "CWE-327"),
        _c("A03", "Injection",
           "CWE-89", "CWE-79", "CWE-78", "CWE-90", "CWE-643", "CWE-943",
           "CWE-1336", "CWE-113", "CWE-611"),
        _c("A04", "Insecure Design", "CWE-434"),
        _c("A05", "Security Misconfiguration",
           "CWE-16", "CWE-693", "CWE-1021", "CWE-209", "CWE-444"),
        _c("A06", "Vulnerable and Outdated Components", "CWE-1035"),
        _c("A07", "Identification and Authentication Failures",
           "CWE-613", "CWE-204", "CWE-1392", "CWE-307", "CWE-384"),
        _c("A08", "Software and Data Integrity Failures", "CWE-353", *_DESERIALIZE),
        _c("A10", "Server-Side Request Forgery", "CWE-918"),
    ),
)

# ------------------------------------------ OWASP API Security Top 10 (2023) ----
OWASP_API_TOP10 = Standard(
    key="owasp-api-top10",
    name="OWASP API Security Top 10 (2023)",
    note="API-oriented grouping; most relevant where the scan covered API endpoints "
    "(e.g. via the OpenAPI importer).",
    controls=(
        _c("API1", "Broken Object Level Authorization", "CWE-639"),
        _c("API2", "Broken Authentication", *_AUTH),
        _c("API3", "Broken Object Property Level Authorization", "CWE-200", "CWE-598"),
        _c("API4", "Unrestricted Resource Consumption", "CWE-770"),
        _c("API5", "Broken Function Level Authorization", "CWE-639", "CWE-352"),
        _c("API7", "Server-Side Request Forgery", "CWE-918"),
        _c("API8", "Security Misconfiguration",
           "CWE-16", "CWE-693", "CWE-942", "CWE-319", "CWE-1021", "CWE-614",
           "CWE-353", "CWE-209", "CWE-611", "CWE-79", "CWE-350"),
        _c("API10", "Unsafe Consumption / injection at integration boundaries",
           "CWE-89", "CWE-78", "CWE-943", "CWE-90", "CWE-643", "CWE-113",
           "CWE-1336", "CWE-434", "CWE-22", "CWE-601", *_DESERIALIZE),
    ),
)


STANDARDS: dict[str, Standard] = {
    s.key: s
    for s in (PCI_DSS, HIPAA, SOC2, GDPR, OWASP_TOP10, OWASP_API_TOP10)
}


def standard_keys() -> list[str]:
    """All supported framework keys, in presentation order."""
    return list(STANDARDS.keys())
