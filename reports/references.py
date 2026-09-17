"""Curated external references for a finding — CWE, OWASP, CVE and check-supplied URLs.

One place builds every outbound link the report formats show, so HTML, SARIF and
JSON never disagree on where a CWE or CVE points. Everything here is pure string
work over the finding's classification and its ``evidence`` dict.

CVE identifiers are *extracted*, not trusted: a check may put them in the evidence
as a list of ids (``"cve_ids"``), a list of dicts (``"cves": [{"cve": ...}]``,
which is what ``known_components`` emits) or a single string. Rather than know
every shape, the values under the CVE-ish keys are searched for the CVE pattern,
which also means a malformed value can never produce a malformed link.
"""

from __future__ import annotations

import json
import re
from typing import Any

from detection import Finding

#: Evidence keys whose values may carry CVE identifiers.
CVE_EVIDENCE_KEYS = ("cves", "cve", "cve_ids", "critical_and_high")
#: Evidence keys whose values may carry reference URLs.
REFERENCE_EVIDENCE_KEYS = ("references", "reference", "refs", "links", "advisory")

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s\"'<>\]\)]+")

OWASP_TOP10_INDEX = "https://owasp.org/www-project-top-ten/"
_OWASP_2021 = {
    "A01": "A01_2021-Broken_Access_Control",
    "A02": "A02_2021-Cryptographic_Failures",
    "A03": "A03_2021-Injection",
    "A04": "A04_2021-Insecure_Design",
    "A05": "A05_2021-Security_Misconfiguration",
    "A06": "A06_2021-Vulnerable_and_Outdated_Components",
    "A07": "A07_2021-Identification_and_Authentication_Failures",
    "A08": "A08_2021-Software_and_Data_Integrity_Failures",
    "A09": "A09_2021-Security_Logging_and_Monitoring_Failures",
    "A10": "A10_2021-Server-Side_Request_Forgery_%28SSRF%29",
}
_OWASP_API_2023 = {
    "API1": "0xa1-broken-object-level-authorization",
    "API2": "0xa2-broken-authentication",
    "API3": "0xa3-broken-object-property-level-authorization",
    "API4": "0xa4-unrestricted-resource-consumption",
    "API5": "0xa5-broken-function-level-authorization",
    "API6": "0xa6-unrestricted-access-to-sensitive-business-flows",
    "API7": "0xa7-server-side-request-forgery",
    "API8": "0xa8-security-misconfiguration",
    "API9": "0xa9-improper-inventory-management",
    "API10": "0xaa-unsafe-consumption-of-apis",
}
_OWASP_CODE_RE = re.compile(r"^\s*(API\d{1,2}|A\d{2})(?::(\d{4}))?", re.IGNORECASE)


def cwe_number(cwe: str | None) -> str:
    """``"CWE-79"`` → ``"79"``; anything that is not a CWE id → ``""``."""
    number = (cwe or "").strip().upper().removeprefix("CWE-").strip()
    return number if number.isdigit() else ""


def cwe_url(cwe: str | None) -> str:
    """MITRE definition page for the CWE, or "" when the id is not a real CWE."""
    number = cwe_number(cwe)
    return f"https://cwe.mitre.org/data/definitions/{number}.html" if number else ""


def owasp_url(owasp: str | None) -> str:
    """The OWASP category page for a label like ``"A03:2021 Injection"`` or
    ``"API1:2023 …"``; the Top 10 index when the label is present but unrecognised;
    "" when there is no label at all."""
    if not owasp or not owasp.strip():
        return ""
    m = _OWASP_CODE_RE.match(owasp)
    if not m:
        return OWASP_TOP10_INDEX
    code = m.group(1).upper()
    if code.startswith("API"):
        slug = _OWASP_API_2023.get(code)
        return (
            f"https://owasp.org/API-Security/editions/2023/en/{slug}/"
            if slug
            else "https://owasp.org/API-Security/"
        )
    slug = _OWASP_2021.get(code)
    return f"https://owasp.org/Top10/{slug}/" if slug else OWASP_TOP10_INDEX


def cve_url(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve_id.upper()}"


def _flatten(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def cve_ids(evidence: dict[str, Any] | None) -> list[str]:
    """Every CVE id under the CVE-ish evidence keys, upper-cased, de-duplicated,
    in first-seen order (``known_components`` sorts worst-first, so that order is
    meaningful and is preserved)."""
    if not evidence:
        return []
    seen: dict[str, None] = {}
    for key in CVE_EVIDENCE_KEYS:
        if key in evidence:
            for m in _CVE_RE.findall(_flatten(evidence[key])):
                seen.setdefault(m.upper())
    return list(seen)


def evidence_references(evidence: dict[str, Any] | None) -> list[str]:
    """``http(s)`` URLs a check attached to the finding, de-duplicated."""
    if not evidence:
        return []
    seen: dict[str, None] = {}
    for key in REFERENCE_EVIDENCE_KEYS:
        if key in evidence:
            for m in _URL_RE.findall(_flatten(evidence[key])):
                seen.setdefault(m.rstrip(".,;"))
    return list(seen)


def finding_references(finding: Finding) -> list[str]:
    """Curated, de-duplicated reference URLs: CWE, OWASP, each CVE, then anything
    the check itself supplied."""
    urls = [cwe_url(finding.cwe), owasp_url(finding.owasp)]
    urls.extend(cve_url(c) for c in cve_ids(finding.evidence))
    urls.extend(evidence_references(finding.evidence))
    return list(dict.fromkeys(u for u in urls if u))
