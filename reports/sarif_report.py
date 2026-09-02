"""SARIF 2.1.0 report — for CI/code-scanning ingestion (GitHub, etc.)."""

from __future__ import annotations

from typing import Any

from detection import Severity

from .model import SECURITY_SEVERITY, ScanReport

# SARIF has only error/warning/note/none.
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def to_sarif(report: ScanReport) -> dict[str, Any]:
    findings = report.findings_sorted()

    rules: dict[str, dict] = {}
    for f in findings:
        if f.check_id not in rules:
            rules[f.check_id] = {
                "id": f.check_id,
                "name": f.title,
                "properties": {
                    "cwe": f.cwe,
                    "owasp": f.owasp,
                    "stride": [s.label for s in f.stride],
                },
                "helpUri": f"https://cwe.mitre.org/data/definitions/{f.cwe.removeprefix('CWE-')}.html",
            }

    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.check_id,
                "level": _LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.title} (param: {f.param or 'n/a'})"},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": f.target_url}}}
                ],
                "properties": {
                    "cwe": f.cwe,
                    "owasp": f.owasp,
                    "stride": [s.label for s in f.stride],
                    "confidence": f.confidence,
                    "param": f.param,
                    "cvssV3_1_vector": f.cvss_vector,
                    # GitHub code scanning reads security-severity as a CVSS-style
                    # number. Now that we compute a real base score, use it — and
                    # fall back to the severity band only when a finding is unscored,
                    # so an unscored finding is not silently ranked at 0.0.
                    "security-severity": str(
                        f.cvss_score
                        if f.cvss is not None
                        else SECURITY_SEVERITY.get(f.severity, 0.0)
                    ),
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool_name,
                        "version": report.tool_version,
                        "informationUri": "https://example.com/dast",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
