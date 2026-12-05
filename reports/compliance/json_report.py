"""Machine-readable JSON serialization of a :class:`ComplianceReport`."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .model import ComplianceReport


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt is not None else None


def to_compliance_json(report: ComplianceReport) -> dict[str, Any]:
    scan = report.scan
    cov = report.coverage
    return {
        "tool": {"name": scan.tool_name, "version": scan.tool_version},
        "branding": scan.branding(),
        "scan": {
            "id": scan.scan_id,
            "target": scan.target,
            "seed_url": scan.seed_url,
            "status": scan.status,
            "completeness": scan.completeness.to_dict(),
            # Findings triage closed, by verdict: mapped to no control.
            "triaged_out": scan.triaged_out(),
            "started_at": _iso(scan.started_at),
            "finished_at": _iso(scan.finished_at),
            "generated_at": _iso(scan.generated_at),
        },
        "disclaimer": (
            "Advisory mapping. DAST evidences weaknesses; a control with no findings is "
            "'no issues observed', not proof of compliance. A control the scan could not "
            "test is 'not_assessed', not clean."
        ),
        "coverage": {
            "active": cov.active,
            "authenticated": cov.authenticated,
            "dynamic": cov.dynamic,
            "profile": cov.profile,
            "policy": cov.policy_name or None,
            "policy_checks": sorted(cov.policy_checks) if cov.policy_checks is not None else None,
            "warnings": list(cov.warnings),
            "incomplete": cov.incomplete or None,
        },
        "attestation": {
            "scope_rules": scan.scope_rules,
            "authorizations": scan.authorizations,
            "recorded_at": scan.attestation_recorded_at,
            "statement": scan.attestation_statement,
        },
        "standards": [
            {
                "key": sr.standard.key,
                "name": sr.standard.name,
                "note": sr.standard.note,
                "scope_note": sr.standard.scope_note,
                "summary": sr.summary(),
                "controls": [
                    {
                        "id": cr.control.id,
                        "title": cr.control.title,
                        "status": str(cr.status),
                        "requires": sorted(str(r) for r in cr.control.requires),
                        "not_assessed_reasons": list(cr.not_assessed_reasons),
                        "coverage_caveats": list(cr.coverage_caveats),
                        "worst_severity": (
                            str(cr.worst_severity) if cr.worst_severity else None
                        ),
                        "findings": [
                            {
                                "check_id": f.check_id,
                                "fingerprint": f.fingerprint,
                                "title": f.title,
                                "severity": str(f.severity),
                                "cvss_score": f.cvss_score,
                                "cvss_vector": f.cvss_vector,
                                "cwe": f.cwe,
                                "target_url": f.target_url,
                            }
                            for f in cr.findings
                        ],
                    }
                    for cr in sr.controls
                ],
                "unmapped_findings": [
                    {"title": f.title, "cwe": f.cwe, "severity": str(f.severity)}
                    for f in sr.unmapped
                ],
            }
            for sr in report.standards
        ],
    }
