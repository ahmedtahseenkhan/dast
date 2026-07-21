"""JSON report — the machine-readable, lossless representation of a scan."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .model import ScanReport


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt is not None else None


def to_json(report: ScanReport) -> dict[str, Any]:
    return {
        "tool": {"name": report.tool_name, "version": report.tool_version},
        "scan": {
            "id": report.scan_id,
            "target": report.target,
            "seed_url": report.seed_url,
            "status": report.status,
            "started_at": _iso(report.started_at),
            "finished_at": _iso(report.finished_at),
            "generated_at": _iso(report.generated_at),
        },
        "authorization": {
            "scope_rules": report.scope_rules,
            "authorizations": report.authorizations,
        },
        "stats": report.stats,
        "summary": report.summary(),
        "findings": [
            {
                "check_id": f.check_id,
                "title": f.title,
                "severity": str(f.severity),
                "confidence": f.confidence,
                "cwe": f.cwe,
                "owasp": f.owasp,
                "target_url": f.target_url,
                "param": f.param,
                "location": f.location,
                "method": f.method,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "verified": f.verified,
            }
            for f in report.findings_sorted()
        ],
    }
