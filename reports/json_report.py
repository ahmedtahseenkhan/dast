"""JSON report — the machine-readable, lossless representation of a scan."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from detection import Finding
from detection.evidence import to_dict as tx_to_dict

from .diff import to_diff_json
from .executive import build_brief
from .fixes import fixes_for
from .mitre import techniques_for
from .model import ScanReport
from .references import cve_ids, finding_references
from .reproduction import curl_command, reproduction_notes

#: Triage-map keys that are surfaced per finding. Anything else in the map (e.g.
#: internal bookkeeping) is deliberately not exported.
_TRIAGE_KEYS = (
    "status", "note", "assignee", "first_seen", "last_seen", "updated_by", "updated_at",
)


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt is not None else None


def _jsonable(value: Any) -> Any:
    # The repository's triage map carries aware datetimes; the JSON must not.
    return value.isoformat() if isinstance(value, datetime) else value


def _triage_entry(report: ScanReport, f: Finding) -> dict[str, Any] | None:
    entry = report.triage.get(f.fingerprint) if report.triage else None
    if not entry:
        return None
    return {k: _jsonable(entry.get(k)) for k in _TRIAGE_KEYS if k in entry}


def to_json(report: ScanReport) -> dict[str, Any]:
    stack = report.detected_stack()
    doc: dict[str, Any] = {
        "tool": {"name": report.tool_name, "version": report.tool_version},
        "branding": report.branding(),
        "scan": {
            "id": report.scan_id,
            "target": report.target,
            "seed_url": report.seed_url,
            "status": report.status,
            # Whether an empty result here means anything: false for a scan that
            # failed, stopped, lost its session or never reached the target.
            "completeness": report.completeness.to_dict(),
            "started_at": _iso(report.started_at),
            "finished_at": _iso(report.finished_at),
            "generated_at": _iso(report.generated_at),
        },
        "authorization": {
            "scope_rules": report.scope_rules,
            "authorizations": report.authorizations,
            # When these were recorded (the scan's start); null = not recorded then,
            # i.e. what was on file at render time (see ScanReport).
            "recorded_at": report.attestation_recorded_at,
            "statement": report.attestation_statement,
        },
        "stats": report.stats,
        # Technologies the scan detected, each with the evidence it rests on.
        "stack": stack,
        # The management summary (reports/executive.py), as data.
        "executive": build_brief(report).to_dict(),
        # Open findings only: false positives, accepted risks and findings fixed since
        # the scan are counted under triaged_out and still listed below.
        "summary": report.summary(),
        "triaged_out": report.triaged_out(),
        "findings": [
            {
                "check_id": f.check_id,
                # Stable cross-scan identity — the key triage state hangs off.
                "fingerprint": f.fingerprint,
                "title": f.title,
                "severity": str(f.severity),
                # vulnerability | hardening | note (detection/taxonomy.py).
                "kind": f.kind,
                "provenance": f.provenance,
                "observed_at": f.observed_at,
                "edge": (f.evidence or {}).get("edge"),
                # MITRE ATT&CK technique ids (reports/mitre.py); empty when none applies.
                "mitre_attack": [t for t, _ in techniques_for(f.check_id, f.kind)],
                "confidence": f.confidence,
                "cwe": f.cwe,
                "owasp": f.owasp,
                "stride": [s.label for s in f.stride],
                # Empty vector / 0.0 means the check declared no metrics, not that
                # the vulnerability is harmless.
                "cvss_score": f.cvss_score,
                "cvss_vector": f.cvss_vector,
                "cves": cve_ids(f.evidence),
                "references": finding_references(f),
                "target_url": f.target_url,
                "param": f.param,
                "location": f.location,
                "method": f.method,
                "evidence": f.evidence,
                "remediation": f.remediation,
                # Snippets written for the detected stack; [] when none applies.
                "fixes": [x.to_dict() for x in fixes_for(f, stack)],
                "verified": f.verified,
                # Null when the report carries no triage entry for this finding.
                "triage": _triage_entry(report, f),
                # The verdict that keeps it out of the summary, or null if counted.
                "excluded_by_triage": report.closed_status(f),
                # The sanitised request/response pair that proved this finding.
                # Null for blind findings, whose proof is an out-of-band callback.
                "transaction": tx_to_dict(f.transaction),
                "reproduction": {
                    "curl": curl_command(f),
                    "notes": reproduction_notes(f),
                },
            }
            for f in report.findings_sorted(include_closed=True)
        ],
    }
    if report.diff is not None:
        doc["diff"] = to_diff_json(report.diff)
    return doc
