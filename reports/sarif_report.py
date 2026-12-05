"""SARIF 2.1.0 report — for CI/code-scanning ingestion (GitHub, etc.)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from detection import Finding, Severity

from .model import SECURITY_SEVERITY, ScanReport
from .references import cve_ids, cwe_url, finding_references
from .reproduction import curl_command, reproduction_notes
from .triage import LABELS as TRIAGE_LABELS

# SARIF has only error/warning/note/none.
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _help_uri(cwe: str) -> str:
    return cwe_url(cwe) or "https://owasp.org/www-project-top-ten/"


def _utc(value: datetime | str | None) -> str | None:
    """SARIF wants ``YYYY-MM-DDThh:mm:ssZ``; accept a datetime or an ISO string
    (stats may carry the latter)."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if value.tzinfo is not None:
        value = value.astimezone(UTC)
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _target_host(report: ScanReport) -> str:
    return (report.target or urlsplit(report.seed_url).hostname or "unknown").lower()


def _invocation(report: ScanReport) -> dict[str, Any]:
    stats = report.stats or {}
    done = report.completeness
    inv: dict[str, Any] = {
        # A scan that failed, stopped early (budget, deadline, cancel), lost its session
        # or never reached the target did not run to completion — say so, rather than
        # letting a partial scan read as a full one.
        "executionSuccessful": done.complete,
    }
    start = _utc(stats.get("started_at")) or _utc(report.started_at)
    end = _utc(stats.get("finished_at")) or _utc(report.finished_at)
    if start:
        inv["startTimeUtc"] = start
    if end:
        inv["endTimeUtc"] = end
    if not done.complete:
        inv["exitCodeDescription"] = done.reason
    notes = [{"level": "error", "message": {"text": done.reason}}] if not done.complete else []
    notes += [{"level": "warning", "message": {"text": str(w)}}
              for w in stats.get("coverage_warnings") or []]
    if notes:
        inv["toolExecutionNotifications"] = notes
    props = {k: stats[k] for k in ("profile", "requests_sent", "authenticated") if k in stats}
    policy = stats.get("policy") if isinstance(stats.get("policy"), dict) else {}
    if policy.get("name"):
        props["policy"] = policy["name"]
    if props:
        inv["properties"] = props
    return inv


def _suppressions(report: ScanReport, f: Finding) -> list[dict[str, str]] | None:
    """A finding triage closed (false positive, accepted risk, fixed since the scan)
    is carried as suppressed with the verdict, so a SARIF consumer does not treat it
    as an open alert (report-claims R13) and the decision stays visible."""
    status = report.closed_status(f)
    if status is None:
        return None
    note = str(((report.triage or {}).get(f.fingerprint) or {}).get("note") or "")
    why = f"Triaged as {TRIAGE_LABELS[status]}" + (f": {note}" if note else ".")
    return [{"kind": "external", "status": "accepted", "justification": why}]


def to_sarif(report: ScanReport) -> dict[str, Any]:
    findings = report.findings_sorted(include_closed=True)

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
                "shortDescription": {"text": f.title},
                # Remediation is the rule's help text; GitHub renders it in the alert.
                "help": {"text": f.remediation or f.title},
                "helpUri": _help_uri(f.cwe),
            }

    results = []
    for f in findings:
        props: dict[str, Any] = {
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
            "references": finding_references(f),
        }
        cves = cve_ids(f.evidence)
        if cves:
            props["cves"] = cves
        curl = curl_command(f)
        if curl:
            # Not a codeFlow (that models data flow through source); just the
            # pasteable command a reviewer runs to confirm the alert.
            props["reproduction"] = {"curl": curl, "notes": reproduction_notes(f)}
        results.append(
            {
                "ruleId": f.check_id,
                "level": _LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.title} (param: {f.param or 'n/a'})"},
                # The cross-scan fingerprint: GitHub/Azure use it to recognise the
                # same alert across runs instead of opening a new one each scan.
                "partialFingerprints": {"novascan/v1": f.fingerprint},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": f.target_url}}}
                ],
                "properties": props,
                **({"suppressions": sup} if (sup := _suppressions(report, f)) else {}),
            }
        )

    host = _target_host(report)
    automation_id = f"novascan/{host}/{report.scan_id}" if report.scan_id else f"novascan/{host}"

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool_name,
                        "version": report.tool_version,
                        "informationUri": "https://novascan.app",
                        "rules": list(rules.values()),
                    }
                },
                # Lets code-scanning keep one alert stream per target (and per
                # scan when the id is known) instead of merging every run.
                "automationDetails": {"id": automation_id},
                "invocations": [_invocation(report)],
                "results": results,
            }
        ],
    }
