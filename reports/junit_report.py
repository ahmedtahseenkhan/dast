"""JUnit XML report — for native CI display and build gating.

CI systems (Jenkins, GitLab, Azure DevOps, GitHub) render JUnit XML as a test report
and can fail a build on failures. We map each finding to a failing ``<testcase>`` so a
scan surfaces in the pipeline UI exactly like a failing test, grouped under one
``<testsuite>`` per target. A clean scan emits a single passing testcase so the suite
reads as green rather than empty. A scan that did not complete (failed, stopped,
lost its login, never reached the target) never emits that passing case
(report-claims R36): it adds an ``<error>`` case instead, which fails the build, as
the CI clients' exit code 3 does. A finding triage closed (false positive, accepted
risk, fixed since the scan) is a ``<skipped>`` case carrying the verdict: listed,
never a failure (report-claims R13). An informational note is a passing case with
the note as its output: information is not a failed test (R40).

SECURITY: findings carry live payloads; every value is XML-escaped (text via
``escape``, attributes via ``quoteattr``) so the document can never be broken — or
injected — by a finding's own content.
"""

from __future__ import annotations

from xml.sax.saxutils import escape, quoteattr

from detection import Finding

from .model import ScanReport
from .triage import LABELS as TRIAGE_LABELS


def _classname(f: Finding) -> str:
    return f"{f.check_id}.{f.cwe}" if f.cwe else f.check_id


def _case_name(f: Finding) -> str:
    param = f" [{f.param}]" if f.param else ""
    return f"{f.title}{param} @ {f.target_url}"


def _failure_body(f: Finding) -> str:
    lines = [
        f"Severity: {f.severity}",
        f"Confidence: {f.confidence:.2f}",
        f"CWE: {f.cwe}",
        f"OWASP: {f.owasp}" if f.owasp else "",
        f"Location: {f.method} {f.target_url}"
        + (f" (param {f.param} in {f.location})" if f.param else ""),
    ]
    if f.evidence:
        items = ", ".join(f"{k}={v!r}" for k, v in f.evidence.items())
        lines.append(f"Evidence: {items}")
    if f.remediation:
        lines.append(f"Remediation: {f.remediation}")
    return "\n".join(line for line in lines if line)


def _completeness_case(report: ScanReport) -> str:
    """The failing testcase standing for a scan that did not complete; "" for one
    that did."""
    done = report.completeness
    if done.complete:
        return ""
    msg, body = quoteattr(done.reason), escape(done.reason)
    return (f'    <testcase name="scan-did-not-complete" classname="dast.completeness">\n'
            f'      <error message={msg} type={quoteattr(done.state)}>{body}</error>\n'
            f"    </testcase>")


def to_junit(report: ScanReport) -> str:
    every = report.findings_sorted()
    findings = [f for f in every if f.kind != "note"]
    notes = [f for f in every if f.kind == "note"]
    suite_name = report.target or report.seed_url
    failures = len(findings)
    incomplete = _completeness_case(report)
    errors = 1 if incomplete else 0

    cases: list[str] = [incomplete] if incomplete else []
    if findings:
        for f in findings:
            body = escape(_failure_body(f))
            msg = f"{f.title} ({f.severity})"
            cases.append(
                f"    <testcase name={quoteattr(_case_name(f))} "
                f"classname={quoteattr(_classname(f))}>\n"
                f"      <failure message={quoteattr(msg)} type={quoteattr(str(f.severity))}>"
                f"{body}</failure>\n"
                f"    </testcase>"
            )
    for f in notes:
        cases.append(
            f"    <testcase name={quoteattr(_case_name(f))} "
            f"classname={quoteattr(_classname(f))}>\n"
            f"      <system-out>{escape(_failure_body(f))}</system-out>\n"
            f"    </testcase>"
        )
    if not findings and not notes and not incomplete:
        # Only a scan that finished can pass on the strength of finding nothing.
        cases.append(
            '    <testcase name="no-verified-findings" classname="dast.clean"/>'
        )
    closed = report.closed_findings
    for f, status in closed:
        cases.append(
            f"    <testcase name={quoteattr(_case_name(f))} "
            f"classname={quoteattr(_classname(f))}>\n"
            f"      <skipped message={quoteattr('triaged as ' + TRIAGE_LABELS[status])}/>\n"
            f"    </testcase>"
        )
    total = len(cases)

    body = "\n".join(cases)
    counts = f'failures="{failures}" errors="{errors}" skipped="{len(closed)}"'
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f"<testsuites name={quoteattr(report.tool_name)} tests=\"{total}\" {counts}>\n"
        f"  <testsuite name={quoteattr(suite_name)} tests=\"{total}\" {counts}>\n"
        f"{body}\n"
        f"  </testsuite>\n"
        f"</testsuites>\n"
    )
