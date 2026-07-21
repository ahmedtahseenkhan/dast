"""JUnit XML report — for native CI display and build gating.

CI systems (Jenkins, GitLab, Azure DevOps, GitHub) render JUnit XML as a test report
and can fail a build on failures. We map each finding to a failing ``<testcase>`` so a
scan surfaces in the pipeline UI exactly like a failing test, grouped under one
``<testsuite>`` per target. A clean scan emits a single passing testcase so the suite
reads as green rather than empty.

SECURITY: findings carry live payloads; every value is XML-escaped (text via
``escape``, attributes via ``quoteattr``) so the document can never be broken — or
injected — by a finding's own content.
"""

from __future__ import annotations

from xml.sax.saxutils import escape, quoteattr

from detection import Finding

from .model import ScanReport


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


def to_junit(report: ScanReport) -> str:
    findings = report.findings_sorted()
    suite_name = report.target or report.seed_url
    total = len(findings) or 1  # a clean scan still has one (passing) testcase
    failures = len(findings)

    cases: list[str] = []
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
    else:
        cases.append(
            '    <testcase name="no-verified-findings" classname="dast.clean"/>'
        )

    body = "\n".join(cases)
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f"<testsuites name={quoteattr(report.tool_name)} tests=\"{total}\" "
        f'failures="{failures}" errors="0">\n'
        f"  <testsuite name={quoteattr(suite_name)} tests=\"{total}\" "
        f'failures="{failures}" errors="0">\n'
        f"{body}\n"
        f"  </testsuite>\n"
        f"</testsuites>\n"
    )
