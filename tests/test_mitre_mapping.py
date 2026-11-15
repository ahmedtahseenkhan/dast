"""MITRE ATT&CK techniques come from an explicit table per finding id (report-claims R27).

They were chosen by the first keyword substring found in the check id, with "Active
Scanning / Gather Victim Host Information" for most ids: the coverage note read
"Brute Force" ("auth"), XPath injection "File and Directory Discovery" ("path").
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from detection import Finding, Severity
from reports import ScanReport, render_html, to_json
from reports.mitre import NAMES, TECHNIQUES, techniques_for
from tests._emitted import emitted_ids

_TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


def test_every_emitted_id_has_an_entry() -> None:
    missing = emitted_ids() - set(TECHNIQUES)
    assert not missing, f"add these to reports/mitre.py: {sorted(missing)}"


def test_no_entry_is_dead_and_every_technique_is_named() -> None:
    assert not set(TECHNIQUES) - emitted_ids()
    used = {t for techs in TECHNIQUES.values() for t in techs}
    assert used <= set(NAMES)
    assert all(_TECHNIQUE_ID.match(t) for t in NAMES)


def test_the_substring_mistakes_are_gone() -> None:
    assert techniques_for("auth-coverage-differential", "note") == []
    assert [t for t, _ in techniques_for("xpath-injection")] == ["T1190", "T1213"]
    assert [t for t, _ in techniques_for("default-credentials")] == ["T1078.001"]
    assert techniques_for("security-headers") == []  # no technique, not a guess
    assert techniques_for("an-unmapped-id") == []


def test_a_note_never_maps_to_a_technique() -> None:
    assert techniques_for("cloud-storage-exposure", "note") == []
    assert [t for t, _ in techniques_for("cloud-storage-exposure", "vulnerability")] == [
        "T1530"]


def _report(f: Finding) -> ScanReport:
    t = datetime(2026, 11, 1, tzinfo=UTC)
    return ScanReport(scan_id="s", target="app.example.com", seed_url="https://app.example.com/",
                      status="completed", started_at=t, finished_at=t, generated_at=t,
                      findings=[f])


def test_reports_show_the_table() -> None:
    xpath = Finding(check_id="xpath-injection", title="XPath injection", severity=Severity.HIGH,
                    confidence=0.9, cwe="CWE-643", target_url="https://app.example.com/q",
                    param="q", location="query")
    html = render_html(_report(xpath))
    assert "T1190 — Exploit Public-Facing Application" in html
    assert "T1083" not in html  # the old "path" substring match
    assert to_json(_report(xpath))["findings"][0]["mitre_attack"] == ["T1190", "T1213"]
    header = Finding(check_id="security-headers", title="Missing headers", severity=Severity.LOW,
                     confidence=0.9, cwe="CWE-693", target_url="https://app.example.com/")
    assert "None applies" in render_html(_report(header))
