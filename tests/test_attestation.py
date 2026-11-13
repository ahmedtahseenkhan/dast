"""The audit attestation shows what authorized the test (report-claims R32, ranked #2).

The "audit attestation" / "Proof of testing" printed the scope rules and authorizations
on file when the report was rendered. A re-grant overwrites the record, so the
attestation could post-date the test: on NexusLine it showed a 20:50 grant for a scan
that started at 17:19. The record is now taken when the scan starts, kept with the
scan, and printed with the time it was taken. A scan from before that says so.
"""

from __future__ import annotations

from datetime import UTC, datetime

import api.main as apimain
from api.state import AppState, ScanRecord
from reports import render_html, to_json
from reports.compliance import build_compliance_report, render_compliance_html
from scanner.scope import ScopeConfig, ScopeRule

HOST = "app.example.com"


def _state() -> AppState:
    st = AppState(audit_path=None)
    st.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host=HOST, schemes=frozenset({"https"})),
        ScopeRule(host="other.example.com", schemes=frozenset({"https"})),
    )))
    return st


def _record(st: AppState, sid: str = "s1") -> ScanRecord:
    st.repo.create_scan({"id": sid, "seed_url": f"https://{HOST}/", "target": HOST,
                         "status": "queued", "created_at": datetime.now(UTC), "result": {}})
    # A definition error ends run_scan right after it starts: the attestation is taken
    # at the start, which is all this needs.
    return ScanRecord(id=sid, seed_url=f"https://{HOST}/", target=HOST,
                      definition_error="unparseable definition")


async def test_a_later_regrant_does_not_become_the_scans_authority() -> None:
    st = _state()
    st.authorize(HOST, authorized_by="alice@client")
    record = _record(st)
    await st.run_scan(record)
    st.authorize(HOST, authorized_by="bob@client")  # after the scan started
    report = apimain._build_report(record, st=st)
    assert [a["authorized_by"] for a in report.authorizations] == ["alice@client"]
    assert report.attestation_recorded_at is not None
    assert report.attestation_statement.startswith("Recorded when the scan started")
    for rendered in (render_html(report), render_compliance_html(build_compliance_report(report))):
        assert "Recorded when the scan started" in rendered and "bob@client" not in rendered
    assert to_json(report)["authorization"]["recorded_at"] == report.attestation_recorded_at


async def test_the_record_is_kept_with_the_scan() -> None:
    st = _state()
    st.authorize(HOST, authorized_by="alice@client")
    record = _record(st)
    await st.run_scan(record)
    reloaded = st._record_from_dict(st.repo.get_scan(record.id))
    assert reloaded.attestation == record.attestation
    assert reloaded.attestation["authorizations"][0]["authorized_by"] == "alice@client"


async def test_it_attests_to_this_target_only() -> None:
    st = _state()
    st.authorize(HOST, authorized_by="alice@client")
    st.authorize("other.example.com", authorized_by="someone-else")
    record = _record(st)
    await st.run_scan(record)
    report = apimain._build_report(record, st=st)
    assert {a["target"] for a in report.authorizations} == {HOST}
    assert all("other.example.com" not in r for r in report.scope_rules)


def test_a_scan_from_before_records_says_so() -> None:
    st = _state()
    st.authorize(HOST, authorized_by="alice@client")
    old = ScanRecord(id="old", seed_url=f"https://{HOST}/", target=HOST, status="completed")
    report = apimain._build_report(old, st=st)
    assert report.attestation_recorded_at is None
    assert report.attestation_statement.startswith("Not recorded at scan time")
    assert "Not recorded at scan time" in render_html(report)
