"""Differential (since-last-scan) findings: pure diff, baseline pick, API route."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from reports import compute_diff, to_diff_json


def _f(check_id: str, url: str, sev: Severity = Severity.HIGH, param: str | None = None) -> Finding:
    return Finding(
        check_id=check_id, title=check_id, severity=sev, confidence=0.9, cwe="CWE-79",
        target_url=url, param=param, location="query", method="GET",
    )


# --------------------------------------------------------------- pure diff
def test_diff_classifies_new_fixed_unchanged() -> None:
    baseline = [_f("sqli", "https://a/1"), _f("xss", "https://a/2")]
    # xss stays, sqli fixed, idor new:
    current = [_f("xss", "https://a/2"), _f("idor", "https://a/3")]
    diff = compute_diff(baseline, current, current_scan_id="c", baseline_scan_id="b")
    assert {f.check_id for f in diff.new} == {"idor"}
    assert {f.check_id for f in diff.fixed} == {"sqli"}
    assert {f.check_id for f in diff.unchanged} == {"xss"}
    assert diff.summary() == {"new": 1, "fixed": 1, "unchanged": 1, "total_current": 2}


def test_no_baseline_makes_everything_new() -> None:
    current = [_f("sqli", "https://a/1"), _f("xss", "https://a/2")]
    diff = compute_diff([], current, current_scan_id="c", baseline_scan_id=None)
    assert len(diff.new) == 2 and diff.fixed == [] and diff.unchanged == []
    assert diff.has_baseline is False


def test_diff_sorted_by_severity() -> None:
    current = [_f("low", "https://a/1", Severity.LOW), _f("crit", "https://a/2", Severity.CRITICAL)]
    diff = compute_diff([], current, current_scan_id="c", baseline_scan_id=None)
    assert diff.new[0].check_id == "crit"


def test_to_diff_json_shape() -> None:
    diff = compute_diff([_f("a", "https://x/1")], [_f("b", "https://x/2")],
                        current_scan_id="c", baseline_scan_id="b")
    doc = to_diff_json(diff)
    assert doc["summary"]["new"] == 1 and doc["summary"]["fixed"] == 1
    assert doc["baseline_scan_id"] == "b" and doc["has_baseline"] is True
    assert {r["check_id"] for r in doc["new"]} == {"b"}


# --------------------------------------------------- baseline auto-selection
def _persist_scan(st: AppState, scan_id: str, target: str, when: datetime, findings) -> None:
    st.repo.create_scan({
        "id": scan_id, "seed_url": f"https://{target}/", "target": target,
        "status": "completed", "created_at": when, "finished_at": when,
        "result": {"findings": len(findings)},
    })
    st.repo.save_findings(scan_id, findings)


def test_auto_baseline_picks_most_recent_earlier_scan() -> None:
    st = AppState(audit_path=None)
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    _persist_scan(st, "old", "app", t0, [_f("sqli", "https://app/1")])
    _persist_scan(st, "mid", "app", t0 + timedelta(days=1), [_f("xss", "https://app/2")])
    _persist_scan(st, "cur", "app", t0 + timedelta(days=2), [_f("xss", "https://app/2")])
    # Different target must be ignored as a baseline.
    _persist_scan(st, "other", "elsewhere", t0 + timedelta(days=1), [_f("z", "https://elsewhere/1")])

    diff = st.compute_scan_diff("cur")
    assert diff is not None
    assert diff.baseline_scan_id == "mid"  # most recent earlier scan of same target
    assert diff.fixed == [] and diff.unchanged and not diff.new  # xss unchanged vs mid


def test_first_scan_has_no_baseline() -> None:
    st = AppState(audit_path=None)
    _persist_scan(st, "only", "app", datetime(2026, 1, 1, tzinfo=UTC), [_f("sqli", "https://app/1")])
    diff = st.compute_scan_diff("only")
    assert diff is not None and diff.baseline_scan_id is None
    assert len(diff.new) == 1


# ------------------------------------------------------------- API endpoint
def test_diff_endpoint() -> None:
    apimain.state = AppState(audit_path=None)
    st = apimain.state
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    _persist_scan(st, "prev", "app", t0, [_f("sqli", "https://app/1"), _f("xss", "https://app/2")])
    _persist_scan(st, "now", "app", t0 + timedelta(days=1),
                  [_f("xss", "https://app/2"), _f("idor", "https://app/3")])

    client = TestClient(apimain.app)
    r = client.get("/scans/now/report/diff")
    assert r.status_code == 200
    doc = r.json()
    assert doc["baseline_scan_id"] == "prev"
    assert doc["summary"] == {"new": 1, "fixed": 1, "unchanged": 1, "total_current": 2}
    assert {f["check_id"] for f in doc["new"]} == {"idor"}
    assert {f["check_id"] for f in doc["fixed"]} == {"sqli"}


def test_diff_endpoint_explicit_baseline() -> None:
    apimain.state = AppState(audit_path=None)
    st = apimain.state
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    _persist_scan(st, "b1", "app", t0, [_f("sqli", "https://app/1")])
    _persist_scan(st, "n1", "app", t0 + timedelta(days=1), [_f("sqli", "https://app/1")])
    client = TestClient(apimain.app)
    r = client.get("/scans/n1/report/diff", params={"baseline": "b1"})
    assert r.status_code == 200 and r.json()["summary"]["unchanged"] == 1
