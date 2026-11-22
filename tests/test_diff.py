"""Differential (since-last-scan) findings: pure diff, baseline pick, API route."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from reports import compute_diff, render_diff_html, to_diff_json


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
    assert diff.summary() == {
        "new": 1, "fixed": 1, "unchanged": 1, "regressed": 0, "severity_increased": 0,
        "not_retested": 0,
        "total_current": 2,
    }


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
    assert doc["summary"] == {
        "new": 1, "fixed": 1, "unchanged": 1, "regressed": 0, "severity_increased": 0,
        "not_retested": 0,
        "total_current": 2,
    }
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


# --------------------------------------------------------------- regressions
def test_triage_fixed_finding_present_again_is_regressed_not_new() -> None:
    came_back = _f("sqli", "https://a/1")
    diff = compute_diff([], [came_back], current_scan_id="c", baseline_scan_id="b",
                        previously_fixed={came_back.fingerprint})
    assert diff.regressed == [came_back]
    assert diff.new == []
    assert diff.summary()["regressed"] == 1 and diff.summary()["total_current"] == 1


def test_baseline_triage_map_marks_regressions() -> None:
    came_back = _f("sqli", "https://a/1")
    diff = compute_diff([], [came_back], current_scan_id="c", baseline_scan_id="b",
                        baseline_triage={came_back.fingerprint: {"status": "fixed", "note": ""}})
    assert [f.fingerprint for f in diff.regressed] == [came_back.fingerprint]
    # A non-fixed triage status does not make it a regression.
    diff2 = compute_diff([], [came_back], current_scan_id="c", baseline_scan_id="b",
                         baseline_triage={came_back.fingerprint: {"status": "confirmed"}})
    assert diff2.regressed == [] and diff2.new == [came_back]


def test_triage_fixed_but_present_in_baseline_is_still_regressed() -> None:
    """Marked fixed after the baseline scan, yet still here: that is a regression of
    the *fix*, not an unchanged finding."""
    f = _f("sqli", "https://a/1")
    diff = compute_diff([f], [f], current_scan_id="c", baseline_scan_id="b",
                        previously_fixed={f.fingerprint})
    assert diff.regressed == [f] and diff.unchanged == []


def test_known_from_older_scan_but_absent_in_baseline_is_regressed() -> None:
    old = _f("xss", "https://a/2")
    diff = compute_diff([_f("sqli", "https://a/1")], [old, _f("idor", "https://a/3")],
                        current_scan_id="c", baseline_scan_id="b",
                        known_fingerprints={old.fingerprint})
    assert {f.check_id for f in diff.regressed} == {"xss"}
    assert {f.check_id for f in diff.new} == {"idor"}


def test_severity_increase_is_flagged() -> None:
    before = _f("xss", "https://a/2", Severity.LOW)
    after = _f("xss", "https://a/2", Severity.HIGH)
    assert before.fingerprint == after.fingerprint
    diff = compute_diff([before], [after], current_scan_id="c", baseline_scan_id="b")
    assert diff.unchanged == [after]  # still the same finding …
    (change,) = diff.severity_increased  # … but it got worse
    assert change.finding is after and change.previous_severity is Severity.LOW
    assert change.severity is Severity.HIGH
    # A decrease is not flagged.
    down = compute_diff([after], [before], current_scan_id="c", baseline_scan_id="b")
    assert down.severity_increased == []


def test_diff_json_carries_regressed_and_severity_rows() -> None:
    before = _f("xss", "https://a/2", Severity.LOW)
    after = _f("xss", "https://a/2", Severity.CRITICAL)
    back = _f("sqli", "https://a/1")
    diff = compute_diff([before], [after, back], current_scan_id="c", baseline_scan_id="b",
                        previously_fixed={back.fingerprint})
    doc = to_diff_json(diff)
    assert [r["check_id"] for r in doc["regressed"]] == ["sqli"]
    (row,) = doc["severity_increased"]
    assert row["severity"] == "critical" and row["previous_severity"] == "low"
    assert doc["summary"]["regressed"] == 1 and doc["summary"]["severity_increased"] == 1


def test_render_diff_html_fragment_links_and_escapes() -> None:
    back = _f("sqli", "https://a/1?x=<script>alert(1)</script>")
    diff = compute_diff([_f("gone", "https://a/9")], [back, _f("idor", "https://a/3")],
                        current_scan_id="c", baseline_scan_id="b",
                        previously_fixed={back.fingerprint})
    html = render_diff_html(diff)
    assert "<!doctype" not in html.lower()  # a fragment, not a document
    assert f'href="#finding-{back.fingerprint}"' in html
    assert "Regressed" in html and "Fixed" in html and "New since baseline" in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_render_diff_html_without_baseline() -> None:
    html = render_diff_html(compute_diff([], [_f("a", "https://x/1")],
                                         current_scan_id="c", baseline_scan_id=None))
    assert "No earlier scan" in html


def test_history_needs_a_finished_baseline_to_say_a_finding_came_back() -> None:
    """Seen in an older scan, but with no baseline, or one that stopped early, nothing
    shows that it went away: it is not regressed."""
    old = _f("xss", "https://a/2")
    none = compute_diff([], [old], current_scan_id="c", baseline_scan_id=None,
                        known_fingerprints={old.fingerprint})
    assert none.regressed == [] and none.new == [old]
    partial = compute_diff([_f("sqli", "https://a/1")], [old], current_scan_id="c",
                           baseline_scan_id="b", known_fingerprints={old.fingerprint},
                           baseline_partial=True)
    assert partial.regressed == [] and partial.new == [old]
    assert to_diff_json(partial)["baseline_partial"] is True
