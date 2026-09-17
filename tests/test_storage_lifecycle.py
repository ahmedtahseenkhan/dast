"""Finding lifecycle: first/last seen stamped by save_findings, triage history,
assignee/due date, retest outcomes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from detection import Finding, Severity
from storage import Database, Repository
from storage.models import FindingTriageHistoryRow


@pytest.fixture
def repo(tmp_path) -> Repository:  # type: ignore[no-untyped-def]
    r = Repository(Database(f"sqlite:///{tmp_path}/l.db"))
    for sid in ("s1", "s2"):
        r.create_scan({"id": sid, "seed_url": "https://x/", "target": "x",
                       "status": "completed", "created_at": datetime.now(UTC)})
    return r


def _finding(param: str = "id") -> Finding:
    return Finding(
        check_id="sql-injection", title="SQLi", severity=Severity.HIGH, confidence=0.9,
        cwe="CWE-89", target_url="https://x/item", param=param, location="query",
        method="GET",
    )


def _history_count(repo: Repository) -> int:
    from sqlalchemy import select

    with repo._db.Session() as s:  # noqa: SLF001 — test peeks at storage
        return len(s.scalars(select(FindingTriageHistoryRow)).all())


# --------------------------------------------------------- first/last seen
def test_save_findings_stamps_first_and_last_seen(repo: Repository) -> None:
    f = _finding()
    t1 = datetime(2026, 1, 1, tzinfo=UTC)
    t2 = t1 + timedelta(days=7)

    repo.save_findings("s1", [f], seen_at=t1)
    t = repo.get_triage_map([f.fingerprint])[f.fingerprint]
    assert t["status"] == "new"  # created as bookkeeping, not as a verdict
    assert t["first_seen"] == t1 and t["last_seen"] == t1
    assert _history_count(repo) == 0  # bookkeeping does not write history

    repo.save_findings("s2", [f], seen_at=t2)
    t = repo.get_triage_map([f.fingerprint])[f.fingerprint]
    assert t["first_seen"] == t1, "first_seen is set once and never moved"
    assert t["last_seen"] == t2, "last_seen follows the latest scan"


def test_save_findings_preserves_existing_verdict(repo: Repository) -> None:
    f = _finding()
    when = datetime(2026, 1, 1, tzinfo=UTC)
    repo.set_triage(f.fingerprint, "false_positive", "not real", "alice", when)
    repo.save_findings("s1", [f])
    t = repo.get_triage_map([f.fingerprint])[f.fingerprint]
    assert t["status"] == "false_positive" and t["note"] == "not real"
    assert t["first_seen"] is not None and t["last_seen"] is not None


def test_save_findings_defaults_seen_at_to_now(repo: Repository) -> None:
    f = _finding()
    before = datetime.now(UTC)
    repo.save_findings("s1", [f])
    t = repo.get_triage_map([f.fingerprint])[f.fingerprint]
    assert t["first_seen"] >= before.replace(microsecond=0)
    repo.save_findings("s1", [])  # empty batch touches nothing
    assert repo.get_triage_map([f.fingerprint])[f.fingerprint]["last_seen"] == t["last_seen"]


# ------------------------------------------------------------------- triage
def test_set_triage_legacy_signature_still_works_and_writes_history(repo: Repository) -> None:
    when = datetime(2026, 2, 1, tzinfo=UTC)
    repo.set_triage("fp1", "fixed", "patched", "alice", when)
    t = repo.get_triage_map(["fp1"])["fp1"]
    assert t["status"] == "fixed" and t["assignee"] is None and t["due_at"] is None
    hist = repo.triage_history("fp1")
    assert len(hist) == 1
    assert hist[0]["status"] == "fixed" and hist[0]["actor"] == "alice"
    assert hist[0]["note"] == "patched" and hist[0]["at"] == when


def test_set_triage_assignee_and_due_at(repo: Repository) -> None:
    t0 = datetime(2026, 2, 1, tzinfo=UTC)
    due = t0 + timedelta(days=14)
    repo.set_triage("fp1", "confirmed", "", "alice", t0, assignee="bob", due_at=due)
    t = repo.get_triage_map(["fp1"])["fp1"]
    assert t["assignee"] == "bob" and t["due_at"] == due

    # None leaves assignee/due_at alone (pre-lifecycle callers never pass them).
    repo.set_triage("fp1", "accepted_risk", "waiver", "alice", t0 + timedelta(hours=1))
    t = repo.get_triage_map(["fp1"])["fp1"]
    assert t["status"] == "accepted_risk" and t["assignee"] == "bob" and t["due_at"] == due

    # Empty string clears the assignee.
    repo.set_triage("fp1", "accepted_risk", "waiver", "alice", t0 + timedelta(hours=2),
                    assignee="")
    assert repo.get_triage_map(["fp1"])["fp1"]["assignee"] is None

    hist = repo.triage_history("fp1")
    assert [h["status"] for h in hist] == ["accepted_risk", "accepted_risk", "confirmed"]
    assert hist[-1]["assignee"] == "bob"  # oldest row captured the assignment
    assert hist[0]["assignee"] is None
    assert hist[0]["at"] > hist[1]["at"] > hist[2]["at"], "newest first"
    assert len(repo.triage_history("fp1", limit=2)) == 2
    assert repo.triage_history("unknown") == []


def test_append_triage_history_does_not_touch_current_state(repo: Repository) -> None:
    when = datetime(2026, 2, 1, tzinfo=UTC)
    repo.set_triage("fp1", "fixed", "", "alice", when)
    rid = repo.append_triage_history("fp1", "reopened", note="retest saw it", actor="retest",
                                     at=when + timedelta(days=1))
    assert isinstance(rid, int)
    assert repo.get_triage_map(["fp1"])["fp1"]["status"] == "fixed"
    hist = repo.triage_history("fp1")
    assert hist[0]["status"] == "reopened" and hist[0]["id"] == rid


# ------------------------------------------------------------------ retests
def test_retest_outcomes_append_and_list_newest_first(repo: Repository) -> None:
    t0 = datetime(2026, 3, 1, tzinfo=UTC)
    repo.append_retest_outcome("fp1", "still_present", scan_id="s1", detail="500 again", at=t0)
    repo.append_retest_outcome("fp1", "absent", scan_id="s2", at=t0 + timedelta(days=1))
    repo.append_retest_outcome("fp2", "error", detail="timeout", at=t0)
    out = repo.list_retest_outcomes("fp1")
    assert [o["outcome"] for o in out] == ["absent", "still_present"]
    assert out[1]["detail"] == "500 again" and out[1]["scan_id"] == "s1"
    assert out[0]["at"] == t0 + timedelta(days=1)
    assert len(repo.list_retest_outcomes("fp1", limit=1)) == 1
    assert repo.list_retest_outcomes("fp2")[0]["scan_id"] is None
    with pytest.raises(ValueError):
        repo.append_retest_outcome("fp1", "maybe")


def test_deleting_a_scan_keeps_triage_history_and_retests(repo: Repository) -> None:
    f = _finding()
    repo.save_findings("s1", [f])
    repo.set_triage(f.fingerprint, "confirmed", "", "alice", datetime.now(UTC))
    repo.append_retest_outcome(f.fingerprint, "still_present", scan_id="s1")
    assert repo.delete_scan("s1") is True
    assert repo.get_triage_map([f.fingerprint])[f.fingerprint]["status"] == "confirmed"
    assert len(repo.triage_history(f.fingerprint)) == 1
    assert len(repo.list_retest_outcomes(f.fingerprint)) == 1
