"""Open-findings trend and MTTR reconstructed from triage history."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from reports.trends import TrendPoint, compute_trend, mttr_days

NOW = datetime(2026, 9, 10, 12, 0, tzinfo=UTC)


def _dt(day: int, hour: int = 10, tz=UTC) -> datetime:
    return datetime(2026, 9, day, hour, 0, tzinfo=tz)


def _issue(fp, sev="high", first_seen=None, status="new", updated_at=None) -> dict:
    return {
        "fingerprint": fp, "severity": sev, "first_seen": first_seen,
        "status": status, "updated_at": updated_at,
    }


def _h(fp, status, at, id=None) -> dict:
    row = {"fingerprint": fp, "status": status, "at": at}
    if id is not None:
        row["id"] = id
    return row


def _by_date(points: list[TrendPoint]) -> dict[str, dict]:
    return {p.date.isoformat(): p.to_dict() for p in points}


def test_window_shape_and_to_dict() -> None:
    points = compute_trend([], [], days=7, now=NOW)
    assert len(points) == 7
    assert points[0].date == date(2026, 9, 4) and points[-1].date == date(2026, 9, 10)
    d = points[-1].to_dict()
    assert d == {
        "date": "2026-09-10",
        "open": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "new": 0, "fixed": 0, "accepted": 0, "dismissed": 0,
    }


def test_simple_open_then_fixed() -> None:
    issues = [_issue("a", "critical", _dt(5), status="fixed", updated_at=_dt(8))]
    history = [_h("a", "confirmed", _dt(6)), _h("a", "fixed", _dt(8))]
    t = _by_date(compute_trend(issues, history, days=7, now=NOW))
    assert t["2026-09-04"]["open"]["critical"] == 0
    assert t["2026-09-05"]["open"]["critical"] == 1 and t["2026-09-05"]["new"] == 1
    assert t["2026-09-07"]["open"]["critical"] == 1
    assert t["2026-09-08"]["open"]["critical"] == 0 and t["2026-09-08"]["fixed"] == 1
    assert t["2026-09-10"]["open"]["critical"] == 0
    assert sum(p["fixed"] for p in t.values()) == 1


def test_reopen_after_fix_counts_two_fixes() -> None:
    issues = [_issue("a", "medium", _dt(4), status="fixed", updated_at=_dt(9))]
    # Newest-first, as the repository returns it.
    history = [
        _h("a", "fixed", _dt(9)), _h("a", "new", _dt(7)), _h("a", "fixed", _dt(5)),
    ]
    t = _by_date(compute_trend(issues, history, days=7, now=NOW))
    opens = [t[f"2026-09-{d:02d}"]["open"]["medium"] for d in range(4, 11)]
    assert opens == [1, 0, 0, 1, 1, 0, 0]
    assert t["2026-09-05"]["fixed"] == 1 and t["2026-09-09"]["fixed"] == 1


def test_same_day_open_and_fix() -> None:
    issues = [_issue("a", "low", _dt(8, 9), status="fixed", updated_at=_dt(8, 17))]
    history = [_h("a", "fixed", _dt(8, 17))]
    t = _by_date(compute_trend(issues, history, days=3, now=NOW))
    assert t["2026-09-08"] == {
        "date": "2026-09-08",
        "open": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "new": 1, "fixed": 1, "accepted": 0, "dismissed": 0,
    }


def test_status_set_before_first_seen() -> None:
    # Marked false positive (fingerprint known from another scan) before first_seen.
    issues = [_issue("a", "high", _dt(7), status="false_positive", updated_at=_dt(5))]
    history = [_h("a", "false_positive", _dt(5))]
    t = _by_date(compute_trend(issues, history, days=7, now=NOW))
    assert all(p["open"]["high"] == 0 for p in t.values())
    assert all(p["fixed"] == 0 for p in t.values())  # not an event: predates the issue
    assert t["2026-09-07"]["new"] == 1

    # Confirmed before first_seen: open only from first_seen.
    issues = [_issue("b", "high", _dt(7), status="confirmed", updated_at=_dt(5))]
    t = _by_date(compute_trend(issues, [_h("b", "confirmed", _dt(5))], days=7, now=NOW))
    assert [t[f"2026-09-{d:02d}"]["open"]["high"] for d in range(4, 11)] == [
        0, 0, 0, 1, 1, 1, 1,
    ]


def test_accepted_counted_separately_and_not_open() -> None:
    issues = [_issue("a", "info", _dt(4), status="accepted_risk", updated_at=_dt(6))]
    t = _by_date(compute_trend(issues, [_h("a", "accepted_risk", _dt(6))], days=7, now=NOW))
    assert t["2026-09-06"]["accepted"] == 1 and t["2026-09-06"]["fixed"] == 0
    assert t["2026-09-05"]["open"]["info"] == 1 and t["2026-09-06"]["open"]["info"] == 0


def test_issue_opened_before_window_and_without_first_seen() -> None:
    issues = [
        _issue("old", "critical", datetime(2026, 1, 1, tzinfo=UTC)),
        _issue("ghost", "critical", None),
    ]
    points = compute_trend(issues, [], days=3, now=NOW)
    assert [p.open["critical"] for p in points] == [1, 1, 1]
    assert all(p.new == 0 for p in points)


def test_status_without_history_uses_updated_at() -> None:
    issues = [_issue("a", "high", _dt(4), status="fixed", updated_at=_dt(8))]
    t = _by_date(compute_trend(issues, [], days=7, now=NOW))
    assert t["2026-09-07"]["open"]["high"] == 1
    assert t["2026-09-08"]["open"]["high"] == 0 and t["2026-09-08"]["fixed"] == 1


def test_fixed_to_false_positive_is_not_a_second_fix() -> None:
    issues = [_issue("a", "high", _dt(4), status="false_positive", updated_at=_dt(8))]
    history = [_h("a", "fixed", _dt(6)), _h("a", "false_positive", _dt(8))]
    points = compute_trend(issues, history, days=7, now=NOW)
    assert sum(p.fixed for p in points) == 1


def test_timezone_boundaries() -> None:
    karachi = ZoneInfo("Asia/Karachi")  # UTC+5
    # 20:00 UTC on the 8th is 01:00 on the 9th in Karachi.
    issues = [_issue("a", "high", datetime(2026, 9, 8, 20, 0, tzinfo=UTC))]
    utc = _by_date(compute_trend(issues, [], days=4, now=NOW))
    pk = _by_date(compute_trend(issues, [], days=4, now=NOW, tz=karachi))
    assert utc["2026-09-08"]["new"] == 1 and utc["2026-09-08"]["open"]["high"] == 1
    assert pk["2026-09-08"]["new"] == 0 and pk["2026-09-08"]["open"]["high"] == 0
    assert pk["2026-09-09"]["new"] == 1

    # "today" follows the tz: 22:00 UTC on the 10th is already the 11th in Karachi.
    late = datetime(2026, 9, 10, 22, 0, tzinfo=UTC)
    assert compute_trend([], [], days=1, now=late, tz=karachi)[0].date == date(2026, 9, 11)


def test_naive_datetimes_are_utc() -> None:
    issues = [_issue("a", "low", datetime(2026, 9, 9, 23, 30))]
    t = _by_date(compute_trend(issues, [], days=2, now=NOW))
    assert t["2026-09-09"]["new"] == 1


def test_same_timestamp_ties_use_id() -> None:
    at = _dt(8)
    issues = [_issue("a", "high", _dt(4), status=None)]
    history = [_h("a", "new", at, id=2), _h("a", "fixed", at, id=1)]
    points = compute_trend(issues, history, days=7, now=NOW)
    assert points[-1].open["high"] == 1  # id 2 ("new") is the later row


def test_future_rows_ignored_and_bad_days() -> None:
    with pytest.raises(ValueError):
        compute_trend([], [], days=0, now=NOW)
    with pytest.raises(ValueError):
        compute_trend([], [], days=True, now=NOW)  # type: ignore[arg-type]


def test_many_issues_sum() -> None:
    issues = [_issue(f"f{i}", ("critical", "high", "low")[i % 3], _dt(4)) for i in range(30)]
    history = [_h(f"f{i}", "fixed", _dt(9)) for i in range(0, 30, 2)]
    points = compute_trend(issues, history, days=7, now=NOW)
    assert points[0].open_total == 30 and points[-1].open_total == 15
    assert points[5].fixed == 15


# ------------------------------------------------------------------ MTTR
def test_mttr_per_severity() -> None:
    issues = [
        _issue("a", "critical", _dt(1), status="fixed"),
        _issue("b", "critical", _dt(1), status="fixed"),
        _issue("c", "high", _dt(1), status="false_positive"),
        _issue("d", "low", _dt(1, 0), status="fixed"),
    ]
    history = [
        _h("a", "fixed", _dt(3)),                      # 2 days
        _h("b", "confirmed", _dt(2)), _h("b", "fixed", _dt(5)),  # 4 days
        _h("b", "new", _dt(6)), _h("b", "fixed", _dt(9)),        # only first fix counts
        _h("c", "false_positive", _dt(2)),
        _h("d", "fixed", _dt(1, 12)),                  # 0.5 days
    ]
    m = mttr_days(history, issues, now=NOW)
    assert m == {"critical": 3.0, "high": None, "medium": None, "low": 0.5, "info": None}


def test_mttr_ignores_fixes_after_now() -> None:
    issues = [_issue("a", "high", _dt(1), status="fixed")]
    history = [_h("a", "fixed", NOW + timedelta(days=1))]
    assert mttr_days(history, issues, now=NOW)["high"] is None
