"""Remediation SLA policy — due dates and breach detection."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from integrations.sla import DEFAULT_SLA, days_remaining, due_date, is_breached

_SEEN = datetime(2026, 9, 1, 9, 0, tzinfo=UTC)


def test_default_policy_days() -> None:
    assert DEFAULT_SLA == {"critical": 7, "high": 30, "medium": 90, "low": 180, "info": None}
    assert due_date("critical", _SEEN) == _SEEN + timedelta(days=7)
    assert due_date("HIGH", _SEEN) == _SEEN + timedelta(days=30)
    assert due_date("medium", _SEEN) == _SEEN + timedelta(days=90)
    assert due_date("low", _SEEN) == _SEEN + timedelta(days=180)
    assert due_date("info", _SEEN) is None
    assert due_date("unknown", _SEEN) is None


def test_custom_policy_and_naive_datetimes() -> None:
    policy = {"critical": 1, "high": 3}
    naive = _SEEN.replace(tzinfo=None)
    due = due_date("high", naive, policy)
    assert due == _SEEN + timedelta(days=3) and due.tzinfo is not None
    assert due_date("medium", naive, policy) is None


def test_is_breached() -> None:
    due = due_date("critical", _SEEN)
    assert due is not None
    assert not is_breached(due, due)  # exactly at the deadline is not yet a breach
    assert not is_breached(due, due - timedelta(seconds=1))
    assert is_breached(due, due + timedelta(seconds=1))
    assert is_breached(due, (due + timedelta(days=1)).replace(tzinfo=None))
    assert not is_breached(None, _SEEN + timedelta(days=3650))


def test_days_remaining() -> None:
    due = due_date("high", _SEEN)
    assert days_remaining(due, _SEEN) == 30
    assert days_remaining(due, _SEEN + timedelta(days=31)) == -1
    assert days_remaining(None, _SEEN) is None
