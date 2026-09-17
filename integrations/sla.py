"""Remediation SLA policy — when a finding is due, and whether it is overdue.

Pure functions over datetimes. A policy is a mapping of severity → days-to-fix
(``None`` means "no deadline"); :data:`DEFAULT_SLA` is the conventional one. The API
stores an optional per-workspace override as JSON in the same shape.

Naive datetimes are treated as UTC so that a timestamp read back from storage
compares cleanly with ``datetime.now(UTC)``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Final

#: Days allowed to remediate a finding of each severity. ``None`` = no deadline.
DEFAULT_SLA: Final[dict[str, int | None]] = {
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": 180,
    "info": None,
}


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def due_date(
    severity: str,
    first_seen: datetime,
    policy: dict[str, int | None] | None = None,
) -> datetime | None:
    """Deadline for a finding first observed at ``first_seen``.

    Returns ``None`` when the policy sets no deadline for the severity (``info`` by
    default) or the severity is unknown to the policy.
    """
    days = (policy if policy is not None else DEFAULT_SLA).get(str(severity).lower())
    if days is None:
        return None
    return _aware(first_seen) + timedelta(days=int(days))


def is_breached(due: datetime | None, now: datetime) -> bool:
    """True once ``now`` is past ``due``. A finding with no deadline never breaches."""
    if due is None:
        return False
    return _aware(now) > _aware(due)


def days_remaining(due: datetime | None, now: datetime) -> int | None:
    """Whole days until the deadline (negative once overdue), or ``None`` if none."""
    if due is None:
        return None
    return (_aware(due) - _aware(now)).days


__all__ = ["DEFAULT_SLA", "days_remaining", "due_date", "is_breached"]
