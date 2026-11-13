"""Open-findings trend and mean-time-to-remediate, reconstructed from triage history.

Pure functions over plain dicts — the API assembles the inputs from the triage store
and hands them in; nothing here touches a repository.

Inputs
------
``issues`` — one dict per tracked vulnerability (a fingerprint), e.g. a triage-map
row plus its severity::

    {"fingerprint": str, "severity": "critical"|"high"|"medium"|"low"|"info",
     "first_seen": datetime | None, "status": str, "updated_at": datetime | None}

``history`` — triage history rows (as ``Repository.triage_history`` returns them),
in any order::

    {"fingerprint": str, "status": str, "at": datetime, "id"?: int}

Statuses are the triage vocabulary: ``new``, ``confirmed`` (open), ``fixed``,
``false_positive`` (closed), ``accepted_risk`` (accepted). Naive datetimes are read
as UTC. Rows with equal ``at`` are ordered by ``id`` when present, else by input
position.

Reconstruction rule
-------------------
An issue's status at an instant is the status of its latest history row at or
before that instant; before its first row it is ``new``. If the issue's current
``status`` differs from its latest history row (a status written without a history
row), that status is taken to apply from ``updated_at`` — or from ``first_seen``
when there is no ``updated_at`` and no history at all.

Call surface::

    compute_trend(issues, history, *, days: int, now: datetime, tz: tzinfo = UTC)
        -> list[TrendPoint]                        # oldest day first, len == days
    TrendPoint.to_dict() -> {"date": "YYYY-MM-DD",
                             "open": {critical, high, medium, low, info},
                             "new": int, "fixed": int, "accepted": int,
                             "dismissed": int}
    mttr_days(history, issues, *, now: datetime) -> dict[severity, float | None]
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta, tzinfo
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
OPEN_STATUSES = frozenset({"new", "confirmed"})
#: Remediation. A false positive closes an issue but fixes nothing, so it is counted
#: as ``dismissed``, never as fixed (report-claims R41).
FIXED_STATUSES = frozenset({"fixed"})
ACCEPTED_STATUS = "accepted_risk"
DISMISSED_STATUS = "false_positive"

_MAX_DAYS = 3660


@dataclass(frozen=True)
class TrendPoint:
    """One calendar day of the trend. ``open`` is the count at the end of the day."""

    date: date
    open: dict[str, int] = field(default_factory=lambda: {s: 0 for s in SEVERITIES})
    new: int = 0
    fixed: int = 0
    accepted: int = 0
    dismissed: int = 0

    @property
    def open_total(self) -> int:
        return sum(self.open.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "date": self.date.isoformat(),
            "open": {s: int(self.open.get(s, 0)) for s in SEVERITIES},
            "new": self.new,
            "fixed": self.fixed,
            "accepted": self.accepted,
            "dismissed": self.dismissed,
        }


# ------------------------------------------------------------------ helpers
def _aware(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _severity(issue: Mapping) -> str:
    sev = str(issue.get("severity") or "info").lower()
    return sev if sev in SEVERITIES else "info"


def _status(value: Any) -> str:
    return str(value or "new").lower()


def _timelines(
    issues: Iterable[Mapping], history: Iterable[Mapping]
) -> list[tuple[Mapping, datetime, list[tuple[datetime, str]]]]:
    """Per issue with a first_seen: ``(issue, first_seen, [(at, status), ...] ascending)``."""
    rows_by_fp: dict[str, list[tuple[datetime, int, int, str]]] = defaultdict(list)
    for pos, row in enumerate(history):
        at = _aware(row.get("at"))
        fp = row.get("fingerprint")
        if at is None or not fp:
            continue
        rid = row.get("id")
        rows_by_fp[str(fp)].append(
            (at, int(rid) if isinstance(rid, int) else pos, pos, _status(row.get("status")))
        )

    out = []
    for issue in issues:
        first_seen = _aware(issue.get("first_seen"))
        if first_seen is None:
            continue
        raw = sorted(rows_by_fp.get(str(issue.get("fingerprint")), ()))
        rows = [(at, st) for at, _, _, st in raw]
        current = issue.get("status")
        if current is not None:
            current = _status(current)
            updated = _aware(issue.get("updated_at"))
            if not rows:
                if current != "new":
                    rows.append((updated or first_seen, current))
            elif current != rows[-1][1] and updated is not None and updated >= rows[-1][0]:
                rows.append((updated, current))
        out.append((issue, first_seen, rows))
    return out


# ------------------------------------------------------------------ trend
def compute_trend(
    issues: list[dict],
    history: list[dict],
    *,
    days: int,
    now: datetime,
    tz: tzinfo = UTC,
) -> list[TrendPoint]:
    """Daily open/new/fixed/accepted counts for the ``days`` calendar days ending today.

    Days are calendar days in ``tz``; "today" is ``now`` converted to ``tz`` and is the
    last point. For each day:

    * ``open[sev]`` — issues with ``first_seen`` <= end of day whose reconstructed
      status at end of day is ``new``/``confirmed``;
    * ``new`` — issues whose ``first_seen`` falls on the day;
    * ``fixed`` — history transitions *into* ``fixed`` from another status, on the
      day (a reopen then re-fix counts twice);
    * ``accepted`` — transitions into ``accepted_risk`` on the day;
    * ``dismissed`` — transitions into ``false_positive`` on the day (closed, but not a
      fix).

    Transitions dated before the issue's ``first_seen`` day still set its status but
    are not counted as fixed/accepted events. Issues without ``first_seen`` are
    ignored. Raises ``ValueError`` for ``days`` outside 1..3660.
    Runs in O(issues + history log history + days).
    """
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= _MAX_DAYS:
        raise ValueError(f"days must be an integer in 1..{_MAX_DAYS}")
    now_aware = _aware(now)
    if now_aware is None:
        raise ValueError("now must be a datetime")
    today = now_aware.astimezone(tz).date()
    start = today - timedelta(days=days - 1)

    def day_index(at: datetime) -> int:
        return (at.astimezone(tz).date() - start).days

    open_delta = {s: [0] * (days + 1) for s in SEVERITIES}
    new_counts = [0] * days
    fixed_counts = [0] * days
    accepted_counts = [0] * days
    dismissed_counts = [0] * days

    for issue, first_seen, rows in _timelines(issues, history):
        sev = _severity(issue)
        fs_day = day_index(first_seen)
        if 0 <= fs_day < days:
            new_counts[fs_day] += 1

        # End-of-day status change points: (day, status at end of that day).
        changes: list[tuple[int, str]] = []
        prev = "new"
        for at, status in rows:
            d = day_index(at)
            if prev not in FIXED_STATUSES and status in FIXED_STATUSES:
                if fs_day <= d and 0 <= d < days:
                    fixed_counts[d] += 1
            elif prev != ACCEPTED_STATUS and status == ACCEPTED_STATUS:
                if fs_day <= d and 0 <= d < days:
                    accepted_counts[d] += 1
            elif prev != DISMISSED_STATUS and status == DISMISSED_STATUS:
                if fs_day <= d and 0 <= d < days:
                    dismissed_counts[d] += 1
            prev = status
            if changes and changes[-1][0] == d:
                changes[-1] = (d, status)
            else:
                changes.append((d, status))

        # Walk the day axis at change points, marking open intervals in the diff array.
        points = sorted({fs_day, *(d for d, _ in changes)})
        ci = 0
        status = "new"
        for i, d in enumerate(points):
            while ci < len(changes) and changes[ci][0] <= d:
                status = changes[ci][1]
                ci += 1
            is_open = d >= fs_day and status in OPEN_STATUSES
            if not is_open:
                continue
            seg_end = points[i + 1] if i + 1 < len(points) else days
            lo, hi = max(d, 0), min(seg_end, days)
            if lo < hi:
                open_delta[sev][lo] += 1
                open_delta[sev][hi] -= 1

    running = {s: 0 for s in SEVERITIES}
    out: list[TrendPoint] = []
    for i in range(days):
        for s in SEVERITIES:
            running[s] += open_delta[s][i]
        out.append(
            TrendPoint(
                date=start + timedelta(days=i),
                open=dict(running),
                new=new_counts[i],
                fixed=fixed_counts[i],
                accepted=accepted_counts[i],
                dismissed=dismissed_counts[i],
            )
        )
    return out


def end_of_day(day: date, tz: tzinfo = UTC) -> datetime:
    """Exclusive end of ``day`` in ``tz`` (the next local midnight)."""
    return datetime.combine(day + timedelta(days=1), time.min, tzinfo=tz)


# ------------------------------------------------------------------ MTTR
def mttr_days(
    history: list[dict], issues: list[dict], *, now: datetime
) -> dict[str, float | None]:
    """Mean days from ``first_seen`` to the first transition to ``fixed``, per severity.

    Only ``fixed`` counts as remediation (not ``false_positive`` / ``accepted_risk``).
    Transitions after ``now`` and before ``first_seen`` are ignored. Severities with
    no remediated issue map to ``None``. Values are rounded to 2 decimals.
    """
    now_aware = _aware(now)
    if now_aware is None:
        raise ValueError("now must be a datetime")
    totals = {s: 0.0 for s in SEVERITIES}
    counts = {s: 0 for s in SEVERITIES}
    for issue, first_seen, rows in _timelines(issues, history):
        prev = "new"
        for at, status in rows:
            if at > now_aware:
                break
            if status == "fixed" and prev != "fixed" and at >= first_seen:
                sev = _severity(issue)
                totals[sev] += (at - first_seen).total_seconds() / 86400.0
                counts[sev] += 1
                break
            prev = status
    return {s: (round(totals[s] / counts[s], 2) if counts[s] else None) for s in SEVERITIES}


__all__ = [
    "ACCEPTED_STATUS",
    "FIXED_STATUSES",
    "OPEN_STATUSES",
    "SEVERITIES",
    "TrendPoint",
    "compute_trend",
    "end_of_day",
    "mttr_days",
]
