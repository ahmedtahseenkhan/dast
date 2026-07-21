"""Cron / interval schedule engine.

A :class:`ScheduleSpec` is either a 5-field cron string (``min hour dom month dow``,
UTC) or a fixed interval in seconds. :meth:`ScheduleSpec.next_after` returns the next
fire time strictly after a given instant — the one primitive the scheduler needs.

The cron parser supports ``*``, ``a``, ``a-b``, ``a,b`` and ``*/n`` (and combinations)
per field, with standard day-of-month / day-of-week OR-semantics. Everything is pure
and takes ``now`` as an argument, so scheduling behaviour is deterministic under test.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

_FIELD_BOUNDS = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 6)]  # min hour dom month dow
_MAX_LOOKAHEAD_DAYS = 366


def _parse_field(token: str, lo: int, hi: int) -> set[int]:
    values: set[int] = set()
    for part in token.split(","):
        step = 1
        if "/" in part:
            part, _, step_s = part.partition("/")
            step = int(step_s)
            if step <= 0:
                raise ValueError(f"invalid step in cron field: {token!r}")
        if part in ("*", ""):
            start, end = lo, hi
        elif "-" in part:
            a, _, b = part.partition("-")
            start, end = int(a), int(b)
        else:
            start = end = int(part)
        if start < lo or end > hi or start > end:
            raise ValueError(f"cron field out of range [{lo},{hi}]: {token!r}")
        values.update(range(start, end + 1, step))
    return values


@dataclass(frozen=True)
class _Cron:
    minute: set[int]
    hour: set[int]
    dom: set[int]
    month: set[int]
    dow: set[int]
    dom_restricted: bool
    dow_restricted: bool

    def matches(self, dt: datetime) -> bool:
        if dt.minute not in self.minute or dt.hour not in self.hour:
            return False
        if dt.month not in self.month:
            return False
        dom_ok = dt.day in self.dom
        dow_ok = (dt.weekday() + 1) % 7 in self.dow  # cron: Sun=0..Sat=6
        # Standard cron: if both DOM and DOW are restricted, match on EITHER.
        if self.dom_restricted and self.dow_restricted:
            return dom_ok or dow_ok
        return dom_ok and dow_ok


def _parse_cron(expr: str) -> _Cron:
    parts = expr.split()
    if len(parts) != 5:
        raise ValueError(f"cron must have 5 fields, got {len(parts)}: {expr!r}")
    fields = [_parse_field(tok, lo, hi) for tok, (lo, hi) in zip(parts, _FIELD_BOUNDS, strict=True)]
    return _Cron(
        minute=fields[0], hour=fields[1], dom=fields[2], month=fields[3], dow=fields[4],
        dom_restricted=parts[2] != "*", dow_restricted=parts[4] != "*",
    )


def cron_next_after(expr: str, after: datetime) -> datetime:
    """Next UTC instant matching ``expr`` strictly after ``after`` (minute resolution)."""
    cron = _parse_cron(expr)
    # Start at the next whole minute after `after`.
    dt = after.astimezone(UTC).replace(second=0, microsecond=0) + timedelta(minutes=1)
    limit = dt + timedelta(days=_MAX_LOOKAHEAD_DAYS)
    while dt < limit:
        if cron.matches(dt):
            return dt
        dt += timedelta(minutes=1)
    raise ValueError(f"cron expression never matches within a year: {expr!r}")


@dataclass(frozen=True)
class ScheduleSpec:
    cron: str | None = None
    interval_seconds: int | None = None

    def __post_init__(self) -> None:
        if bool(self.cron) == bool(self.interval_seconds):
            raise ValueError("provide exactly one of cron / interval_seconds")
        if self.interval_seconds is not None and self.interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        if self.cron is not None:
            _parse_cron(self.cron)  # validate eagerly

    def next_after(self, after: datetime) -> datetime:
        if self.interval_seconds is not None:
            return after.astimezone(UTC) + timedelta(seconds=self.interval_seconds)
        assert self.cron is not None
        return cron_next_after(self.cron, after)


@dataclass
class Schedule:
    id: str
    seed_url: str
    spec: ScheduleSpec
    scan_config: dict = field(default_factory=dict)  # max_depth, active, etc.
    enabled: bool = True
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None

    def due(self, now: datetime) -> bool:
        return self.enabled and self.next_run_at is not None and now >= self.next_run_at

    def schedule_from(self, now: datetime) -> None:
        """(Re)compute the next fire time relative to ``now``."""
        self.next_run_at = self.spec.next_after(now)

    def mark_fired(self, now: datetime) -> None:
        self.last_run_at = now
        self.next_run_at = self.spec.next_after(now)
