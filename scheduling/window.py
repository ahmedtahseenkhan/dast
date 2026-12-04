"""When a target may be scanned: a weekly window of days and hours.

Production systems are often tested only outside business hours. A scan, saved target
or schedule carries a window; a scan started outside it waits until it opens, a scan
running when it closes stops (and says so), and the rest is tested in the next window
by a continuation scan.

``days`` are the days a window *opens* (0 = Monday … 6 = Sunday), ``start``/``end`` are
local "HH:MM" in ``timezone``; an ``end`` at or before ``start`` runs past midnight
(22:00-06:00 opens Monday night and closes Tuesday morning). Pure functions over
aware datetimes, so behaviour is deterministic under test.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_DAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def _hm(value: str) -> time:
    hours, minutes = value.split(":", 1)
    return time(int(hours), int(minutes))


@dataclass(frozen=True)
class ScanWindow:
    days: tuple[int, ...]
    start: time
    end: time
    timezone: str = "UTC"

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> ScanWindow | None:
        if not raw:
            return None
        return cls(days=tuple(sorted(set(int(d) for d in raw.get("days") or range(7)))),
                   start=_hm(str(raw["start"])), end=_hm(str(raw["end"])),
                   timezone=str(raw.get("timezone") or "UTC"))

    @property
    def zone(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)

    @property
    def overnight(self) -> bool:
        return self.end <= self.start

    def _openings(self, around: datetime) -> list[tuple[datetime, datetime]]:
        """The (open, close) intervals, in UTC, that start within a day of ``around``
        or in the week after it."""
        local = around.astimezone(self.zone)
        out = []
        for offset in range(-1, 9):
            day: date = local.date() + timedelta(days=offset)
            if day.weekday() not in self.days:
                continue
            opens = datetime.combine(day, self.start, self.zone)
            closes = datetime.combine(day + timedelta(days=1 if self.overnight else 0),
                                      self.end, self.zone)
            out.append((opens.astimezone(UTC), closes.astimezone(UTC)))
        return out

    def current(self, at: datetime) -> tuple[datetime, datetime] | None:
        """The opening ``at`` falls in, or None when the window is closed."""
        for opens, closes in self._openings(at):
            if opens <= at < closes:
                return opens, closes
        return None

    def is_open(self, at: datetime) -> bool:
        return self.current(at) is not None

    def next_open(self, after: datetime) -> datetime:
        """When the window next opens after ``after`` (``after`` itself if open)."""
        if self.is_open(after):
            return after
        return min(opens for opens, _ in self._openings(after) if opens > after)

    def closes_at(self, at: datetime) -> datetime | None:
        """When the opening ``at`` falls in closes, or None when closed."""
        current = self.current(at)
        return current[1] if current is not None else None

    def describe(self) -> str:
        days = ", ".join(_DAY_NAMES[d] for d in self.days) if len(self.days) < 7 else "every day"
        return (f"{days} {self.start:%H:%M}-{self.end:%H:%M}"
                f"{' (overnight)' if self.overnight else ''} {self.timezone}")


def valid_timezone(name: str) -> bool:
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return False
    return True
