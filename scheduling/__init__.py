"""Recurring-scan scheduling — cron/interval specs and due-time computation.

Named ``scheduling`` (not ``platform``) to avoid shadowing the stdlib ``platform``
module. Pure and clock-injectable so the due-time logic is fully testable.
"""

from __future__ import annotations

from .engine import Schedule, ScheduleSpec, cron_next_after

__all__ = ["Schedule", "ScheduleSpec", "cron_next_after"]
