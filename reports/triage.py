"""Which findings a person's triage takes out of a report's counts. One rule for every surface.

The executive brief dropped findings triaged false positive, accepted risk or fixed;
the technical report, compliance, SARIF and JUnit counted every one, so the same
scan had two totals, a false positive still failed PCI DSS and the CI build, and the
brief's "every number here appears in the technical report" was untrue
(report-claims R12, R13). The trend chart counted a false positive as a fix (R41).

The rule, read by :class:`reports.model.ScanReport` and so by every renderer:

* ``false_positive`` — not an issue: out of every total, posture, gap and gate.
* ``accepted_risk`` — a real issue its owner accepted: out of the same, and listed
  as accepted so the decision stays visible.
* ``fixed`` — closed only when the verdict post-dates the scan (the scan saw it,
  it was fixed afterwards). A finding marked fixed *before* the scan that the scan
  still observed has regressed, and is open.
* anything else (``new``, ``confirmed``, no triage) — open.

Closed findings are never silently dropped: every report lists them with the
verdict, and the JSON and SARIF carry them marked as such.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

FALSE_POSITIVE = "false_positive"
ACCEPTED_RISK = "accepted_risk"
FIXED = "fixed"

#: How each closing verdict reads in a report.
LABELS = {
    FALSE_POSITIVE: "false positive",
    ACCEPTED_RISK: "accepted risk",
    FIXED: "fixed since this scan",
}


def _aware(value: Any) -> datetime | None:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def closed_status(entry: Mapping | None, scan_started: Any = None) -> str | None:
    """The verdict that takes this finding out of the report's counts, or None if it
    is open. ``entry`` is the finding's triage (``status``, ``updated_at``);
    ``scan_started`` the scan's start, which decides whether ``fixed`` is a later
    fix or a regression."""
    status = str((entry or {}).get("status") or "new").lower()
    if status in (FALSE_POSITIVE, ACCEPTED_RISK):
        return status
    if status == FIXED:
        updated = _aware((entry or {}).get("updated_at"))
        started = _aware(scan_started)
        if updated is not None and started is not None and updated <= started:
            return None  # fixed before this scan, which still saw it: regressed
        return FIXED
    return None
