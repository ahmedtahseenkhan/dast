"""Did the scan finish testing what it set out to test? One answer for every report.

A scan's findings are real however it ended. Its *absence* of findings is evidence
only when it ran to completion: a scan that failed, was stopped by a deadline or a
budget, lost its login half-way, or never reached the target found nothing because
it did not look. Each surface used to decide that on its own, and most decided on
``status == "completed"`` or on ``stop_reason`` alone, so a failed scan read "Clean",
compliance "No gaps observed", JUnit green, and the e-mail "found no vulnerabilities"
(report-claims R18, R34, R36). They all read :func:`scan_completeness` now.

Pure and dependency-free: the API, the reporters, notifications and the e-mail
summary import it, and it imports none of them.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

#: Ran to completion: an empty result means nothing was found in what was tested.
COMPLETE = "complete"
#: Ran, but stopped short of its plan (deadline, budget, cancel, lost session).
PARTIAL = "partial"
#: Tested nothing usable: failed, refused, or the target was never reached.
FAILED = "failed"
#: Has not finished yet (queued or running when the report was generated).
UNFINISHED = "unfinished"

_UNFINISHED_STATUSES = frozenset({"queued", "running", "cancelling", "pending", "waiting"})

# The scanner's own coverage warning for a lost session (api/state.py
# coverage_warnings). Read for scans recorded before ``session_lost`` was kept.
SESSION_LOST_MARKER = "authenticated session was lost"
_UNREACHABLE_MARKER = "target appears unreachable"

SESSION_LOST_REASON = (
    "The authenticated session was lost during the scan and could not be restored "
    "(a token expired, or re-authentication failed)."
)


#: How each detection pass (detection/passes.py) reads in a report.
_PASS_LABELS = {
    "passive": "passive checks",
    "site": "site-wide checks",
    "flow": "multi-step checks (stored XSS, access control, DOM)",
    "active": "input tests",
    "account": "login and account checks",
}


def unfinished_passes(stats: Mapping | None) -> str:
    """The detection passes a scan did not finish, as one clause, or "" when it
    finished them all (or the result predates pass accounting)."""
    parts = []
    for p in (stats or {}).get("passes") or []:
        if not isinstance(p, Mapping) or p.get("state") == "done":
            continue
        label = _PASS_LABELS.get(str(p.get("pass")), str(p.get("pass")))
        if p.get("state") == "not_run":
            parts.append(f"{label} not run")
        else:
            parts.append(f"{label} {p.get('done', 0)} of {p.get('total', 0)} "
                         f"{p.get('unit', '')}".rstrip())
    return "; ".join(parts)


@dataclass(frozen=True)
class Completeness:
    state: str = COMPLETE
    #: Why an absence of findings here is not evidence, as one sentence. Empty when
    #: the scan is complete.
    reason: str = ""

    @property
    def complete(self) -> bool:
        return self.state == COMPLETE

    @property
    def label(self) -> str:
        """A word or two for a status line."""
        return {
            COMPLETE: "Complete", PARTIAL: "Partial", FAILED: "Failed",
            UNFINISHED: "Not finished",
        }[self.state]

    def to_dict(self) -> dict[str, Any]:
        return {"complete": self.complete, "state": self.state, "reason": self.reason}


def input_counts(stats: Mapping | None) -> tuple[int, int] | None:
    """``(tested, total)`` inputs of the active pass, or None when it did not run.

    ``injectable_inputs`` is what the crawl *found*; reports labelled it "Inputs
    tested", so a FastAPI app's read 333 tested beside a banner saying 106 of 273.
    The active pass records what it tested (``inputs_tested`` of ``inputs_total``,
    after the per-scan cap). A result stored before it did has neither key; there,
    and only there, the found count is the best the result can say."""
    stats = stats or {}
    if "inputs_total" not in stats:
        found = stats.get("injectable_inputs")
        return (int(found), int(found)) if found is not None else None
    total = int(stats.get("inputs_total") or 0)
    if not total:
        return None
    return int(stats.get("inputs_tested") or 0), total


def inputs_tested_phrase(stats: Mapping | None) -> str | None:
    """"106 of 273 inputs", "12 inputs", "1 input", or None."""
    counts = input_counts(stats)
    if counts is None:
        return None
    tested, total = counts
    noun = "input" if total == 1 else "inputs"
    return f"{tested} of {total} {noun}" if tested != total else f"{total} {noun}"


def scan_completeness(status: str | None, stats: Mapping | None) -> Completeness:
    """How far the scan with this ``status`` and result/stats got.

    ``stats`` is the scan's result dict (or a report's stats, which is the same thing
    with a few keys dropped). Unknown statuses count as complete unless the stats say
    otherwise, so a report assembled outside the scan lifecycle (a campaign roll-up,
    a test) is judged on what it carries.
    """
    stats = stats or {}
    status = (status or "").lower()
    stop = str(stats.get("stop_reason") or "").strip()
    warnings = [str(w).lower() for w in stats.get("coverage_warnings") or []]

    if status == "refused":
        return Completeness(FAILED, "The scan was refused before it started (the target "
                                    "was out of scope or not authorized), so nothing was "
                                    "tested.")
    if status == "failed":
        return Completeness(FAILED, "The scan failed before it finished, so the target "
                                    "was not fully tested.")
    if status in _UNFINISHED_STATUSES:
        return Completeness(UNFINISHED, "The scan had not finished when this was "
                                        "generated.")
    if stop or status in {"stopped", "cancelled"}:
        why = stop or ("it was cancelled" if status == "cancelled" else "it was stopped")
        reason = (f"The scan stopped before it finished ({why}); anything it had not "
                  "reached was not tested.")
        detail = unfinished_passes(stats)
        if detail:
            reason += f" Not finished: {detail}."
        return Completeness(PARTIAL, reason)
    if stats.get("unreachable") or _UNREACHABLE_MARKER in str(stats.get("note") or "").lower():
        return Completeness(FAILED, "The target could not be reached (0 pages were "
                                    "crawled), so nothing was tested.")
    if stats.get("session_lost") or any(SESSION_LOST_MARKER in w for w in warnings):
        return Completeness(PARTIAL, SESSION_LOST_REASON + " From that point the scan "
                                     "tested the application logged out.")
    return Completeness()
