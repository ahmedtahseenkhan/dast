"""Remediation forecast — when open issues will be fixed, and which will miss their SLA.

Answers the questions a security lead is asked every week, from the organisation's
own triage history and nothing else: *how long do we take to fix a high?*, *which
open issues are going to blow their deadline?*, *is the backlog shrinking?*

**Why not just average past fix times.** The naive estimate — mean days from first
seen to fixed, over issues that were fixed — is biased low: the issues still open
are, by definition, the slow ones, and leaving them out pretends they do not exist.
This module uses the **Kaplan–Meier** estimator, the standard way to estimate a
time-to-event distribution when some events have not happened yet. Every issue
contributes: a fixed issue is an *event* at its fix time; an issue still open is
*censored* at its current age ("took at least this long"); an issue closed as false
positive or accepted risk is censored when it was closed (it stopped being at risk of
a fix). From the survival curve ``S(t)`` — the share of issues still unfixed ``t``
days after first being seen:

* **Typical fix time** per severity: the median (``S(t) ≤ 0.5``) and the 80th
  percentile (``S(t) ≤ 0.2``). Either is ``None`` when the history never gets there —
  reported as "more than N days", never invented.
* **SLA breach probability** for an open issue already ``a`` days old with a deadline
  at ``u`` days: ``P(T > u | T > a) = S(u) / S(a)`` — conditioning on its age matters,
  because an issue that has already survived 60 days is not a fresh one.
* **Predicted fix date**: the conditional median, the first ``t ≥ a`` where
  ``S(t) ≤ S(a) / 2``.

**Beyond the history.** Past the longest fix on record the curve carries no
information — it is flat only for lack of data — so an issue whose deadline lies
further out than any fix ever took is reported as ``unknown``, never as a certain miss —
unless ``S(last fix) / S(a)``, an upper bound on the chance to miss, is already below the
at-risk line, in which case it is safely on track.

A severity with fewer than :data:`MIN_EVENTS` fixes borrows the pooled curve of all
severities, and says so; with fewer than that overall there is no forecast at all,
and the result says why. **Backlog flow** is simpler arithmetic: issues first seen
vs. issues closed per week over the last eight weeks, projected linearly.

Pure functions over the same inputs as :mod:`reports.trends` (issue dicts plus triage
history rows); deterministic for a given ``now``. No model, no network.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .trends import OPEN_STATUSES, SEVERITIES, _aware, _severity, _status, _timelines

#: Fixes needed before a curve is trusted for one severity (else pooled), and overall.
MIN_EVENTS = 3
#: Breach-probability bands.
LIKELY = 0.5
AT_RISK = 0.2
#: Weeks of history the backlog-flow rates are averaged over.
FLOW_WEEKS = 8

_CLOSED_NOT_FIXED = frozenset({"false_positive", "accepted_risk"})
_DAY = 86400.0


# ------------------------------------------------------------- Kaplan–Meier
@dataclass(frozen=True)
class Survival:
    """A Kaplan–Meier curve: ``S(t)`` steps down at each distinct event time."""

    times: tuple[float, ...]
    surv: tuple[float, ...]
    events: int
    censored: int

    def at(self, t: float) -> float:
        """``S(t)``: share still unfixed at ``t`` days (right-continuous step)."""
        s = 1.0
        for ti, si in zip(self.times, self.surv, strict=True):
            if ti > t:
                break
            s = si
        return s

    def first_below(self, level: float, after: float = 0.0) -> float | None:
        """The first event time ``≥ after`` where ``S`` falls to ``level`` or below."""
        for ti, si in zip(self.times, self.surv, strict=True):
            if ti >= after and si <= level + 1e-12:
                return ti
        return None


def kaplan_meier(samples: list[tuple[float, bool]]) -> Survival:
    """Fit ``S(t)`` from ``(duration_days, fixed)`` pairs (``fixed`` False = censored)."""
    events_at: dict[float, int] = {}
    for d, fixed in samples:
        if fixed:
            events_at[d] = events_at.get(d, 0) + 1
    durations = sorted(d for d, _ in samples)
    times, surv = [], []
    s = 1.0
    for t in sorted(events_at):
        at_risk = sum(1 for d in durations if d >= t)
        if at_risk:
            s *= 1.0 - events_at[t] / at_risk
        times.append(t)
        surv.append(s)
    n_events = sum(events_at.values())
    return Survival(tuple(times), tuple(surv), n_events, len(samples) - n_events)


# ------------------------------------------------------------------ model
@dataclass(frozen=True)
class SeverityModel:
    severity: str
    #: "severity" — its own curve; "pooled" — too few fixes, all severities used;
    #: None — not enough history anywhere.
    basis: str | None
    events: int
    censored: int
    median_days: float | None
    p80_days: float | None
    #: When a quantile is never reached: the longest time observed, for "more than N".
    longest_days: float | None


@dataclass(frozen=True)
class IssueForecast:
    fingerprint: str
    title: str
    severity: str
    target_url: str
    age_days: float
    due: str | None
    #: overdue | likely | at_risk | on_track | no_deadline | unknown
    band: str
    #: P(miss the deadline | open this long); None when overdue / no deadline / no model.
    p_breach: float | None
    #: Conditional median fix date (ISO date), None when beyond the history.
    predicted_fix: str | None
    basis: str | None


@dataclass(frozen=True)
class Flow:
    weeks: int
    open_now: int
    arrivals_per_week: float
    closures_per_week: float
    #: Open count projected 4, 8 and 12 weeks ahead (linear, floored at 0).
    projected: dict[str, int]
    clears_in_weeks: float | None
    sentence: str


@dataclass(frozen=True)
class Forecast:
    generated_at: str
    models: list[SeverityModel]
    issues: list[IssueForecast]
    summary: dict[str, int]
    flow: Flow
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "models": [vars(m) for m in self.models],
            "issues": [vars(i) for i in self.issues],
            "summary": dict(self.summary),
            "flow": vars(self.flow),
            "notes": list(self.notes),
        }


# ------------------------------------------------------------------ build
def _samples(
    issues: list[Mapping], history: list[Mapping], now: datetime
) -> dict[str, list[tuple[float, bool]]]:
    """``(days, fixed)`` per severity: the event / censoring rule in the docstring."""
    out: dict[str, list[tuple[float, bool]]] = {s: [] for s in SEVERITIES}
    for issue, first_seen, rows in _timelines(issues, history):
        if first_seen > now:
            continue
        sample: tuple[float, bool] | None = None
        prev = "new"
        for at, status in rows:
            if at > now:
                break
            if at >= first_seen and status != prev:
                if status == "fixed":
                    sample = ((at - first_seen).total_seconds() / _DAY, True)
                    break
                if status in _CLOSED_NOT_FIXED:
                    sample = ((at - first_seen).total_seconds() / _DAY, False)
                elif status in OPEN_STATUSES:
                    sample = None  # reopened: at risk again
            prev = status
        if sample is None:
            sample = ((now - first_seen).total_seconds() / _DAY, False)
        out[_severity(issue)].append((max(0.0, sample[0]), sample[1]))
    return out


def _model(sev: str, curve: Survival | None, basis: str | None, own: Survival) -> SeverityModel:
    if curve is None:
        return SeverityModel(sev, None, own.events, own.censored, None, None, None)
    median = curve.first_below(0.5)
    p80 = curve.first_below(0.2)
    longest = max(curve.times) if curve.times else None
    return SeverityModel(
        sev, basis, own.events, own.censored,
        round(median, 1) if median is not None else None,
        round(p80, 1) if p80 is not None else None,
        round(longest, 1) if longest is not None and (median is None or p80 is None) else None,
    )


def _band(p: float) -> str:
    if p >= LIKELY:
        return "likely"
    if p >= AT_RISK:
        return "at_risk"
    return "on_track"


def build_forecast(
    issues: list[Mapping], history: list[Mapping], *, now: datetime, horizon_days: int = 30
) -> Forecast:
    """The forecast over ``issues`` (dicts as ``AppState.list_issues`` returns them —
    ``fingerprint``, ``severity``, ``first_seen``, ``status``, ``updated_at``,
    ``sla_due``/``due_at``, ``title``, ``target_url``) and their triage ``history``.
    ``horizon_days`` bounds the "likely to miss in the next N days" count."""
    now_aware = _aware(now)
    if now_aware is None:
        raise ValueError("now must be a datetime")
    samples = _samples(issues, history, now_aware)
    pooled_samples = [s for rows in samples.values() for s in rows]
    pooled = kaplan_meier(pooled_samples)
    notes: list[str] = []
    if pooled.events < MIN_EVENTS:
        notes.append(
            f"Not enough history to forecast yet: {pooled.events} issue(s) have been fixed so "
            f"far, and at least {MIN_EVENTS} are needed. Mark issues fixed (or retest them) "
            "as they are remediated and the forecast will appear."
        )

    curves: dict[str, tuple[Survival | None, str | None]] = {}
    models: list[SeverityModel] = []
    for sev in SEVERITIES:
        own = kaplan_meier(samples[sev])
        if own.events >= MIN_EVENTS:
            curves[sev] = (own, "severity")
        elif pooled.events >= MIN_EVENTS:
            curves[sev] = (pooled, "pooled")
        else:
            curves[sev] = (None, None)
        if samples[sev]:
            models.append(_model(sev, *curves[sev], own))
    if any(m.basis == "pooled" for m in models):
        notes.append(
            f"Severities with fewer than {MIN_EVENTS} fixes use the curve of all severities "
            "together; their numbers will sharpen as more are fixed."
        )

    # ---- per open issue
    forecasts: list[IssueForecast] = []
    for issue in issues:
        if _status(issue.get("status")) not in OPEN_STATUSES:
            continue
        first_seen = _aware(issue.get("first_seen"))
        if first_seen is None:
            continue
        sev = _severity(issue)
        curve, basis = curves[sev]
        age = max(0.0, (now_aware - first_seen).total_seconds() / _DAY)
        due = _aware(issue.get("due_at")) or _aware(issue.get("sla_due"))
        p: float | None = None
        predicted: str | None = None
        if curve is not None:
            s_age = curve.at(age)
            if s_age > 0:
                t_half = curve.first_below(s_age / 2, after=age)
                if t_half is not None:
                    predicted = (first_seen + timedelta(days=t_half)).date().isoformat()
        if due is None:
            band = "no_deadline"
        elif due <= now_aware:
            band = "overdue"
        elif curve is None:
            band = "unknown"
        else:
            s_age = curve.at(age)
            due_days = (due - first_seen).total_seconds() / _DAY
            if s_age <= 0:
                band = "unknown"  # older than every fix on record
            elif due_days > curve.times[-1]:
                # The curve says nothing past its last observed fix: S is flat there only
                # for lack of data, and S(u)/S(a) would read as a false 100%. S can only
                # fall, though, so S(last)/S(a) bounds the chance from above — when even
                # that is small the issue is on track; otherwise there is no estimate.
                bound = curve.surv[-1] / s_age
                band = "on_track" if bound < AT_RISK else "unknown"
            else:
                p = round(curve.at(due_days) / s_age, 3)
                band = _band(p)
        forecasts.append(IssueForecast(
            fingerprint=str(issue.get("fingerprint") or ""), title=str(issue.get("title") or ""),
            severity=sev, target_url=str(issue.get("target_url") or ""), age_days=round(age, 1),
            due=due.date().isoformat() if due else None, band=band, p_breach=p,
            predicted_fix=predicted, basis=basis,
        ))
    order = {"overdue": 0, "likely": 1, "at_risk": 2, "unknown": 3, "on_track": 4,
             "no_deadline": 5}
    sev_rank = {s: i for i, s in enumerate(SEVERITIES)}
    forecasts.sort(key=lambda f: (order[f.band], -(f.p_breach or 0), f.due or "9999",
                                  sev_rank[f.severity]))

    horizon = now_aware + timedelta(days=horizon_days)
    summary = {band: sum(1 for f in forecasts if f.band == band) for band in order}
    summary["likely_within_horizon"] = sum(
        1 for f in forecasts
        if f.band == "likely" and f.due and _aware(f.due + "T00:00:00+00:00") <= horizon
    )
    summary["horizon_days"] = horizon_days

    return Forecast(
        generated_at=now_aware.isoformat(), models=models, issues=forecasts, summary=summary,
        flow=_flow(issues, history, now_aware), notes=notes,
    )


def _flow(issues: list[Mapping], history: list[Mapping], now: datetime) -> Flow:
    since = now - timedelta(weeks=FLOW_WEEKS)
    arrivals = 0
    closures = 0
    for _issue, first_seen, rows in _timelines(issues, history):
        if since < first_seen <= now:
            arrivals += 1
        prev = "new"
        for at, status in rows:
            if at > now:
                break
            if since < at and prev in OPEN_STATUSES and status not in OPEN_STATUSES:
                closures += 1
            prev = status
    open_now = sum(1 for i in issues if _status(i.get("status")) in OPEN_STATUSES)
    a = arrivals / FLOW_WEEKS
    c = closures / FLOW_WEEKS
    net = a - c
    projected = {f"{w}w": max(0, round(open_now + net * w)) for w in (4, 8, 12)}
    clears = round(open_now / (c - a), 1) if c > a and open_now else None
    if clears is not None and clears > 52:
        clears = None  # effectively flat: "clears in 112 weeks" is noise, not a forecast
    if open_now == 0:
        sentence = "No open issues."
    elif arrivals == 0 and closures == 0:
        sentence = (f"No issues opened or closed in the last {FLOW_WEEKS} weeks; the "
                    f"{open_now} open issue(s) are not moving.")
    elif clears is not None:
        sentence = (f"Closing {c:.1f} a week against {a:.1f} new: at this pace the open "
                    f"backlog of {open_now} clears in about {clears:g} weeks.")
    elif net > 0:
        sentence = (f"{a:.1f} new issues a week against {c:.1f} closed: the backlog grows by "
                    f"about {net:.1f} a week — {projected['12w']} open in 12 weeks at this pace.")
    else:
        sentence = (f"Closing about as fast as new issues arrive ({c:.1f} closed against "
                    f"{a:.1f} new a week): the backlog of {open_now} is holding steady, not "
                    "shrinking.")
    return Flow(FLOW_WEEKS, open_now, round(a, 2), round(c, 2), projected, clears, sentence)


__all__ = ["Forecast", "IssueForecast", "SeverityModel", "Survival", "build_forecast",
           "kaplan_meier"]
