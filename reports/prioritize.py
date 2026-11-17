"""Deterministic finding prioritisation — a triage assistant without an LLM.

A scan of a real application returns hundreds of findings (the humnews.pk run
returned 239). "Which do I fix first?" is the question every operator asks next,
and the honest answer is not "sort by severity" — a CRITICAL that is unverified,
behind a login, and already marked *accepted risk* should sit below a verified HIGH
reachable by anyone on the internet.

This module turns the signals the scan *already captured* into a single 0–100
priority score and, just as importantly, the **reasons** for it. It is pure
functions over plain dicts — no network, no model, no randomness — so the same
finding always scores the same, and the score can be recomputed and audited offline.
That determinism is the point: an evaluating client can read exactly why finding A
outranks finding B, which no LLM ranking can offer.

The score composes five independent signals, each contributing to a weighted total:

* **Technical severity** — the CVSS v3.1 base score the check declared, falling back
  to the severity band when a finding is unscored. This is the bulk of the weight:
  a low-severity issue never outranks a critical one on circumstance alone.
* **Confidence** — a *verified* finding (reproducible proof, see ``Finding.verified``)
  is worth acting on now; an inferential one is worth confirming first, so it is
  nudged down, never up. We never invent danger that the evidence does not support.
* **Exposure** — a finding reachable without authentication is exposed to the whole
  internet; one that needs a valid login is reachable only by people who already got
  in. Anonymous reach raises priority.
* **Urgency** — an open finding past its remediation SLA, or one that has sat open
  for a long time, is more urgent than one found today.
* **Asset criticality** — the same bug on a payment service outranks it on a
  marketing microsite. Supplied by the caller (assets carry a criticality); defaults
  to ``medium`` so a finding with no asset context is neither inflated nor buried.

A finding whose triage status is terminal — ``false_positive`` or ``accepted_risk``
— is clamped to the bottom band regardless of its technical score: a human already
decided it is not work to do, and the queue should reflect that decision, not fight
it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Severity-band fallback score, on the CVSS 0–10 scale, for an *unscored* finding
# (``cvss is None``). Real findings carry per-check CVSS metrics; this only catches
# the gap so an unscored critical is not treated as harmless.
_SEVERITY_FALLBACK: dict[str, float] = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 3.0,
    "info": 1.0,
}

# Asset criticality → multiplier on the exposure/urgency circumstance, and a small
# additive nudge. A critical asset cannot turn a LOW into a P1 on its own (severity
# dominates), but it breaks ties and lifts borderline findings.
_ASSET_WEIGHT: dict[str, float] = {
    "critical": 1.0,
    "high": 0.7,
    "medium": 0.4,
    "low": 0.15,
}

# Triage statuses a human has closed. A finding in one of these never ranks as work
# to do, whatever its technical score.
_CLOSED_STATUSES = frozenset({"false_positive", "accepted_risk", "fixed"})

# Band thresholds on the final 0–100 score. P1 is "drop everything", P4 is "when you
# get to it". Chosen so a verified, internet-reachable critical lands in P1 and a
# low-severity informational lands in P4.
_BANDS: tuple[tuple[float, str], ...] = (
    (80.0, "P1"),
    (50.0, "P2"),
    (30.0, "P3"),
    (0.0, "P4"),
)


@dataclass(frozen=True)
class Priority:
    """A finding's computed priority: a 0–100 ``score``, a ``band`` (P1–P4), and the
    human-readable ``factors`` that produced it — each a short phrase the report and
    the dashboard show verbatim, so the ranking is always explainable."""

    score: float
    band: str
    factors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"score": self.score, "band": self.band, "factors": list(self.factors)}


def _technical_score(issue: dict) -> tuple[float, str]:
    """0–10 technical severity and the phrase describing it. Prefers the CVSS base
    score; falls back to the severity band only when the finding is unscored."""
    cvss = issue.get("cvss_score")
    severity = str(issue.get("severity", "info")).lower()
    if isinstance(cvss, (int, float)) and cvss > 0:
        return float(cvss), f"CVSS {float(cvss):.1f} ({severity})"
    base = _SEVERITY_FALLBACK.get(severity, 1.0)
    return base, f"{severity} severity (unscored)"


def prioritize(issue: dict, *, asset_criticality: str = "medium") -> Priority:
    """Score one issue dict (as :meth:`AppState.list_issues` produces) 0–100.

    Recognised keys (all optional except they drive the score when present):
    ``severity``, ``cvss_score``, ``verified``, ``provenance``, ``requires_auth``, ``status``,
    ``sla_breached``, ``age_days``, ``occurrences``, ``kind``. Unknown or missing keys are
    treated as the neutral default — a sparse issue still scores, just with fewer
    factors cited.
    """
    factors: list[str] = []

    # --- technical severity: 0–10 → up to 65 points, the dominant term.
    tech, tech_phrase = _technical_score(issue)
    score = (tech / 10.0) * 65.0
    factors.append(tech_phrase)

    # --- confidence: verified evidence is actionable now, so it earns a small bonus;
    # an inferential finding is discounted (it might not reproduce), never inflated.
    # We never invent danger the evidence does not support. An inferred finding is
    # discounted even when its signal reproduced: a reproducible difference between
    # two responses is still only a difference (20 LDAP "injections" on
    # app.nexusline.io were two validation errors that reproduced every time).
    if issue.get("verified") and issue.get("provenance") != "inferred":
        score += 5.0
        factors.append("verified (reproducible evidence)")
    else:
        score *= 0.8
        factors.append("unverified (needs confirmation)")

    # --- exposure: anonymous reach is the whole internet; auth-gated is not.
    requires_auth = issue.get("requires_auth")
    if requires_auth is False:
        # Scaled by technical severity: anonymous reach makes a serious bug more
        # urgent, but must not lift a trivial finding above a serious one.
        score += 12.0 * (tech / 10.0)
        factors.append("reachable without authentication")
    elif requires_auth is True:
        factors.append("requires a valid login")

    # --- urgency: SLA breach is a hard signal; age is a soft one.
    if issue.get("sla_breached"):
        score += 10.0
        factors.append("past remediation SLA")
    else:
        age = issue.get("age_days")
        if isinstance(age, (int, float)) and age >= 30:
            score += min(6.0, (age - 30) / 30.0 * 3.0 + 3.0)
            factors.append(f"open {int(age)} days")

    # --- breadth: the same vulnerability on many endpoints is more work left undone.
    occurrences = issue.get("occurrences")
    if isinstance(occurrences, (int, float)) and occurrences > 1:
        score += min(5.0, float(occurrences))
        factors.append(f"{int(occurrences)} occurrences")

    # --- asset criticality: multiplies the circumstantial headroom above severity,
    # plus a small additive lift. Cannot by itself promote a low-severity finding.
    weight = _ASSET_WEIGHT.get(str(asset_criticality).lower(), _ASSET_WEIGHT["medium"])
    if asset_criticality and str(asset_criticality).lower() != "medium":
        score += weight * 6.0
        factors.append(f"{str(asset_criticality).lower()}-criticality asset")

    # --- human override: a closed verdict sinks to the bottom, with the reason.
    status = str(issue.get("status", "new")).lower()
    if status in _CLOSED_STATUSES:
        score = min(score, 5.0)
        factors.append(f"triaged as {status.replace('_', ' ')}")
    # --- a note is information, not work: it never outranks an issue (R9).
    if issue.get("kind") == "note":
        score = min(score, 5.0)
        factors.append("informational note (no risk on its own)")

    score = round(max(0.0, min(100.0, score)), 1)
    return Priority(score=score, band=_band_for(score), factors=factors)


def _band_for(score: float) -> str:
    for threshold, band in _BANDS:
        if score >= threshold:
            return band
    return "P4"


def rank(issues: list[dict], asset_criticality: dict[str, str] | None = None) -> list[dict]:
    """Attach a ``priority`` dict to each issue and return them highest-first.

    ``asset_criticality`` maps a workspace/asset id to its criticality band; an
    issue is scored against the highest criticality among the assets it appears on
    (the worst case), defaulting to ``medium``. The input issues are not mutated — a
    shallow copy with the ``priority`` key added is returned.
    """
    asset_criticality = asset_criticality or {}
    ranked: list[dict] = []
    for issue in issues:
        crit = _worst_criticality(issue, asset_criticality)
        p = prioritize(issue, asset_criticality=crit)
        ranked.append({**issue, "priority": p.to_dict()})
    ranked.sort(key=lambda i: i["priority"]["score"], reverse=True)
    return ranked


def _worst_criticality(issue: dict, asset_criticality: dict[str, str]) -> str:
    """The highest asset criticality among the assets/workspaces an issue touches."""
    if not asset_criticality:
        return "medium"
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    best = "medium"
    for key in issue.get("workspace_ids", []) or []:
        crit = asset_criticality.get(key)
        if crit and order.get(crit, 2) < order.get(best, 2):
            best = crit
    return best


__all__ = ["Priority", "prioritize", "rank"]
