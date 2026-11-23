"""A finding's CVSS agrees with its own severity.

Each check carried one CVSS constant and the engine stamped it on every finding the
check produced, whatever severity branch fired: a Low "JWT without exp" carried the
class's 9.8, a Low wildcard CORS header 7.4, a Medium weak cipher 7.4. In 46 of 81
checks the CVSS band disagreed with the check's own severity, so most reports printed
"CVSS rates this class Medium in the abstract; the assessed Risk Level for this
instance is Low" (severity-calibration.md; audit root cause RC7).

Severity stays the operative rating: it is what ``--fail-on`` gates on and triage
sorts by, and each check sets it per branch from what it showed. CVSS is scored per
finding to match it, in the market-standard way NVD and Tenable band scores
(None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0):

* A check's class vector describes its default branch, and agrees with the class
  severity (tests/test_cvss_calibration.py holds every registered check to that).
* A branch reported at another severity takes the vector :data:`_BY_BRANCH` gives
  for that id and severity, applied in ``Finding.__post_init__`` so every
  construction path is covered, stored findings included.
* :data:`RATED_APART` lists the few ids whose Risk Level deliberately sits apart
  from the CVSS band, with the reason the report prints. Nothing else may.

A finding whose vector disagrees and has no entry keeps its vector, and a test fails:
the guard in tests/conftest.py checks every finding a test makes the scanner produce.
"""

from __future__ import annotations

from dataclasses import replace

from .cvss import (
    AUTH_BYPASS,
    CONDITIONAL_TAKEOVER,
    CORS_MISCONFIG,
    CORS_WILDCARD,
    CREDENTIAL_ATTACK_ENABLER,
    FULL_COMPROMISE,
    INFO_DISCLOSURE,
    MINOR_EXPOSURE,
    AttackComplexity,
    CvssMetrics,
    Impact,
    Scope,
    UserInteraction,
)


def band(metrics: CvssMetrics) -> str:
    """The severity name CVSS's qualitative rating corresponds to (``none`` is
    ``info``)."""
    rating = metrics.rating.lower()
    return "info" if rating == "none" else rating


#: Ids whose Risk Level deliberately differs from the CVSS band, and why. The report
#: prints the reason in place of a bare mismatch.
RATED_APART: dict[str, str] = dict.fromkeys(
    ("reflected-xss", "stored-xss", "dom-xss", "aspx-cookieless-xss",
     "llm-output-handling"),  # an AI feature's reply written into the page as HTML
    "CVSS v3.1 scores cross-site scripting by its impact in the victim's browser "
    "(Scope changed, Low confidentiality and integrity; FIRST's own reflected-XSS "
    "example scores 6.1). It is rated High here, as Burp Suite, ZAP and Invicti rate "
    "it, because the script runs in the victim's signed-in session.",
)

#: The vector for a branch reported at a severity its class vector does not fit.
_BY_BRANCH: dict[tuple[str, str], CvssMetrics] = {
    # An upload the server then executed is code execution, rated as command
    # injection is; an upload merely served back keeps the class's 8.8.
    ("file-upload", "critical"): FULL_COMPROMISE,
    # Credentialed origin reflection is the class's worst case; a bare wildcard only
    # exposes what is public anyway.
    ("cors-misconfiguration", "high"): CORS_MISCONFIG,
    ("cors-misconfiguration", "low"): CORS_WILDCARD,
    # A recovered HMAC secret forges any token: the same outcome, and rating, as a
    # signature the server never checks. The key-source headers are hints; a token
    # without exp only lengthens a stolen token's life.
    ("jwt-weakness", "critical"): AUTH_BYPASS,
    ("jwt-weakness", "medium"): CREDENTIAL_ATTACK_ENABLER,
    ("jwt-weakness", "low"): MINOR_EXPOSURE,
    # A token shown to be predictable: the guess is practical, the takeover still
    # needs it to land.
    ("session-token-entropy", "high"): CONDITIONAL_TAKEOVER,
    ("password-reset-token-quality", "high"): CONDITIONAL_TAKEOVER,
    # A key id or a token in a page names a credential without being one; insecure
    # PHP settings are worse than the version list phpinfo() is reported for.
    ("sensitive-data-exposure", "medium"): INFO_DISCLOSURE,
    # A limit that any client resets by naming a new X-Forwarded-For: brute force is
    # open again, as with a missing limit, but shown rather than assumed.
    ("missing-rate-limiting", "medium"): CREDENTIAL_ATTACK_ENABLER,
    ("phpinfo-disclosure", "medium"): INFO_DISCLOSURE,
    # A provider's "unclaimed" page with the DNS record unchecked: that anyone can
    # claim the host is not shown (AC:H), and harm still needs a visitor. 3.4 Low.
    ("subdomain-takeover", "low"): CvssMetrics(
        attack_complexity=AttackComplexity.HIGH, user_interaction=UserInteraction.REQUIRED,
        scope=Scope.CHANGED, integrity=Impact.LOW),
    # An unkeyed header reflected into a cacheable response that did not come back from
    # cache: poisoning is possible, not demonstrated. 5.4 Medium.
    ("web-cache-poisoning", "medium"): CvssMetrics(
        attack_complexity=AttackComplexity.HIGH, scope=Scope.CHANGED,
        confidentiality=Impact.LOW, integrity=Impact.LOW),
}

#: The (id, severity) pairs with a branch vector — read by the guard tests.
BRANCHES = frozenset(_BY_BRANCH)


def calibrated(check_id: str, severity: str, metrics: CvssMetrics | None,
               ) -> CvssMetrics | None:
    """``metrics`` if they fit ``severity`` (or the id is rated apart), else the
    branch vector for this id and severity, else ``metrics`` unchanged."""
    if metrics is None:
        return None
    sev = str(severity).lower()
    if band(metrics) == sev or check_id in RATED_APART:
        return metrics
    return _BY_BRANCH.get((check_id, sev), metrics)


def agrees(check_id: str, severity: str, metrics: CvssMetrics | None) -> bool:
    """True when a finding with these fields reads consistently: unscored, in band,
    or rated apart on purpose."""
    if metrics is None or check_id in RATED_APART:
        return True
    return band(metrics) == str(severity).lower()


def unconfirmed(metrics: CvssMetrics | None) -> CvssMetrics | None:
    """The vector for a finding held at Medium until it is confirmed
    (:func:`detection.provenance.gate_by_evidence`).

    What was shown is a difference, a timing or a version string, not the exploit: the
    conditions an attack needs were not demonstrated (Attack Complexity High, as for a
    cache poisoning that is possible but not shown), and if that is not enough to
    leave the High band, neither was the impact (High impacts read as Low). Attack
    vector, privileges, interaction and scope are kept as the check scored them."""
    if metrics is None or band(metrics) in ("info", "low", "medium"):
        return metrics
    harder = replace(metrics, attack_complexity=AttackComplexity.HIGH)
    if band(harder) in ("low", "medium"):
        return harder

    def lower(impact: Impact) -> Impact:
        return Impact.LOW if impact == Impact.HIGH else impact

    return replace(harder, confidentiality=lower(harder.confidentiality),
                   integrity=lower(harder.integrity), availability=lower(harder.availability))
