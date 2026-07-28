"""CVSS v3.1 base scoring, checked against the specification's own vectors.

These are not our numbers to invent. Every case below is a published CVSS v3.1
vector with the score the specification's calculator produces for it, so a
regression here means we have started disagreeing with the standard rather than
merely changing our mind.
"""

from __future__ import annotations

import pytest

from detection.cvss import (
    AttackComplexity,
    AttackVector,
    CvssMetrics,
    PrivilegesRequired,
    UserInteraction,
    _roundup,
    from_vector,
)

# (vector string, expected base score) — from the CVSS v3.1 specification and the
# canonical scores NVD publishes for these metric combinations.
SPEC_VECTORS = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6),
    ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 4.6),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
]


def _metrics_from_vector(vector: str) -> CvssMetrics:
    metrics = from_vector(vector)
    assert metrics is not None, f"failed to parse {vector}"
    return metrics


def test_from_vector_rejects_junk_without_raising() -> None:
    """A malformed stored vector must not stop a report rendering."""
    assert from_vector("") is None
    assert from_vector("not-a-vector") is None
    assert from_vector("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") is None
    assert from_vector("CVSS:3.1/AV:N") is None


@pytest.mark.parametrize(("vector", "expected"), SPEC_VECTORS)
def test_base_score_matches_the_specification(vector: str, expected: float) -> None:
    assert _metrics_from_vector(vector).score == expected


@pytest.mark.parametrize(("vector", "_expected"), SPEC_VECTORS)
def test_vector_string_round_trips(vector: str, _expected: float) -> None:
    assert _metrics_from_vector(vector).vector == vector


def test_roundup_is_the_specs_integer_algorithm() -> None:
    """The spec mandates integer arithmetic here. A naive round(x, 1) drags 8.6 down
    to 8.5 because 8.5100000000000002 does not represent exactly."""
    assert _roundup(4.02) == 4.1
    assert _roundup(4.00) == 4.0
    assert _roundup(8.5102) == 8.6
    assert _roundup(0.0) == 0.0
    # Exactly-on-a-tenth values must not be pushed up to the next tenth.
    assert _roundup(6.1) == 6.1
    assert _roundup(9.8) == 9.8


def test_zero_impact_scores_zero_regardless_of_exploitability() -> None:
    """No impact means no vulnerability, however reachable it is. Guards the
    early return that would otherwise let exploitability alone produce a score."""
    trivially_reachable = CvssMetrics(
        attack_vector=AttackVector.NETWORK,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.NONE,
    )
    assert trivially_reachable.score == 0.0


def test_score_is_capped_at_ten() -> None:
    maxed = _metrics_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    assert maxed.score == 10.0


def test_privileges_required_weight_depends_on_scope() -> None:
    """PR is the one metric whose weight changes with Scope. If both used the same
    table the two scores below would be equal."""
    unchanged = _metrics_from_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N")
    changed = _metrics_from_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N")
    assert changed.score > unchanged.score


@pytest.mark.parametrize(
    ("vector", "rating"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "None"),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "Low"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "Medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "High"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Critical"),
    ],
)
def test_qualitative_rating_bands(vector: str, rating: str) -> None:
    assert _metrics_from_vector(vector).rating == rating
