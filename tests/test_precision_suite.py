"""The precision gate: scan the clean framework apps, fail on any false finding.

Opt-in (it builds four Docker images and runs four full scans, ~15 minutes):

    DAST_PRECISION=1 pytest tests/test_precision_suite.py

See precision/README.md. Kept out of the default run for the same reason the
Postgres tests are: it needs a service the unit suite does not.
"""

from __future__ import annotations

import os

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("DAST_PRECISION") != "1",
    reason="set DAST_PRECISION=1 to run the precision suite (needs Docker)",
)


def test_no_false_finding_on_any_clean_app() -> None:
    from precision.run import main

    assert main([]) == 0, "see precision/RESULTS.md for the false findings"
