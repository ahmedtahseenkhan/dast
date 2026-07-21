"""Portability check: the repository round-trips on Postgres, not just SQLite.

Skipped unless DAST_TEST_POSTGRES_URL points at a reachable Postgres (the models
use only generic column types, so this is the proof the SQLite→Postgres claim holds).
Run it against a throwaway container, e.g.:

    DAST_TEST_POSTGRES_URL=postgresql+psycopg://dast:dast@localhost:5433/dast \
        .venv/bin/pytest tests/test_postgres.py
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime

import pytest

PG_URL = os.environ.get("DAST_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not PG_URL, reason="set DAST_TEST_POSTGRES_URL to run")


def test_repository_roundtrips_on_postgres() -> None:
    from detection import Finding, Severity
    from storage import Database, Repository

    repo = Repository(Database(PG_URL))
    sid = "pg-" + uuid.uuid4().hex[:10]
    tok = uuid.uuid4().hex[:12]

    # scope (singleton upsert) + authorization
    repo.save_scope(
        [{"host": "a.example.com", "schemes": ["https"], "ports": [443],
          "include_paths": [], "exclude_paths": []}]
    )
    assert any(r["host"] == "a.example.com" for r in repo.load_scope())
    repo.save_authorization("a.example.com", "tester", datetime.now(UTC), "manual", "")
    assert any(a["target"] == "a.example.com" for a in repo.load_authorizations())

    # scan + findings (JSON columns, autoincrement PKs, tz datetimes)
    repo.create_scan(
        {"id": sid, "seed_url": "https://x/", "target": "x", "status": "completed",
         "created_at": datetime.now(UTC), "result": {"findings": 1}}
    )
    finding = Finding(
        check_id="ssrf", title="SSRF", severity=Severity.HIGH, confidence=0.98,
        cwe="CWE-918", target_url="https://x/f", param="url", location="query",
        method="GET", evidence={"oob_url": "http://c/t"}, remediation="egress-filter",
    )
    repo.save_findings(sid, [finding])
    out = repo.get_findings(sid)
    assert len(out) == 1 and out[0].cwe == "CWE-918"
    assert out[0].evidence["oob_url"] == "http://c/t"

    # OOB interactions (the shared-collaborator table) on Postgres
    repo.save_oast_interaction(tok, "GET", f"/oast/{tok}", "1.2.3.4", {"h": "v"}, datetime.now(UTC))
    hits = repo.load_oast_interactions(tok)
    assert len(hits) == 1 and hits[0]["remote_addr"] == "1.2.3.4"

    # tz-aware timestamps survive the round trip
    assert repo.get_scan(sid)["created_at"].tzinfo is not None
