"""Persistence: scope, authorizations, scans, inputs, and findings survive a restart.

A "restart" is modeled by constructing a second AppState pointing at the same
on-disk SQLite database and asserting everything rehydrates.
"""

from __future__ import annotations

import httpx
import respx

from api.state import AppState
from scanner.scope import ScopeConfig, ScopeRule
from storage import Database, Repository


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


@respx.mock
async def test_state_survives_restart(tmp_path) -> None:  # type: ignore[no-untyped-def]
    db_url = f"sqlite:///{tmp_path}/dast.db"

    # ---- first "process": configure, authorize, run a scan
    s1 = AppState(audit_path=None, db_url=db_url)
    s1.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    s1.authorize("app.example.com", authorized_by="tester@corp")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text=f"<html>q={_val(request)}</html>", headers={"content-type": "text/html"}
        )

    respx.route(host="app.example.com").mock(side_effect=handler)
    record = s1.create_scan("https://app.example.com/?q=1", max_depth=0)
    await s1.run_scan(record)

    assert record.status == "completed"
    scan_id = record.id
    n_findings = len(record.findings)
    assert n_findings >= 1  # at least reflected-xss and/or missing headers

    # ---- second "process": same DB, nothing carried over in memory
    s2 = AppState(audit_path=None, db_url=db_url)

    # scope survived
    assert any(r.host == "app.example.com" for r in s2.scope.config.rules)
    # authorization survived
    assert s2.scope.is_authorized("app.example.com")
    # scan + result survived
    assert scan_id in s2.scans
    rec2 = s2.scans[scan_id]
    assert rec2.status == "completed"
    assert rec2.result is not None and rec2.result["findings"] == n_findings
    # findings + inputs survived
    assert len(rec2.findings) == n_findings
    assert any(i.name == "q" for i in rec2.inputs)
    # a reflected-xss finding, in particular, is intact with its CWE
    assert any(f.cwe == "CWE-79" for f in rec2.findings)


def test_repository_findings_roundtrip(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from detection import Finding, Severity

    repo = Repository(Database(f"sqlite:///{tmp_path}/r.db"))
    repo.create_scan(
        {
            "id": "abc",
            "seed_url": "https://x/",
            "target": "x",
            "status": "completed",
            "created_at": __import__("datetime").datetime.now(__import__("datetime").UTC),
        }
    )
    f = Finding(
        check_id="sql-injection",
        title="SQLi",
        severity=Severity.HIGH,
        confidence=0.9,
        cwe="CWE-89",
        target_url="https://x/item",
        param="id",
        location="query",
        method="GET",
        evidence={"technique": "error-based"},
        remediation="params",
    )
    repo.save_findings("abc", [f])
    out = repo.get_findings("abc")
    assert len(out) == 1
    assert out[0].cwe == "CWE-89" and out[0].severity == Severity.HIGH
    assert out[0].evidence["technique"] == "error-based"
    # A finding with no proving transaction (blind check) round-trips as None.
    assert out[0].transaction is None


def test_repository_persists_the_proving_transaction(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """The evidence a reviewer replays has to survive a restart — a report is often
    generated long after the scan that produced it."""
    from detection import Finding, Severity
    from detection.evidence import capture
    from scanner.transport import HttpTransaction

    repo = Repository(Database(f"sqlite:///{tmp_path}/r.db"))
    repo.create_scan(
        {
            "id": "abc",
            "seed_url": "https://x/",
            "target": "x",
            "status": "completed",
            "created_at": __import__("datetime").datetime.now(__import__("datetime").UTC),
        }
    )
    tx = HttpTransaction(
        method="GET",
        url="https://x/item?id=1%27",
        status_code=500,
        response_headers={"content-type": "text/html"},
        text="You have an error in your SQL syntax",
        elapsed_ms=31.0,
        request_headers={"Authorization": "Bearer supersecrettokenvalue"},
    )
    f = Finding(
        check_id="sql-injection",
        title="SQLi",
        severity=Severity.HIGH,
        confidence=0.95,
        cwe="CWE-89",
        target_url="https://x/item",
        param="id",
        location="query",
        method="GET",
        evidence={"technique": "error-based"},
        remediation="params",
        transaction=capture(tx),
    )
    repo.save_findings("abc", [f])
    out = repo.get_findings("abc")[0]

    assert out.transaction is not None
    assert out.transaction.status_code == 500
    assert "SQL syntax" in out.transaction.text
    assert out.transaction.elapsed_ms == 31.0
    # Redaction happened before storage, so the credential is not in the database.
    assert "supersecrettokenvalue" not in str(out.transaction.request_headers)


def test_existing_database_gains_columns_added_to_the_models(tmp_path) -> None:  # type: ignore[no-untyped-def]
    """A database provisioned before a column existed must still open.

    ``create_all`` creates missing *tables*, never columns on tables that already
    exist. So a deployment that upgrades the code while keeping its database found
    every read failing with ``no such column`` — at request time, not startup. The
    reconciler in ``storage/db.py`` closes that gap for the create_all path
    (production runs ``alembic upgrade head`` instead).
    """
    import sqlite3

    from storage.models import FindingRow

    db_path = tmp_path / "legacy.db"
    added = ["transaction", "cvss_vector"]

    # Build a table as it looked before those columns were introduced, and put a row
    # in it — the empty-table case would pass even with a broken reconciler.
    columns = [c.name for c in FindingRow.__table__.columns if c.name not in added]
    conn = sqlite3.connect(db_path)
    conn.execute(f"CREATE TABLE findings ({', '.join(f'{c} TEXT' for c in columns)})")
    conn.execute(
        f"INSERT INTO findings ({', '.join(columns)}) "
        f"VALUES ({', '.join(['?'] * len(columns))})",
        ["legacy" for _ in columns],
    )
    conn.commit()
    conn.close()

    Database(f"sqlite:///{db_path}")  # opening it is what performs the repair

    conn = sqlite3.connect(db_path)
    live = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
    rows = conn.execute("SELECT count(*) FROM findings").fetchone()[0]
    conn.close()
    assert set(added) <= live, f"missing after reconcile: {set(added) - live}"
    assert rows == 1, "the pre-existing row must survive — this is additive only"


def test_reconciler_never_removes_or_renames(tmp_path) -> None:
    """Additive only. A stray column left by an older schema is left alone; dropping
    it is a real migration decision that belongs in Alembic, not in startup code."""
    import sqlite3

    db_path = tmp_path / "extra.db"
    Database(f"sqlite:///{db_path}")  # create the current schema
    conn = sqlite3.connect(db_path)
    conn.execute("ALTER TABLE findings ADD COLUMN retired_column TEXT")
    conn.commit()
    conn.close()

    Database(f"sqlite:///{db_path}")  # reopen — must not touch the stray column

    conn = sqlite3.connect(db_path)
    live = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
    conn.close()
    assert "retired_column" in live
