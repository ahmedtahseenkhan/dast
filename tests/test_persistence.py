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
