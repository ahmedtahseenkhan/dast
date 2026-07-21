"""Worker entry point: run a persisted scan by id (the path Arq drives).

No Redis required — this exercises AppState.run_scan_by_id directly, which is what
``worker.main.run_scan_job`` calls. Redis wiring is covered by the live smoke.
"""

from __future__ import annotations

import httpx
import respx

from api.state import AppState
from scanner.scope import ScopeConfig, ScopeRule


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


@respx.mock
async def test_run_scan_by_id_runs_and_persists(tmp_path) -> None:  # type: ignore[no-untyped-def]
    db_url = f"sqlite:///{tmp_path}/w.db"

    # The API process persists the scan (status "queued") and would enqueue its id.
    api_state = AppState(audit_path=None, db_url=db_url)
    api_state.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    api_state.authorize("app.example.com", authorized_by="tester@corp")
    record = api_state.create_scan("https://app.example.com/?q=1", max_depth=0)
    assert api_state.load_scan(record.id).status == "queued"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text=f"<html>q={_val(request)}</html>", headers={"content-type": "text/html"}
        )

    respx.route(host="app.example.com").mock(side_effect=handler)

    # A *separate* worker AppState (same DB) picks up the scan by id and runs it —
    # it rehydrates scope/authorizations from the DB, so it can enforce scope.
    worker_state = AppState(audit_path=None, db_url=db_url)
    await worker_state.run_scan_by_id(record.id)

    # The API process sees the result purely through the DB.
    done = api_state.load_scan(record.id)
    assert done.status == "completed"
    assert done.result["findings"] >= 1
    assert any(f.cwe == "CWE-79" for f in done.findings)


@respx.mock
async def test_run_scan_by_id_unknown_is_noop(tmp_path) -> None:  # type: ignore[no-untyped-def]
    state = AppState(audit_path=None, db_url=f"sqlite:///{tmp_path}/w.db")
    await state.run_scan_by_id("does-not-exist")  # must not raise
