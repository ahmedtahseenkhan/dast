"""Retesting a scan's open findings: a real scan of only their checks, pages and inputs.

A finding is closed as fixed only where the retest re-ran its check on its page and
input and it did not reproduce; one that reproduced is confirmed; anything the retest
could not reach keeps its verdict. The one-finding retest refuses what it cannot
reproduce (a finding behind a login, a site-wide check) instead of calling it fixed.
"""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.policies import full_catalog_scan
from api.state import AppState
from detection import Finding, Severity
from scanner.scope import ScopeConfig, ScopeRule

HOST = "https://app.example.com"
_PAGE = ('<html><body><a href="/search?q=shoes">search</a><a href="/other">other</a>'
         '</body></html>')


def _mock_app(app: dict) -> respx.Route:
    def search(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        if app["fixed"]:
            q = q.replace("<", "&lt;").replace(">", "&gt;")
        return httpx.Response(200, text=f"<html><body>Results for {q}</body></html>",
                              headers={"content-type": "text/html"})

    respx.get(f"{HOST}/search").mock(side_effect=search)
    other = respx.get(f"{HOST}/other").mock(return_value=httpx.Response(
        200, text="<html>other</html>", headers={"content-type": "text/html"}))
    respx.route(host="app.example.com").mock(return_value=httpx.Response(
        200, text=_PAGE, headers={"content-type": "text/html"}))
    return other


def _state(monkeypatch) -> AppState:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REVERIFY", "0")
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="tester@corp")
    for attr in ("_tls_finding", "_tls_config_findings", "_smuggling_findings",
                 "_email_security_findings", "_cloud_storage_findings"):
        async def none(*a, _attr=attr, **k):  # type: ignore[no-untyped-def]
            return None if _attr == "_tls_finding" else []
        monkeypatch.setattr(state, attr, none)
    return state


@respx.mock
async def test_a_retest_fixes_what_no_longer_reproduces_and_confirms_the_rest(
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    app = {"fixed": False}
    _mock_app(app)
    state = _state(monkeypatch)
    policy = state.create_policy(name="XSS and headers", description="",
                                 checks=["reflected-xss", "security-headers"],
                                 include_new=False, base=None, actor="t")
    first = state.create_scan(f"{HOST}/", max_pages=3, profile=policy.id)
    await state.run_scan(first)
    assert first.status == "completed", first.error
    found = {f.check_id for f in state.open_findings(first.id)}
    assert {"reflected-xss", "security-headers"} <= found

    app["fixed"] = True
    retest = state.create_scan(f"{HOST}/", max_pages=3, profile=policy.id,
                               retest_of=first.id)
    await state.run_scan(retest)
    assert retest.status == "completed", retest.error

    # Only the open findings' checks, pages and inputs: nothing crawled beyond them.
    summary = retest.result["retest"]
    assert summary["of"] == first.id and set(summary["checks"]) == {
        "reflected-xss", "security-headers"}
    assert retest.result["policy"]["name"] == "Retest of open findings"
    pages = {f"{HOST}/"}
    for f in state.open_findings(first.id) or state.repo.get_findings(first.id):
        pages |= {f.target_url, *((f.evidence or {}).get("affected_urls") or [])}
    assert set(retest.result["endpoints_tested"]) <= pages

    triage = state.repo.get_triage_map([f.fingerprint for f in state.repo.get_findings(first.id)])
    by_check = {f.check_id: triage[f.fingerprint]["status"]
                for f in state.repo.get_findings(first.id) if f.fingerprint in triage}
    assert by_check["reflected-xss"] == "fixed"
    assert by_check["security-headers"] == "confirmed"
    assert retest.result["retest_outcome"]["fixed"] >= 1

    # A retest is no baseline for the next whole scan.
    later = state.create_scan(f"{HOST}/", max_pages=3, profile=policy.id)
    await state.run_scan(later)
    assert state.compute_scan_diff(later.id).baseline_scan_id == first.id


@respx.mock
async def test_a_retest_without_the_destructive_opt_in_leaves_those_findings(
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    _mock_app({"fixed": False})
    state = _state(monkeypatch)
    state.repo.create_scan({
        "id": "s1", "seed_url": f"{HOST}/", "target": "app.example.com",
        "status": "completed", "created_at": datetime.now(UTC), "allow_destructive": True,
        "result": {"endpoints_tested": [f"{HOST}/"]}})
    lockout = Finding(check_id="weak-lockout", title="No lockout", severity=Severity.MEDIUM,
                      confidence=0.9, cwe="CWE-307", target_url=f"{HOST}/")
    state.repo.save_findings("s1", [lockout])
    retest = state.create_scan(f"{HOST}/", max_pages=1, retest_of="s1")
    await state.run_scan(retest)
    assert retest.status == "completed", retest.error
    diff = state.compute_scan_diff(retest.id)
    assert diff.fixed == [] and [f.check_id for f in diff.not_retested] == ["weak-lockout"]
    assert state.repo.get_triage_map([lockout.fingerprint]).get(
        lockout.fingerprint, {}).get("status", "new") == "new"


# --------------------------------------------------------------------- API
@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    apimain.state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    apimain.state.authorize("app.example.com", authorized_by="tester@corp")
    return TestClient(apimain.app)


def _stored_scan(state: AppState, scan_id: str, findings: list[Finding], **extra) -> None:  # type: ignore[no-untyped-def]
    state.repo.create_scan({
        "id": scan_id, "seed_url": f"{HOST}/", "target": "app.example.com",
        "status": "completed", "created_at": datetime.now(UTC), "result": {}, **extra})
    state.repo.save_findings(scan_id, findings)


def test_a_scan_with_nothing_open_is_not_retested(client: TestClient) -> None:
    _stored_scan(apimain.state, "s1", [])
    assert client.post("/scans/s1/retest").status_code == 409


def test_the_retest_route_starts_a_retest_of_the_scan(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    started: list[str] = []

    async def dispatch(record, login=None):  # type: ignore[no-untyped-def]
        started.append(record.id)

    monkeypatch.setattr(apimain, "_dispatch", dispatch)
    xss = Finding(check_id="reflected-xss", title="x", severity=Severity.HIGH,
                  confidence=0.9, cwe="CWE-79", target_url=f"{HOST}/search", param="q",
                  location="query")
    _stored_scan(apimain.state, "s1", [xss])
    resp = client.post("/scans/s1/retest", json={"speed": {"concurrency": 2}})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["retest_of"] == "s1" and body["speed"] == {"concurrency": 2}
    assert started == [body["id"]]
    assert client.post(f"/scans/{body['id']}/retest").status_code == 409  # not a retest's


# -------------------------------------------------- the one-finding retest
async def test_a_single_retest_refuses_what_it_cannot_reproduce() -> None:
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="tester@corp")
    site = Finding(check_id="sensitive-file-exposure", title=".env", severity=Severity.HIGH,
                   confidence=0.9, cwe="CWE-538", target_url=f"{HOST}/.env")
    signed_in = Finding(check_id="reflected-xss", title="x", severity=Severity.HIGH,
                        confidence=0.9, cwe="CWE-79", target_url=f"{HOST}/account",
                        param="q", location="query")
    _stored_scan(state, "s1", [site])
    _stored_scan(state, "s2", [signed_in], result={"authenticated": True})
    out = await state.retest_finding(site.fingerprint)
    assert out["retested"] is False and "Retest open findings" in out["reason"]
    out = await state.retest_finding(signed_in.fingerprint)
    assert out["retested"] is False and "signed in" in out["reason"]
    # Neither was touched: still new, and no retest in its history.
    triage = state.repo.get_triage_map([site.fingerprint, signed_in.fingerprint])
    assert {t["status"] for t in triage.values()} == {"new"}
    for fp in (site.fingerprint, signed_in.fingerprint):
        assert not [h for h in state.finding_history(fp) if h.get("kind") == "retest"]


# -------------------------------------------- views prefer a host's full scan
def test_a_full_scan_is_one_that_ran_the_whole_catalog() -> None:
    assert full_catalog_scan({"profile": "deep", "result": {}})
    assert not full_catalog_scan({"profile": "light", "result": {}})
    assert full_catalog_scan({"profile": "deep", "result": {"policy": {"full": True}}})
    assert not full_catalog_scan({"profile": "xss", "result": {"policy": {"full": False}}})
    assert not full_catalog_scan({"profile": "deep", "retest_of": "s1", "result": {}})


def test_a_report_schedule_mails_the_newest_full_scan() -> None:
    from api.routes_reporting import latest_scan_for

    state = AppState(audit_path=None)
    _stored_scan(state, "full", [], profile="deep",
                 finished_at=datetime(2026, 12, 1, tzinfo=UTC))
    _stored_scan(state, "xss", [], profile="xss",
                 finished_at=datetime(2026, 12, 2, tzinfo=UTC),
                 result={"policy": {"full": False, "checks": ["reflected-xss"]}})
    row = {"target": "app.example.com", "owner": None, "workspace_id": None}
    assert latest_scan_for(state, row)["id"] == "full"
