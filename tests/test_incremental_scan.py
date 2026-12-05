"""Changed pages only: crawl everything, attack only what is new or changed.

A page is unchanged when its inputs are the same as in the scan compared with. Its
inputs are left out of the active pass, counted and recorded, and an open finding there
is carried, never called fixed. New and changed pages are attacked as in any scan. Such
a scan is never a later scan's baseline, nor a host's newest full scan.
"""

from __future__ import annotations

import httpx
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.policies import full_catalog_scan
from api.state import AppState
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeConfig, ScopeRule

HOST = "https://app.example.com"


def _reflect(param: str):  # type: ignore[no-untyped-def]
    def page(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get(param, "")
        return httpx.Response(200, text=f"<html><body>You sent {value}</body></html>",
                              headers={"content-type": "text/html"})
    return page


def _app(version: dict) -> None:
    def home(request: httpx.Request) -> httpx.Response:
        links = '<a href="/search?q=shoes">search</a><a href="/about">about</a>'
        if version["v"] >= 2:
            links += '<a href="/contact?name=ana">contact</a>'
        return httpx.Response(200, text=f"<html><body>{links}</body></html>",
                              headers={"content-type": "text/html"})

    respx.get(f"{HOST}/search").mock(side_effect=_reflect("q"))
    respx.get(f"{HOST}/contact").mock(side_effect=_reflect("name"))
    respx.get(f"{HOST}/about").mock(return_value=httpx.Response(
        200, text="<html><body>About us</body></html>", headers={"content-type": "text/html"}))
    respx.route(host="app.example.com").mock(side_effect=home)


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


def test_a_page_signature_is_its_inputs() -> None:
    def inp(url: str, name: str) -> InjectableInput:
        return InjectableInput(url=url, method="GET", location=InputLocation.QUERY, name=name)

    one = AppState.page_signatures([f"{HOST}/a", f"{HOST}/b"], [inp(f"{HOST}/a", "q")])
    same = AppState.page_signatures([f"{HOST}/b", f"{HOST}/a"], [inp(f"{HOST}/a?x=1", "q")])
    assert one == same  # order and query values do not matter
    more = AppState.page_signatures([f"{HOST}/a"], [inp(f"{HOST}/a", "q"),
                                                     inp(f"{HOST}/a", "sort")])
    assert more[f"{HOST}/a"] != one[f"{HOST}/a"]


@respx.mock
async def test_only_new_and_changed_pages_are_attacked(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    version = {"v": 1}
    _app(version)
    state = _state(monkeypatch)
    policy = state.create_policy(name="XSS", description="", checks=["reflected-xss"],
                                 include_new=False, base=None, actor="t")
    first = state.create_scan(f"{HOST}/", max_pages=5, profile=policy.id)
    await state.run_scan(first)
    assert first.status == "completed", first.error
    assert {(f.check_id, f.param) for f in state.open_findings(first.id)} == {
        ("reflected-xss", "q")}

    version["v"] = 2  # a new page with its own reflected input
    inc = state.create_scan(f"{HOST}/", max_pages=5, profile=policy.id,
                            incremental_of=first.id)
    await state.run_scan(inc)
    assert inc.status == "completed", inc.error

    summary = inc.result["incremental"]
    assert summary["of"] == first.id
    assert summary["new_pages"] == [f"{HOST}/contact"]
    assert summary["counts"]["changed"] == 0 and summary["unchanged_pages"] >= 2
    assert inc.result["inputs_unchanged"] >= 1  # /search's q, left out
    found = {(f.check_id, f.param) for f in state.repo.get_findings(inc.id)}
    assert ("reflected-xss", "name") in found  # the new page was attacked
    assert ("reflected-xss", "q") not in found  # the unchanged one was not
    assert [c["param"] for c in summary["carried_findings"]] == ["q"]
    note = next(w for w in inc.result["coverage_warnings"] if "Changed pages only" in w)
    assert "1 new" in note and "carried, not re-tested" in note

    # Not re-tested is not fixed.
    diff = state.compute_scan_diff(inc.id)
    assert diff.baseline_scan_id == first.id
    assert not any(f.param == "q" for f in diff.fixed)

    # Never a baseline for the next whole scan, nor a host's newest full scan.
    assert not full_catalog_scan(state.repo.get_scan(inc.id))
    later = state.create_scan(f"{HOST}/", max_pages=5, profile=policy.id)
    await state.run_scan(later)
    assert state.compute_scan_diff(later.id).baseline_scan_id == first.id


def test_the_api_offers_it_only_against_a_finished_whole_scan(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from datetime import UTC, datetime

    apimain.state = state = _state(monkeypatch)

    async def no_dispatch(record, login=None):  # type: ignore[no-untyped-def]
        return None

    monkeypatch.setattr(apimain, "_dispatch", no_dispatch)
    client = TestClient(apimain.app)
    now = datetime.now(UTC)
    for scan_id, extra in (
        ("done", {"status": "completed", "result": {"endpoints_tested": [f"{HOST}/"]}}),
        ("running", {"status": "running", "result": {}}),
        ("nopages", {"status": "completed", "result": {}}),
        ("retest", {"status": "completed", "retest_of": "done",
                    "result": {"endpoints_tested": [f"{HOST}/"]}}),
    ):
        state.repo.create_scan({"id": scan_id, "seed_url": f"{HOST}/",
                                "target": "app.example.com", "created_at": now, **extra})
    made = client.post("/scans/done/incremental")
    assert made.status_code == 201, made.text
    assert made.json()["incremental_of"] == "done"
    for scan_id in ("running", "nopages", "retest"):
        assert client.post(f"/scans/{scan_id}/incremental").status_code == 409, scan_id
