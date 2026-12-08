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
from detection import Finding, Severity
from detection.attack import SCAN_UNCHANGED, Unchanged
from detection.orchestrator import _plan_inputs
from reports.comparability import Retest
from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint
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


def test_the_api_refuses_a_changed_pages_scan_as_the_one_to_compare_with(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Review of PR #4: a changed-pages scan's findings leave out what it carried, so a
    second one compared with it lost the first scan's open findings on unchanged pages."""
    from datetime import UTC, datetime

    apimain.state = state = _state(monkeypatch)

    async def no_dispatch(record, login=None):  # type: ignore[no-untyped-def]
        return None

    monkeypatch.setattr(apimain, "_dispatch", no_dispatch)
    client = TestClient(apimain.app)
    state.repo.create_scan({"id": "inc", "seed_url": f"{HOST}/", "target": "app.example.com",
                            "created_at": datetime.now(UTC), "status": "completed",
                            "incremental_of": "whole",
                            "result": {"endpoints_tested": [f"{HOST}/"]}})
    refused = client.post("/scans/inc/incremental")
    assert refused.status_code == 409 and "changed-pages scan" in refused.text


def test_destructive_checks_are_not_carried_into_a_changed_pages_scan(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Review of PR #4: one click re-ran destructive payloads with no fresh opt-in, which
    a rerun and a retest deliberately ask for again."""
    from datetime import UTC, datetime

    apimain.state = state = _state(monkeypatch)

    async def no_dispatch(record, login=None):  # type: ignore[no-untyped-def]
        return None

    monkeypatch.setattr(apimain, "_dispatch", no_dispatch)
    client = TestClient(apimain.app)
    state.repo.create_scan({"id": "wild", "seed_url": f"{HOST}/", "target": "app.example.com",
                            "created_at": datetime.now(UTC), "status": "completed",
                            "allow_destructive": True,
                            "result": {"endpoints_tested": [f"{HOST}/"]}})
    made = client.post("/scans/wild/incremental")
    assert made.status_code == 201, made.text
    assert made.json()["allow_destructive"] is False


# ------------------------------------------- what the compared scan never attacked
def _key(url: str, name: str) -> list[str]:
    return [canonical_endpoint(url), str(InputLocation.QUERY), name]


def _done(**extra) -> dict:  # type: ignore[no-untyped-def]
    return {"result": {"passes": [{"pass": "active", "state": "done"}], **extra}}


def test_what_a_finished_scan_did_not_attack_is_what_its_policy_left_out() -> None:
    keys, why = AppState._unattacked(_done(inputs_left_out=[_key(f"{HOST}/a", "h")]))
    assert why == "" and keys == {tuple(_key(f"{HOST}/a", "h"))}


def test_a_stopped_scan_did_not_attack_what_it_did_not_reach() -> None:
    stopped = {"result": {"passes": [{"pass": "active", "state": "cut"}],
                          "inputs_untested": [_key(f"{HOST}/search", "q")]}}
    keys, why = AppState._unattacked(stopped)
    assert why == "" and tuple(_key(f"{HOST}/search", "q")) in keys


def test_a_scan_that_cannot_say_what_it_attacked_makes_every_page_changed() -> None:
    cut_without_keys = {"result": {"passes": [{"pass": "active", "state": "cut"}]}}
    for source in (_done(inputs_left_out_overflow=True), _done(inputs_untested_overflow=True),
                   cut_without_keys, {"result": {}},
                   {"incremental_of": "x", **_done()}):
        keys, why = AppState._unattacked(source)
        assert why and not keys, source


def test_the_plan_attacks_an_unchanged_page_input_nobody_tested() -> None:
    inputs = [InjectableInput(url=f"{HOST}/search", method="GET",
                              location=InputLocation.QUERY, name=n) for n in ("q", "sort")]
    token = SCAN_UNCHANGED.set(Unchanged(pages=frozenset({canonical_endpoint(f"{HOST}/search")}),
                                         attack_anyway=frozenset({tuple(_key(f"{HOST}/search",
                                                                             "sort"))})))
    try:
        plan = _plan_inputs(inputs)
    finally:
        SCAN_UNCHANGED.reset(token)
    assert [i.name for i in plan.kept] == ["sort"]
    assert plan.unchanged == 1 and plan.unchanged_pages == {canonical_endpoint(f"{HOST}/search")}
    assert plan.unchanged_untested == 1
    assert plan.left_out == []  # by page, so a large site cannot fill the capped key list


@respx.mock
async def test_an_input_the_compared_scan_never_reached_is_attacked(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Review of PR #4: a scan stopped half-way through its active pass was a valid
    baseline, and every page it never attacked counted as "unchanged": neither scan
    tested them, and the report said the earlier one had."""
    _app({"v": 1})
    state = _state(monkeypatch)
    policy = state.create_policy(name="XSS", description="", checks=["reflected-xss"],
                                 include_new=False, base=None, actor="t")
    first = state.create_scan(f"{HOST}/", max_pages=5, profile=policy.id)
    await state.run_scan(first)
    # As if the first scan had stopped before reaching /search's q.
    result = dict(state.repo.get_scan(first.id)["result"])
    result["passes"] = [dict(p, state="cut") if p.get("pass") == "active" else p
                        for p in result.get("passes") or []]
    result["inputs_untested"] = [_key(f"{HOST}/search", "q")]
    state.repo.update_scan(first.id, result=result)

    inc = state.create_scan(f"{HOST}/", max_pages=5, profile=policy.id, incremental_of=first.id)
    await state.run_scan(inc)
    assert inc.status == "completed", inc.error
    found = {(f.check_id, f.param) for f in state.repo.get_findings(inc.id)}
    assert ("reflected-xss", "q") in found  # attacked, though its page is unchanged
    summary = inc.result["incremental"]
    assert summary["untested_before"] == {"inputs": 1, "pages": 1}
    assert not summary["carried_findings"]
    note = next(w for w in inc.result["coverage_warnings"] if "Changed pages only" in w)
    assert "1 input(s) on unchanged pages were attacked anyway" in note


# --------------------------------------------------- never called fixed by the diff
def _finding(url: str, param: str = "", check: str = "reflected-xss") -> Finding:
    return Finding(check_id=check, title="t", severity=Severity.HIGH, confidence=0.9,
                   cwe="CWE-79", target_url=url, param=param or None,
                   location="query" if param else None)


def test_a_parameter_finding_on_an_unchanged_page_is_not_re_tested() -> None:
    """Review of PR #4: unchanged pages' inputs went into the left-out key list, capped
    at 5000, and past the cap their findings could be called fixed. Pages are recorded
    instead, and a parameter finding at the site root is judged like any other."""
    current = {"result": {"endpoints_tested": [f"{HOST}/", f"{HOST}/search"],
                          "inputs_unchanged_pages": [f"{HOST}/", f"{HOST}/search"]}}
    retest = Retest.of(current, [], [])
    assert not retest.reached(_finding(f"{HOST}/search", "q"))
    assert not retest.reached(_finding(f"{HOST}/", "q"))
    assert retest.reached(_finding(f"{HOST}/", check="security-headers"))


def test_past_the_left_out_cap_no_parameter_finding_is_fixed() -> None:
    current = {"result": {"endpoints_tested": [f"{HOST}/search"],
                          "inputs_left_out_overflow": True}}
    retest = Retest.of(current, [InjectableInput(url=f"{HOST}/search", method="GET",
                                                 location=InputLocation.QUERY, name="q")], [])
    assert not retest.reached(_finding(f"{HOST}/search", "q"))
    assert retest.reached(_finding(f"{HOST}/search"))
