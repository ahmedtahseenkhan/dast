"""A policy's attack settings: which discovered inputs the active pass attacks.

Every setting defaults to full coverage. A narrower one is the operator's choice: the
engine counts and records what it left out, the coverage warnings say so, and the diff
never calls a finding on a left-out input fixed.
"""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from detection.attack import SCAN_ATTACK, AttackSettings
from detection.orchestrator import _plan_inputs
from reports.comparability import Retest
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeConfig, ScopeRule

HOST = "https://app.example.com"


def _inp(path: str, name: str, location: InputLocation = InputLocation.QUERY,
         method: str = "GET") -> InjectableInput:
    return InjectableInput(url=f"{HOST}{path}", method=method, location=location,
                           name=name, example_value="1")


def _plan(settings: AttackSettings | None, inputs: list[InjectableInput]):  # type: ignore[no-untyped-def]
    token = SCAN_ATTACK.set(settings)
    try:
        return _plan_inputs(inputs)
    finally:
        SCAN_ATTACK.reset(token)


def test_without_settings_every_input_is_attacked() -> None:
    inputs = [_inp("/a", "q"), _inp("/a", "p"), _inp("/b", "id", InputLocation.BODY, "POST")]
    plan = _plan(None, inputs)
    assert plan.kept == inputs and plan.left_out == []
    assert not AttackSettings().narrows


def test_each_setting_leaves_out_what_it_says_and_records_it() -> None:
    inputs = [_inp("/a", "q"), _inp("/a", "p"), _inp("/a", "r"),
              _inp("/b", "id", InputLocation.BODY, "POST"),
              _inp("/c", "session", InputLocation.COOKIE)]
    plan = _plan(AttackSettings(locations=frozenset({"query", "body"}), max_inputs_per_page=2),
                 inputs)
    assert [i.name for i in plan.kept] == ["q", "p", "id"]
    assert plan.location_skipped == 1 and plan.page_capped == 1
    assert sorted(plan.left_out) == [(f"{HOST}/a", "query", "r"),
                                     (f"{HOST}/c", "cookie", "session")]


def test_header_and_route_limits_come_from_the_policy_when_it_sets_them() -> None:
    headers = [_inp(f"/p{i}", "User-Agent", InputLocation.HEADER) for i in range(5)]
    plan = _plan(AttackSettings(header_endpoints=2), headers)
    assert len(plan.kept) == 2 and plan.over_header == 3
    routes = [_inp(f"/item/{i}", "q") for i in range(6)]
    plan = _plan(AttackSettings(route_samples=2), routes)
    assert len(plan.kept) == 2 and plan.route_repeats == 4
    assert AttackSettings(route_samples=2).narrows


# --------------------------------------------------------------------- API
@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def test_a_custom_policy_keeps_its_attack_settings(client: TestClient) -> None:
    made = client.post("/policies", json={
        "name": "Query only", "base": "injection",
        "attack": {"locations": ["query"], "max_inputs_per_page": 10}})
    assert made.status_code == 201, made.text
    assert made.json()["attack"] == {"locations": ["query"], "max_inputs_per_page": 10,
                                     "route_samples": None, "header_endpoints": None,
                                     "payload_limit": None}
    pid = made.json()["id"]
    # Cloning carries them; an explicit null clears them.
    clone = client.post("/policies", json={"name": "Copy", "base": pid}).json()
    assert clone["attack"]["locations"] == ["query"]
    cleared = client.patch(f"/policies/{pid}", json={"attack": None})
    assert cleared.status_code == 200 and cleared.json()["attack"] is None
    untouched = client.patch(f"/policies/{clone['id']}", json={"name": "Renamed"})
    assert untouched.json()["attack"]["locations"] == ["query"]
    assert client.post("/policies", json={
        "name": "Bad", "checks": [], "attack": {"locations": ["dns"]}}).status_code == 422


# --------------------------------------------------------------- whole scan
@respx.mock
async def test_a_scan_attacks_only_what_its_policy_says_and_reports_the_rest(
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REVERIFY", "0")

    def search(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        return httpx.Response(200, text=f"<html><body>Results for {q}</body></html>",
                              headers={"content-type": "text/html"})

    respx.get(f"{HOST}/search").mock(side_effect=search)
    respx.route(host="app.example.com").mock(return_value=httpx.Response(
        200, text='<html><a href="/search?q=shoes">s</a></html>',
        headers={"content-type": "text/html"}))
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="tester@corp")
    for attr in ("_tls_finding", "_tls_config_findings", "_smuggling_findings",
                 "_email_security_findings", "_cloud_storage_findings"):
        async def none(*a, _attr=attr, **k):  # type: ignore[no-untyped-def]
            return None if _attr == "_tls_finding" else []
        monkeypatch.setattr(state, attr, none)
    policy = state.create_policy(name="XSS in bodies", description="",
                                 checks=["reflected-xss"], include_new=False, base=None,
                                 actor="t", attack={"locations": ["body"]})
    record = state.create_scan(f"{HOST}/", max_pages=2, profile=policy.id)
    await state.run_scan(record)
    assert record.status == "completed", record.error
    assert not [f for f in record.findings if f.check_id == "reflected-xss"]
    assert [f"{HOST}/search", "query", "q"] in record.result["inputs_left_out"]
    assert record.result["inputs_location_skipped"] >= 1
    warning = next(w for w in record.result["coverage_warnings"] if "attacks fewer" in w)
    assert "query" in warning and "not tested" in warning

    # A finding on that input in an earlier scan is not called fixed by this one.
    earlier = Finding(check_id="reflected-xss", title="x", severity=Severity.HIGH,
                      confidence=0.9, cwe="CWE-79", target_url=f"{HOST}/search",
                      param="q", location="query")
    stored = state.repo.get_scan(record.id)
    retest = Retest.of(stored, state.repo.get_inputs(record.id),
                       [_inp("/search", "q")])
    assert not retest.reached(earlier)


def test_the_stored_scan_row_carries_the_left_out_inputs() -> None:
    state = AppState(audit_path=None)
    state.repo.create_scan({
        "id": "s1", "seed_url": f"{HOST}/", "target": "app.example.com",
        "status": "completed", "created_at": datetime.now(UTC),
        "result": {"inputs_left_out": [[f"{HOST}/a", "query", "q"]]}})
    row = state.repo.get_scan("s1")
    retest = Retest.of(row, [_inp("/a", "q")], [_inp("/a", "q")])
    assert retest.inputs == frozenset()


# ------------------------------------------------------------ payload limit
def test_the_payload_limit_cuts_each_technique_to_its_first_payloads() -> None:
    from detection.attack import limited

    assert limited(("a", "b", "c")) == ("a", "b", "c")  # no policy: every payload
    token = SCAN_ATTACK.set(AttackSettings(payload_limit=2))
    try:
        assert limited(("a", "b", "c")) == ("a", "b")
        assert limited(x for x in "xyz") == ("x", "y")
    finally:
        SCAN_ATTACK.reset(token)
    stored = AttackSettings(payload_limit=3)
    assert AttackSettings.from_dict(stored.to_dict()) == stored and stored.narrows


async def test_a_check_sends_fewer_payloads_under_the_limit() -> None:
    from detection.checks.path_traversal import PathTraversalCheck
    from detection.payloads.traversal import TRAVERSALS
    from scanner.transport import HttpTransaction, ProbeResult

    class Counting:
        def __init__(self) -> None:
            self.sent = 0

        async def send(self, probe):  # type: ignore[no-untyped-def]
            self.sent += 1
            return ProbeResult(probe, HttpTransaction("GET", f"{HOST}/f", 200, {},
                                                      "nothing here", 1.0))

    inp = _inp("/file", "path")
    every, few = Counting(), Counting()
    await PathTraversalCheck().run(inp, every)
    token = SCAN_ATTACK.set(AttackSettings(payload_limit=2))
    try:
        await PathTraversalCheck().run(inp, few)
    finally:
        SCAN_ATTACK.reset(token)
    assert every.sent >= len(TRAVERSALS) and few.sent < every.sent
    assert every.sent - few.sent == len(TRAVERSALS) - 2


def test_under_a_payload_limit_no_injection_finding_is_called_fixed() -> None:
    current = {"result": {"policy": {"checks": ["sql-injection", "reflected-xss",
                                                "security-headers"],
                                     "full": False, "attack": {"payload_limit": 2}}}}
    retest = Retest.of(current, [], [])
    sqli = Finding(check_id="sql-injection", title="s", severity=Severity.HIGH,
                   confidence=0.9, cwe="CWE-89", target_url=f"{HOST}/s", param="q",
                   location="query")
    xss = Finding(check_id="reflected-xss", title="x", severity=Severity.HIGH,
                  confidence=0.9, cwe="CWE-79", target_url=f"{HOST}/s", param="q",
                  location="query")
    headers = Finding(check_id="security-headers", title="h", severity=Severity.LOW,
                      confidence=0.9, cwe="CWE-693", target_url=f"{HOST}/")
    assert not retest.reached(sqli)  # fewer payloads tried: not a fix
    # Review of PR #4: every active finding was held back, so a fixed XSS under a
    # limited policy stayed "not re-tested" for good; its check ignores the limit.
    assert retest.reached(xss)
    assert retest.reached(headers)  # a passive check is unaffected


def test_every_check_that_cuts_its_payloads_says_so() -> None:
    """The catalog flag is what the diff trusts, so it must match the code: a check
    whose module calls ``limited()`` (itself or through ``_arith``) is flagged, and no
    other check is."""
    import inspect
    import re
    import sys

    from detection.catalog import _build

    calls = re.compile(r"\blimited\(|from \._arith import")
    for check_id, placements in _build().items():
        for _, check in placements:
            source = inspect.getsource(sys.modules[type(check).__module__])
            uses = bool(calls.search(source))
            assert bool(getattr(check, "payload_limited", False)) == uses, check_id
