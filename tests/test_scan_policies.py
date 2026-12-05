"""Scan policies choose which checks a scan runs, and never widen it.

Built-in policies are computed from the check catalog's metadata and the compliance
mappings; custom ones are saved through the API. A scan records the policy it ran,
leaves out the post-scan steps its policy does not name, and says in its coverage
warnings that a narrower policy tested less.
"""

from __future__ import annotations

import re

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
import api.state as apistate
from api import policies
from api.state import AppState
from detection.catalog import POST_SCAN_ENTRIES, catalog, catalog_ids
from detection.orchestrator import _LIGHT_CHECK_IDS, build_default_engine
from reports.compliance.mappings import STANDARDS
from scanner.scope import ScopeConfig, ScopeRule


def _ids(engine) -> set[str]:  # type: ignore[no-untyped-def]
    return {c.check_id for group in (engine.passive_checks, engine.site_checks,
                                     engine.flow_checks, engine.active_checks)
            for c in group}


# ------------------------------------------------------------------ built-ins
def test_builtin_ids_and_names_are_unique_and_fit_the_stored_column() -> None:
    builtins = policies.builtin_policies()
    ids = [p.id for p in builtins]
    names = [p.name.casefold() for p in builtins]
    assert len(ids) == len(set(ids)) and len(names) == len(set(names))
    for policy_id in ids:
        assert len(policy_id) <= policies.MAX_ID_LENGTH
        assert re.fullmatch(r"[a-z0-9][a-z0-9-]*", policy_id)
        assert not policies.is_custom_id(policy_id)


def test_deep_is_the_whole_catalog_and_light_keeps_its_meaning() -> None:
    assert policies.builtin("deep").enabled() == catalog_ids()
    assert policies.builtin("deep").is_full
    post = {e.id for e in POST_SCAN_ENTRIES}
    assert policies.builtin("light").enabled() == (_LIGHT_CHECK_IDS | post) & catalog_ids()


def test_focused_policies_hold_what_their_names_promise() -> None:
    xss = policies.builtin("xss").enabled()
    assert {"reflected-xss", "stored-xss", "dom-xss"} <= xss
    assert "sql-injection" not in xss
    sqli = policies.builtin("sqli").enabled()
    assert {"sql-injection", "sql-injection-oob"} <= sqli and "reflected-xss" not in sqli
    assert policies.builtin("crawl-only").enabled() == frozenset()
    vulns = policies.builtin("vulnerabilities").enabled()
    assert "sql-injection" in vulns and "security-headers" not in vulns
    auth = policies.builtin("auth-session").enabled()
    assert {"session-fixation", "logout-not-invalidated", "jwt-weakness"} <= auth
    access = policies.builtin("access-control").enabled()
    assert {"idor-bola", "authorization-bypass", "path-traversal"} <= access


def test_a_compliance_policy_is_exactly_the_checks_that_can_report_its_cwes() -> None:
    cat = catalog()
    for standard in STANDARDS.values():
        policy = policies.builtin(standard.key)
        assert policy is not None and policy.group == policies.COMPLIANCE
        expected = {i for i, e in cat.items() if set(e.cwes) & standard.mapped_cwes}
        assert policy.enabled() == expected, standard.key


# ------------------------------------------------------------------- custom
def _custom(checks: set[str], known: set[str], include_new: bool) -> policies.Policy:
    return policies.custom_from_row({
        "id": "custom-abc", "name": "Mine", "checks": sorted(checks),
        "known": sorted(known), "include_new": include_new,
    })


def test_a_custom_policy_gets_checks_added_after_it_was_saved_when_it_asks() -> None:
    every = set(catalog_ids())
    older = every - {"ssti"}  # saved before "ssti" existed
    picked = {"reflected-xss"}
    assert _custom(picked, older, include_new=True).enabled() == {"reflected-xss", "ssti"}
    assert _custom(picked, older, include_new=False).enabled() == {"reflected-xss"}
    # A check the author unticked while it existed stays off either way.
    assert "ssti" not in _custom(picked, every, include_new=True).enabled()


def test_unknown_checks_are_named() -> None:
    assert policies.unknown_checks(["sql-injection", "nope", "zz"]) == ["nope", "zz"]


# ------------------------------------------------------------------- engine
def test_a_policy_narrows_the_engine_and_never_widens_it() -> None:
    engine = build_default_engine(policy_checks=frozenset({"reflected-xss", "default-credentials",
                                                           "ssrf"}))
    # Destructive and out-of-band checks still need their opt-in and collaborator.
    assert _ids(engine) == {"reflected-xss"}
    wider = build_default_engine(policy_checks=frozenset({"default-credentials"}),
                                 allow_destructive=True)
    assert _ids(wider) == {"default-credentials"}


def test_site_type_rules_still_apply_under_a_policy() -> None:
    engine = build_default_engine(site_type="api",
                                  policy_checks=frozenset({"dom-xss", "reflected-xss"}))
    assert _ids(engine) == {"reflected-xss"}


def test_the_light_policy_builds_the_engine_the_light_profile_did() -> None:
    light = policies.builtin("light")
    assert _ids(build_default_engine(policy_checks=light.enabled())) == _ids(
        build_default_engine(profile="light"))


# --------------------------------------------------------------------- API
@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def test_the_catalog_and_policies_are_listed(client: TestClient) -> None:
    checks = client.get("/checks").json()
    assert len(checks) == len(catalog_ids())
    assert {"id", "owasp_category", "cwes", "risk", "needs", "stages"} <= set(checks[0])
    listed = client.get("/policies").json()
    assert [p["id"] for p in listed][:2] == ["deep", "light"]
    assert next(p for p in listed if p["id"] == "deep")["check_count"] == len(catalog_ids())


def test_a_custom_policy_is_cloned_edited_and_deleted(client: TestClient) -> None:
    made = client.post("/policies", json={"name": "XSS fast", "base": "xss"})
    assert made.status_code == 201, made.text
    body = made.json()
    assert body["id"].startswith("custom-") and body["base"] == "xss"
    assert set(body["checks"]) == policies.builtin("xss").enabled()
    assert body["include_new"] is True

    edited = client.patch(f"/policies/{body['id']}",
                          json={"checks": ["reflected-xss"], "include_new": False})
    assert edited.status_code == 200
    assert edited.json()["checks"] == ["reflected-xss"]
    assert client.get(f"/policies/{body['id']}").json()["used_by"] == {
        "targets": [], "schedules": []}

    assert client.delete(f"/policies/{body['id']}").status_code == 204
    assert client.get(f"/policies/{body['id']}").status_code == 404
    events = [e.event for e in apimain.state.audit.events()]
    assert {"policy.created", "policy.updated", "policy.deleted"} <= set(events)


def test_policy_input_is_validated(client: TestClient) -> None:
    assert client.post("/policies", json={"name": "a", "checks": ["nope"]}).status_code == 422
    assert client.post("/policies", json={"name": "a"}).status_code == 422
    assert client.post("/policies", json={"name": "a", "base": "nope"}).status_code == 422
    assert client.post("/policies", json={"name": "a", "checks": []}).status_code == 201
    assert client.post("/policies", json={"name": "A ", "checks": []}).status_code == 409
    # Built-in names are taken too.
    assert client.post("/policies", json={"name": "full scan", "checks": []}).status_code == 409


def test_builtin_policies_cannot_be_changed(client: TestClient) -> None:
    assert client.patch("/policies/xss", json={"name": "x"}).status_code == 409
    assert client.delete("/policies/deep").status_code == 409
    assert client.delete("/policies/custom-000000000000").status_code == 404


def _scope(client: TestClient) -> None:
    apimain.state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))


def test_an_unknown_policy_is_refused_before_anything_is_authorized(client: TestClient) -> None:
    resp = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "policy": "nope"})
    assert resp.status_code == 422 and "unknown scan policy" in resp.json()["detail"]
    assert not apimain.state.scope.is_authorized("app.example.com")


def test_scans_targets_and_schedules_accept_any_policy(client: TestClient) -> None:
    custom = client.post("/policies", json={"name": "Mine", "base": "sqli"}).json()["id"]
    target = client.post("/targets", json={
        "name": "app", "seed_url": "https://app.example.com/", "authorized_by": "t",
        "confirm": True, "policy": custom})
    assert target.status_code == 201, target.text
    assert target.json()["profile"] == custom and target.json()["policy_name"] == "Mine"

    sched = client.post("/schedules", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "cron": "0 3 * * *", "profile": "xss"})
    assert sched.status_code == 201, sched.text
    assert sched.json()["policy_name"] == "Cross-site scripting"
    bad = client.patch(f"/schedules/{sched.json()['id']}", json={"profile": "nope"})
    assert bad.status_code == 422

    # In use: refused, and the refusal names what uses it.
    refused = client.delete(f"/policies/{custom}")
    assert refused.status_code == 409 and "app" in refused.json()["detail"]
    assert client.get(f"/policies/{custom}").json()["used_by"]["targets"][0]["name"] == "app"


# --------------------------------------------------------------- whole scans
_PAGE = ('<html><body><a href="/search?q=shoes">search</a>'
         '<form action="/search"><input name="q"></form></body></html>')


def _mock_app() -> None:
    def search(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        return httpx.Response(200, text=f"<html><body>Results for {q}</body></html>",
                              headers={"content-type": "text/html"})

    respx.get("https://app.example.com/search").mock(side_effect=search)
    respx.route(host="app.example.com").mock(return_value=httpx.Response(
        200, text=_PAGE, headers={"content-type": "text/html"}))


def _scan_state(monkeypatch, calls: list[str]) -> AppState:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REVERIFY", "0")
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="tester@corp")

    def step(name: str):  # type: ignore[no-untyped-def]
        async def run(*args, **kwargs):  # type: ignore[no-untyped-def]
            calls.append(name)
            return [] if name != "tls-start" else None
        return run

    # The real steps open sockets and look up DNS; what matters here is which run.
    for attr, name in (("_tls_finding", "tls-start"), ("_tls_config_findings", "tls"),
                       ("_smuggling_findings", "smuggling"),
                       ("_email_security_findings", "email"),
                       ("_cloud_storage_findings", "cloud"),
                       ("_websocket_findings", "websocket")):
        monkeypatch.setattr(state, attr, step(name))
    return state


@respx.mock
async def test_a_focused_scan_runs_only_its_checks_and_says_so(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _mock_app()
    built: list[frozenset[str] | None] = []
    real = apistate.build_default_engine

    def spy(**kwargs):  # type: ignore[no-untyped-def]
        built.append(kwargs.get("policy_checks"))
        return real(**kwargs)

    monkeypatch.setattr(apistate, "build_default_engine", spy)
    calls: list[str] = []
    state = _scan_state(monkeypatch, calls)
    record = state.create_scan("https://app.example.com/", max_pages=3, profile="xss")
    await state.run_scan(record)

    assert record.status == "completed", record.error
    assert built == [policies.builtin("xss").enabled()]
    assert calls == []  # no TLS, smuggling, mail, storage or WebSocket step ran
    assert {f.check_id for f in record.findings} == {"reflected-xss"}
    recorded = record.result["policy"]
    assert recorded["id"] == "xss" and recorded["name"] == "Cross-site scripting"
    assert "sql-injection" in recorded["excluded"] and not recorded["full"]
    warning = next(w for w in record.result["coverage_warnings"] if "scan policy" in w)
    assert f"includes {len(recorded['checks'])} of the {len(catalog_ids())} checks" in warning


@respx.mock
async def test_a_full_scan_still_runs_every_post_scan_step(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _mock_app()
    calls: list[str] = []
    state = _scan_state(monkeypatch, calls)
    record = state.create_scan("https://app.example.com/", max_pages=1, active=False)
    await state.run_scan(record)
    assert record.status == "completed", record.error
    assert {"tls-start", "tls", "smuggling", "email", "cloud", "websocket"} <= set(calls)
    assert record.result["policy"]["full"] is True
    assert not any("scan policy" in w for w in record.result["coverage_warnings"])


@respx.mock
async def test_crawl_only_maps_the_site_and_tests_nothing(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _mock_app()
    calls: list[str] = []
    state = _scan_state(monkeypatch, calls)
    record = state.create_scan("https://app.example.com/", max_pages=3, profile="crawl-only")
    await state.run_scan(record)
    assert record.status == "completed", record.error
    assert record.findings == [] and calls == []
    assert record.result["pages_crawled"] >= 2
    assert any("runs no checks" in w for w in record.result["coverage_warnings"])


@respx.mock
async def test_a_custom_policy_runs_what_it_ticked(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _mock_app()
    calls: list[str] = []
    state = _scan_state(monkeypatch, calls)
    custom = state.create_policy(name="Headers and TLS", description="",
                                 checks=["security-headers", "tls-configuration"],
                                 include_new=False, base=None, actor="t")
    record = state.create_scan("https://app.example.com/", max_pages=1, profile=custom.id)
    await state.run_scan(record)
    assert record.status == "completed", record.error
    assert calls == ["tls-start", "tls"]
    assert {f.check_id for f in record.findings} <= {"security-headers", "insecure-cookie"}
    assert record.result["policy"]["name"] == "Headers and TLS"


@respx.mock
async def test_a_scan_whose_policy_was_deleted_fails_and_says_why(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _mock_app()
    state = _scan_state(monkeypatch, [])
    record = state.create_scan("https://app.example.com/", max_pages=1,
                               profile="custom-000000000000")
    await state.run_scan(record)
    assert record.status == "failed"
    assert "does not exist" in (record.error or "")


# ------------------------------------------------- warnings follow the policy
def _warnings(policy_id: str, **scan) -> list[str]:  # type: ignore[no-untyped-def]
    state = AppState(audit_path=None, oast_base_url="http://localhost:8010/oast")
    record = state.create_scan("https://client.example.com/", active=True, dynamic=False,
                               profile=policy_id, **scan)
    record.policy = state.resolve_policy(policy_id)
    return state.coverage_warnings(record)


def test_warnings_about_checks_a_focused_policy_left_out_are_not_given() -> None:
    xss = " ".join(_warnings("xss"))
    # Named checks the XSS policy never includes: not reported as "not run".
    assert "default credentials" not in xss
    assert "Out-of-band" not in xss
    assert "MFA bypass" not in xss and "Business-logic" not in xss
    assert "Vertical privilege escalation" not in xss
    # What still applies to it: untested password-form fields, and the policy itself.
    assert "fields of forms that set a password" in xss
    assert "scan policy “Cross-site scripting” includes" in xss


def test_a_full_policy_words_its_warnings_as_before() -> None:
    full = " ".join(_warnings("deep"))
    assert "default credentials" in full and "Out-of-band" in full
    assert "MFA bypass" in full and "Vertical privilege escalation" in full
    assert "scan policy" not in full


def test_a_policy_with_the_check_keeps_its_warning() -> None:
    auth = " ".join(_warnings("auth-session"))
    assert "default credentials" in auth and "MFA bypass" in auth
    sqli = " ".join(_warnings("sqli"))
    assert "Out-of-band" in sqli  # its blind check needs the collaborator
