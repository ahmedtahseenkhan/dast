"""A web scan tests the API the application publishes a definition for.

A contracts app's scan found its ``/openapi.json`` and reported it as exposed
documentation, then tested the API only as far as the crawl happened to reach (owner
review, 2026-11-23). The definition now feeds the scan the way an uploaded one does —
with write operations held back unless destructive checks are on, because nobody chose
them endpoint by endpoint.
"""

from __future__ import annotations

import json

import httpx
import respx

import api.state as apistate
from api.state import AppState
from scanner.importers.definition import parse_definition
from scanner.importers.discover import candidate_urls, read_only
from scanner.scope import ScopeConfig, ScopeRule
from tests._fake_engine import FixedFindingsEngine

WEB, API = "https://app.example.com", "https://api.example.com"

SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Contracts", "version": "1"},
    "servers": [{"url": API}],
    "paths": {
        "/v1/contracts": {"get": {
            "parameters": [{"name": "status", "in": "query", "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok"}}}},
        "/v1/contracts/{contract_id}": {"delete": {
            "parameters": [{"name": "contract_id", "in": "path", "required": True,
                            "schema": {"type": "integer"}}],
            "responses": {"204": {"description": "gone"}}}},
    },
}


def test_definition_urls_come_from_what_the_crawl_saw() -> None:
    urls = candidate_urls(f"{WEB}/", [f"{API}/v1/health", f"{WEB}/docs/openapi.yaml"])
    assert urls[0] == f"{WEB}/docs/openapi.yaml"  # a definition the crawl came across
    assert f"{WEB}/openapi.json" in urls and f"{API}/openapi.json" in urls
    assert f"{API}/v3/api-docs" in urls


def test_writes_and_other_hosts_are_left_out() -> None:
    elsewhere = {**SPEC, "servers": [{"url": "https://prod.example.net"}]}
    result = parse_definition("openapi", json.dumps(elsewhere), base_url=API)
    narrowed, held = read_only(result, lambda u: u.startswith(API))
    assert narrowed.operations == [] and held == 0  # nothing in scope to test

    result = parse_definition("openapi", json.dumps(SPEC), base_url=API)
    narrowed, held = read_only(result, lambda u: u.startswith(API))
    assert [op.key for op in narrowed.operations] == ["GET /v1/contracts"]
    assert held == 1
    assert {i.name for i in narrowed.inputs} == {"status"}


@respx.mock
async def test_a_web_scan_tests_the_api_its_app_documents(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    html = {"content-type": "text/html"}
    shell = "<html><body><div id=root></div></body></html>"  # the SPA answers every path
    respx.get(WEB + "/").mock(return_value=httpx.Response(
        200, text=f'<html><body><a href="{API}/v1/health">status</a></body></html>',
        headers=html))
    respx.get(host="app.example.com").mock(
        return_value=httpx.Response(200, text=shell, headers=html))
    respx.get(API + "/v1/health").mock(return_value=httpx.Response(200, json={"ok": True}))
    respx.get(API + "/openapi.json").mock(return_value=httpx.Response(200, json=SPEC))
    respx.get(host="api.example.com").mock(return_value=httpx.Response(404))

    seen: dict = {}

    class Capture(FixedFindingsEngine):
        async def run(self, prober, inputs, endpoints, on_progress=None, *, deadline=None):  # type: ignore[no-untyped-def]
            seen["inputs"], seen["endpoints"] = list(inputs), list(endpoints)
            return []

    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: Capture([]))
    monkeypatch.setenv("DAST_REVERIFY", "0")
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host="app.example.com", schemes=frozenset({"https"})),
        ScopeRule(host="api.example.com", schemes=frozenset({"https"})))))
    state.authorize("app.example.com", authorized_by="tester@corp")
    state.authorize("api.example.com", authorized_by="tester@corp")
    # A scan reaches only the origins named for it: the API is named, as an operator
    # does for an app whose API is on another subdomain (tests/test_scan_scope.py).
    record = state.create_scan(WEB + "/", max_pages=3, additional_origins=[API])
    await state.run_scan(record)

    assert record.status == "completed", record.error
    tested = {(i.method, i.url, i.name) for i in seen["inputs"]}
    assert ("GET", f"{API}/v1/contracts", "status") in tested
    assert not any(i.method == "DELETE" for i in seen["inputs"])  # destructive checks off
    assert record.api_summary["source_url"] == f"{API}/openapi.json"
    note = next(w for w in state.coverage_warnings(record) if "publishes an API definition" in w)
    assert "1 write operation(s)" in note
