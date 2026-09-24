"""API scanning: what a definition declares, and testing only what was selected.

The selection is the safety-relevant part. A spec's POST/PUT/PATCH/DELETE operations
are real writes against a real API, so "the operator only ticked the reads" has to
mean *no write request is ever sent* — not merely that the UI drew them unticked.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState, DefinitionError
from scanner.importers import parse_definition, select_operations, summarize

SPEC = json.dumps({
    "openapi": "3.0.0",
    "info": {"title": "Shop", "version": "1"},
    "servers": [{"url": "https://api.example.com"}],
    "components": {"securitySchemes": {
        "apiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
        "bearerAuth": {"type": "http", "scheme": "bearer"},
        "basicAuth": {"type": "http", "scheme": "basic"},
        "oauth": {"type": "oauth2", "flows": {"clientCredentials": {
            "tokenUrl": "https://id.example.com/token", "scopes": {"read": "r"}}}},
    }},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/catalog": {"get": {"summary": "List", "parameters": [
            {"name": "q", "in": "query", "schema": {"type": "string"}}]}},
        "/catalog/{id}": {
            "get": {"security": [{"apiKeyAuth": []}], "parameters": [
                {"name": "id", "in": "path", "schema": {"type": "integer"}}]},
            "delete": {"deprecated": True, "parameters": [
                {"name": "id", "in": "path", "schema": {"type": "integer"}}]}},
        "/cart": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"sku": {"type": "string"}}}}}}}},
        "/upload": {"post": {"requestBody": {"content": {"multipart/form-data": {
            "schema": {"type": "object", "properties": {"f": {"type": "string"}}}}}}}},
        "/feed": {"post": {"requestBody": {"content": {"application/xml": {
            "schema": {"type": "object", "properties": {"t": {"type": "string"}}}}}}}},
    },
})


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)  # fresh, file-less state per test
    return TestClient(apimain.app)


@pytest.fixture
def parsed():  # type: ignore[no-untyped-def]
    return parse_definition("openapi", SPEC, base_url="https://api.example.com")


def test_operations_carry_what_the_operator_must_decide_on(parsed) -> None:  # type: ignore[no-untyped-def]
    ops = {op.key: op for op in parsed.operations}
    assert set(ops) == {
        "GET /catalog", "GET /catalog/{id}", "DELETE /catalog/{id}",
        "POST /cart", "POST /upload", "POST /feed",
    }
    assert ops["GET /catalog"].writes is False
    assert ops["DELETE /catalog/{id}"].writes is True
    assert ops["DELETE /catalog/{id}"].deprecated is True
    assert ops["POST /cart"].content_type == "application/json"
    # Operation-level security overrides the document default.
    assert ops["GET /catalog/{id}"].auth == ("apiKeyAuth",)
    assert ops["GET /catalog"].auth == ("bearerAuth",)


def test_auth_schemes_are_declarations_not_credentials(parsed) -> None:  # type: ignore[no-untyped-def]
    by_name = {s.name: s for s in parsed.auth_schemes}
    assert by_name["apiKeyAuth"].type == "apikey"
    assert (by_name["apiKeyAuth"].location, by_name["apiKeyAuth"].parameter) == (
        "header", "X-API-Key"
    )
    assert by_name["bearerAuth"].type == "bearer"
    assert by_name["basicAuth"].type == "basic"
    assert by_name["oauth"].token_url == "https://id.example.com/token"
    # Nothing in a scheme may be a secret: these are rendered in the UI and stored
    # unencrypted in the scan summary.
    assert all("secret" not in json.dumps(s.to_dict()).lower() for s in parsed.auth_schemes)


def test_an_unimported_body_type_is_a_warning_not_a_silent_skip(parsed) -> None:  # type: ignore[no-untyped-def]
    """XML bodies cannot be built faithfully yet. Saying so beats a body silently
    missing from the scan, which reads as an endpoint with nothing to test."""
    assert any("application/xml" in w for w in parsed.warnings)
    assert not any("multipart" in w for w in parsed.warnings), "multipart is imported"


def test_selecting_reads_sends_no_write_request(parsed) -> None:  # type: ignore[no-untyped-def]
    """The safety guarantee: unticking the writes must remove their inputs, not just
    hide them — an input that survives is a request the scanner will actually send."""
    reads = [
        {"method": op.method, "path": op.path} for op in parsed.operations if not op.writes
    ]
    selected = select_operations(parsed, reads)

    assert [op.key for op in selected.operations] == ["GET /catalog", "GET /catalog/{id}"]
    assert selected.inputs, "the selection must still have something to test"
    assert all(i.method == "GET" for i in selected.inputs)
    assert all("/cart" not in i.url and "/upload" not in i.url for i in selected.inputs)


def test_no_selection_means_every_operation(parsed) -> None:  # type: ignore[no-untyped-def]
    for empty in (None, []):
        assert select_operations(parsed, empty) is parsed


def test_a_stale_selection_entry_is_ignored_not_fatal(parsed) -> None:  # type: ignore[no-untyped-def]
    """A definition can change between the preview and the scan. Dropping a tick that
    no longer matches is kinder than failing the scan outright."""
    selected = select_operations(parsed, [
        {"method": "GET", "path": "/catalog"},
        {"method": "GET", "path": "/gone"},
    ])
    assert [op.key for op in selected.operations] == ["GET /catalog"]


def test_summary_distinguishes_declared_from_selected(parsed) -> None:  # type: ignore[no-untyped-def]
    """"The API has 5 endpoints" and "we tested 2" must not look like the same number."""
    summary = summarize("openapi", parsed, "shop.json", selected=2).to_dict()
    assert summary["operations"] == 6
    assert summary["selected"] == 2
    assert summary["auth_schemes"] == ["apiKeyAuth", "bearerAuth", "basicAuth", "oauth"]


def test_inputs_are_attributed_to_their_operation(parsed) -> None:  # type: ignore[no-untyped-def]
    assert {i.operation for i in parsed.inputs} <= {op.key for op in parsed.operations}
    assert all(i.operation for i in parsed.inputs)


def test_operation_attribution_does_not_change_input_identity() -> None:
    """``operation`` is context, not identity — like ``siblings``. If it entered the
    dedup key, the same parameter reached from two operations would be fuzzed twice."""
    from scanner.inputs import InjectableInput, InputLocation

    a = InjectableInput(url="https://x/a", method="GET", location=InputLocation.QUERY,
                        name="q", operation="GET /a")
    b = InjectableInput(url="https://x/a", method="GET", location=InputLocation.QUERY,
                        name="q", operation="GET /b")
    assert a.key == b.key and a == b


def test_selecting_nothing_that_exists_is_refused(parsed) -> None:  # type: ignore[no-untyped-def]
    """Silently scanning everything — or nothing — when the selection matches no
    operation would be the worst of both: use the operator's own words back at them."""
    from api.state import AppState

    with pytest.raises(DefinitionError, match="none of the selected endpoints"):
        AppState.parse_api_definition(
            {"format": "openapi", "content": SPEC}, "https://api.example.com",
            [{"method": "GET", "path": "/nope"}],
        )


# ------------------------------------------------------- the preview endpoint

def test_preview_reports_the_surface_without_storing_or_leaking_it(client) -> None:  # type: ignore[no-untyped-def]
    """The preview is how an operator sees an API before committing to scanning it.
    It must describe the document without returning it: definitions routinely carry
    live tokens, and this response is rendered in a browser."""
    r = client.post("/api-definitions/preview", json={
        "definition": {"format": "auto", "content": SPEC, "filename": "shop.json"},
        "base_url": "https://api.example.com",
    })
    assert r.status_code == 200
    body = r.json()
    assert body["format"] == "openapi"
    assert {e["key"] for e in body["endpoints"]} == {
        "GET /catalog", "GET /catalog/{id}", "DELETE /catalog/{id}",
        "POST /cart", "POST /upload", "POST /feed",
    }
    assert [e["writes"] for e in body["endpoints"] if e["method"] == "DELETE"] == [True]
    assert {s["name"] for s in body["auth_schemes"]} == {
        "apiKeyAuth", "bearerAuth", "basicAuth", "oauth"
    }
    # The document itself must not come back.
    assert "securitySchemes" not in json.dumps(body)
    # Nothing was stored: no scan, no target.
    assert client.get("/scans").json() == []


def test_preview_rejects_an_unreadable_document(client) -> None:  # type: ignore[no-untyped-def]
    r = client.post("/api-definitions/preview",
                    json={"definition": {"format": "auto", "content": "not a spec"}})
    assert r.status_code == 422
    assert "api_definition" in r.json()["detail"]
