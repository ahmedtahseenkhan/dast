"""Writing a field the API's own contract says clients cannot write.

``readOnly: true`` is the API authors naming the properties the server owns — `id`,
`created_at`, `owner_id`, `balance`. A handler that binds the request body straight
onto its model accepts them anyway, and the client can then set what the contract
reserved. Unlike the mass-assignment check, nothing here is guessed: every field
probed is one the document itself declared off-limits.
"""

from __future__ import annotations

import json

import httpx
import respx

from detection.checks.api_read_only import ApiReadOnlyWriteCheck
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.importers import Operation, parse_definition
from scanner.scope import ScopeManager

_ACCOUNT_SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "id": {"type": "string", "readOnly": True},
        "balance": {"type": "integer", "readOnly": True},
        "owner": {
            "type": "object",
            "properties": {"email": {"type": "string", "readOnly": True}},
        },
    },
}

SPEC = json.dumps({
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "servers": [{"url": "https://api.example.com"}],
    "paths": {
        "/accounts": {
            "post": {
                "requestBody": {
                    "content": {"application/json": {"schema": _ACCOUNT_SCHEMA}},
                },
            },
        },
    },
})


def _bound(body: dict) -> dict:
    """What a model-binding server stores and returns: the account model's fields."""
    out = {k: body[k] for k in ("name", "id", "balance") if k in body}
    if isinstance(body.get("owner"), dict) and "email" in body["owner"]:
        out["owner"] = {"email": body["owner"]["email"]}
    return out


@respx.mock
async def test_a_create_that_echoes_its_request_is_not_reported(manager: ScopeManager) -> None:
    """It returns a field the definition does not have as readily as the read-only
    one: the request echoed back, not the server honouring the field."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.post(host="api.example.com", path="/accounts").mock(
        side_effect=lambda r: httpx.Response(201, json=json.loads(r.content)))
    parsed = _parsed()
    assert await _run(manager, parsed.operations, parsed.inputs) == []


def _parsed():  # type: ignore[no-untyped-def]
    return parse_definition("openapi", SPEC, base_url="https://api.example.com")


async def _run(manager: ScopeManager, operations, inputs, *, destructive=True):  # type: ignore[no-untyped-def]
    async with GuardedHttpEngine(manager) as engine:
        check = ApiReadOnlyWriteCheck(operations, allow_destructive=destructive)
        return await check.run(inputs, [], Executor(engine))


# ------------------------------------------------------------ the importer

def test_read_only_fields_are_taken_off_the_document_not_guessed() -> None:
    op = _parsed().operations[0]
    assert dict(op.read_only).keys() == {"/id", "/balance", "/owner/email"}


def test_read_only_fields_are_not_sent_in_ordinary_probes() -> None:
    """They are invalid in a request by definition; including them in the normal body
    would make every injection probe technically malformed."""
    assert {i.name for i in _parsed().inputs} == {"/name"}


# ---------------------------------------------------------------- the check

@respx.mock
async def test_a_bound_read_only_field_is_reported(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    captured: dict = {}

    def echo(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if any(k.startswith("dast_unknown_") for k in body):
            return httpx.Response(201, json={"name": body.get("name")})
        captured["body"] = body
        # A model-binding server keeps every field its model has, read-only ones
        # included, and returns the created object: model fields only.
        return httpx.Response(201, json=_bound(body))

    respx.post(host="api.example.com", path="/accounts").mock(side_effect=echo)
    parsed = _parsed()
    findings = await _run(manager, parsed.operations, parsed.inputs)

    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "api-read-only-field-writable"
    assert f.cwe == "CWE-915" and f.verified is True
    assert "/id" in f.evidence["accepted"]

    # The probe must be a *valid* request plus the read-only fields — otherwise a 422
    # for a missing required field would look like enforcement.
    assert captured["body"]["name"], "the operation's ordinary fields were dropped"
    assert captured["body"]["id"] == f.evidence["verification_proof"]
    assert captured["body"]["owner"]["email"], "a nested read-only field was not probed"


@respx.mock
async def test_a_server_that_ignores_the_field_is_not_reported(
    manager: ScopeManager,
) -> None:
    """The common correct behaviour: the field is accepted into the request and
    dropped. Only reflection of our marker proves it was bound."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.post(host="api.example.com", path="/accounts").mock(
        return_value=httpx.Response(201, json={"id": "server-assigned", "name": "test"}))
    parsed = _parsed()
    assert await _run(manager, parsed.operations, parsed.inputs) == []


@respx.mock
async def test_a_rejected_request_is_not_reported(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.post(host="api.example.com", path="/accounts").mock(
        return_value=httpx.Response(422, json={"detail": "id is read-only"}))
    parsed = _parsed()
    assert await _run(manager, parsed.operations, parsed.inputs) == []


@respx.mock
async def test_nothing_is_sent_without_the_destructive_opt_in(
    manager: ScopeManager,
) -> None:
    """Confirming that a POST binds a read-only field means really creating the
    object, so it needs the same opt-in as the other state-changing checks."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    route = respx.post(host="api.example.com", path="/accounts").mock(
        return_value=httpx.Response(201, json={"id": "x"}))
    parsed = _parsed()
    assert await _run(manager, parsed.operations, parsed.inputs, destructive=False) == []
    assert not route.called


@respx.mock
async def test_a_read_method_is_never_probed(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    route = respx.get(host="api.example.com", path="/accounts").mock(
        return_value=httpx.Response(200, json={}))
    read = Operation(method="GET", path="/accounts", url="https://api.example.com/accounts",
                     read_only=(("/id", "x"),))
    assert await _run(manager, [read], []) == []
    assert not route.called


async def test_the_check_is_inert_without_a_definition(manager: ScopeManager) -> None:
    async with GuardedHttpEngine(manager) as engine:
        assert await ApiReadOnlyWriteCheck().run([], [], Executor(engine)) == []


@respx.mock
async def test_a_numeric_field_is_not_probed_with_a_string_marker(
    manager: ScopeManager,
) -> None:
    """A type rejection says nothing about whether the field is writable, so a field
    whose acceptance cannot be proven by reflection is left alone."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    captured: dict = {}

    def echo(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if not any(k.startswith("dast_unknown_") for k in body):
            captured["body"] = body
        return httpx.Response(201, json=_bound(body))

    respx.post(host="api.example.com", path="/accounts").mock(side_effect=echo)
    op = Operation(method="POST", path="/accounts", url="https://api.example.com/accounts",
                   read_only=(("/balance", "500"), ("/id", "abc")))
    findings = await _run(manager, [op], [])

    assert len(findings) == 1
    # The numeric field keeps its declared value; only the string one carries a marker.
    assert captured["body"]["balance"] == "500"
    assert findings[0].evidence["accepted"] == ["/id"]
