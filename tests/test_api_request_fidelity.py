"""Building a request the API will actually accept, and saying so when we cannot.

The failure this guards against is silent and total: if the sample request is
rejected by the API's validator, every payload aimed at that endpoint is graded
against the validator's 422 rather than the application, nothing is found, and the
report reads clean. These tests pin both halves — generating values that satisfy the
declared constraints, and recording per-endpoint whether the endpoint was reached.
"""

from __future__ import annotations

import json

import httpx
import respx

from detection.api_coverage import (
    NEEDS_CREDENTIALS,
    NOT_BASELINED,
    NOT_FOUND,
    REJECTED,
    SERVER_ERROR,
    TESTED,
    UNREACHABLE,
)
from detection.api_coverage import measure as measure_coverage
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.importers import Operation, parse_definition
from scanner.inputs import InputLocation
from scanner.scope import ScopeManager
from scanner.transport import json_body, mutate


def _spec(paths: dict, **extra) -> str:  # type: ignore[no-untyped-def]
    return json.dumps({
        "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
        "servers": [{"url": "https://api.example.com"}], "paths": paths, **extra,
    })


def _inputs(paths: dict, **extra):  # type: ignore[no-untyped-def]
    return parse_definition(
        "openapi", _spec(paths, **extra), base_url="https://api.example.com"
    ).inputs


def _by(inputs, location, name):  # type: ignore[no-untyped-def]
    return next((i for i in inputs if i.location == location and i.name == name), None)


# ------------------------------------------------------- sample values

def test_declared_formats_produce_values_a_validator_accepts() -> None:
    """A uuid path parameter filled with "test" is a 422 before any handler runs —
    the endpoint then looks tested and is not."""
    params = [
        {"name": n, "in": "query", "schema": {"type": "string", "format": f}}
        for n, f in [("u", "uuid"), ("e", "email"), ("d", "date-time"), ("ip", "ipv4")]
    ]
    inputs = _inputs({"/x": {"get": {"parameters": params}}})
    values = {i.name: i.example_value for i in inputs}
    assert values["u"].count("-") == 4 and len(values["u"]) == 36
    assert "@" in values["e"]
    assert values["d"].startswith("2024-") and values["d"].endswith("Z")
    assert values["ip"].count(".") == 3


def test_declared_bounds_are_respected() -> None:
    params = [
        {"name": "big", "in": "query", "schema": {"type": "integer", "minimum": 1000}},
        {"name": "long", "in": "query", "schema": {"type": "string", "minLength": 12}},
        {"name": "short", "in": "query", "schema": {"type": "string", "maxLength": 2}},
        {"name": "excl", "in": "query",
         "schema": {"type": "integer", "exclusiveMinimum": 5}},
    ]
    values = {i.name: i.example_value for i in _inputs({"/x": {"get": {"parameters": params}}})}
    assert int(values["big"]) >= 1000
    assert len(values["long"]) >= 12
    assert len(values["short"]) <= 2
    assert int(values["excl"]) > 5


def test_the_documents_own_example_wins_over_every_guess() -> None:
    """Its author knows what the endpoint accepts; we do not."""
    params = [{"name": "q", "in": "query",
               "schema": {"type": "string", "format": "uuid", "example": "ACME-42"}}]
    assert _inputs({"/x": {"get": {"parameters": params}}})[0].example_value == "ACME-42"


def test_an_enum_sends_a_permitted_member() -> None:
    params = [{"name": "s", "in": "query",
               "schema": {"type": "string", "enum": ["open", "closed"]}}]
    assert _inputs({"/x": {"get": {"parameters": params}}})[0].example_value == "open"


# ------------------------------------------------------- body structure

NESTED = {
    "/u": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "type": "object", "properties": {
            "email": {"type": "string", "format": "email"},
            "address": {"type": "object", "properties": {
                "city": {"type": "string"}, "zip": {"type": "string", "minLength": 5}}},
            "tags": {"type": "array", "items": {"type": "string"}},
        }}}}}}}
}


def test_nested_body_fields_are_reachable() -> None:
    """Flattening to top-level names only made every nested field invisible — and
    nested is where the identifiers and injectable strings live."""
    names = {i.name for i in _inputs(NESTED)}
    assert names == {"/email", "/address/city", "/address/zip", "/tags/0"}


def test_a_probe_rebuilds_the_body_in_the_shape_the_schema_describes() -> None:
    nested = _by(_inputs(NESTED), InputLocation.JSON_POINTER, "/address/city")
    payload = json.loads(mutate(nested, "' OR 1=1--").content)
    assert payload["address"]["city"] == "' OR 1=1--"
    assert payload["address"]["zip"] and payload["email"]
    assert isinstance(payload["tags"], list)


def test_allof_branches_are_merged_not_picked() -> None:
    """``allOf`` is a conjunction: dropping a branch omits required fields and the
    body is rejected."""
    paths = {"/t": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "allOf": [
            {"type": "object", "properties": {"kind": {"type": "string"}}},
            {"type": "object", "properties": {"size": {"type": "integer"}}},
        ]}}}}}}}
    assert {i.name for i in _inputs(paths)} == {"/kind", "/size"}


def test_a_self_referential_schema_terminates_and_omits_the_cycle() -> None:
    """Real specs are full of these (a Comment with replies of Comments). Emitting a
    scalar for the recursive field would make the whole body invalid."""
    paths = {"/n": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/Node"}}}}}}}
    components = {"schemas": {"Node": {"type": "object", "properties": {
        "name": {"type": "string"}, "child": {"$ref": "#/components/schemas/Node"}}}}}
    assert {i.name for i in _inputs(paths, components=components)} == {"/name"}


def test_form_and_multipart_bodies_become_inputs() -> None:
    paths = {
        "/f": {"post": {"requestBody": {"content": {"application/x-www-form-urlencoded": {
            "schema": {"type": "object", "properties": {"user": {"type": "string"}}}}}}}},
        "/up": {"post": {"requestBody": {"content": {"multipart/form-data": {"schema": {
            "type": "object", "properties": {
                "file": {"type": "string", "format": "binary"},
                "note": {"type": "string"}}}}}}}},
    }
    inputs = _inputs(paths)
    assert _by(inputs, InputLocation.BODY, "user") is not None
    assert _by(inputs, InputLocation.BODY, "note") is not None
    assert _by(inputs, InputLocation.FILE, "file") is not None


def test_header_and_cookie_parameters_are_injectable_but_credentials_are_not() -> None:
    """Overwriting the scan's own Authorization header logs it out; every request
    after that tests the logged-out application and finds nothing."""
    params = [
        {"name": "X-Tenant", "in": "header", "schema": {"type": "string"}},
        {"name": "Authorization", "in": "header", "schema": {"type": "string"}},
        {"name": "X-Api-Key", "in": "header", "schema": {"type": "string"}},
        {"name": "locale", "in": "cookie", "schema": {"type": "string"}},
        {"name": "session", "in": "cookie", "schema": {"type": "string"}},
    ]
    inputs = _inputs({"/x": {"get": {"parameters": params}}})
    names = {i.name for i in inputs}
    assert names == {"X-Tenant", "locale"}


def test_server_variables_are_substituted() -> None:
    """A templated server URL is not a URL: every request built from it is unsendable."""
    spec = json.dumps({
        "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
        "servers": [{"url": "https://{env}.example.com/{ver}", "variables": {
            "env": {"default": "staging"}, "ver": {"enum": ["v2"]}}}],
        "paths": {"/x": {"get": {}}},
    })
    result = parse_definition("openapi", spec, base_url="https://staging.example.com")
    assert result.operations[0].url == "https://staging.example.com/v2/x"


def test_the_server_matching_the_operators_url_is_chosen() -> None:
    """Picking the first listed server is how a scan authorised for staging ends up
    aimed at the production host the document happens to list first."""
    spec = json.dumps({
        "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
        "servers": [{"url": "https://prod.example.com"},
                    {"url": "https://staging.example.com"}],
        "paths": {"/x": {"get": {}}},
    })
    chosen = parse_definition("openapi", spec, base_url="https://staging.example.com")
    assert chosen.operations[0].url.startswith("https://staging.example.com")


# ------------------------------------------------------- body assembly

def test_flat_names_still_build_a_flat_body() -> None:
    """The crawler and the Postman/HAR importers observe already-flat bodies and name
    fields directly; that path must be untouched."""
    assert json_body({"sku": "x", "qty": "2"}) == {"sku": "x", "qty": "2"}


def test_pointers_build_objects_and_arrays() -> None:
    assert json_body({"/items/0/sku": "x", "/items/0/qty": "2"}) == {
        "items": [{"sku": "x", "qty": "2"}]
    }
    assert json_body({"/a~1b": "v"}) == {"a/b": "v"}


# ------------------------------------------------------- coverage

def _op(method: str, path: str) -> Operation:
    return Operation(method=method, path=path, url=f"https://api.example.com{path}")


async def _coverage(manager: ScopeManager, operations):  # type: ignore[no-untyped-def]
    async with GuardedHttpEngine(manager) as engine:
        return await measure_coverage(operations, Executor(engine))


@respx.mock
async def test_coverage_separates_reached_from_merely_probed(
    manager: ScopeManager,
) -> None:
    """The distinction the whole module exists for: an endpoint that answered 422 to
    its own documented request was never tested, however many payloads were sent."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    for path, response in [
        ("/ok", httpx.Response(200, text='{"items":[1]}')),
        ("/secret", httpx.Response(401, text='{"detail":"nope"}')),
        ("/gone", httpx.Response(404, text="{}")),
        ("/strict", httpx.Response(422, text='{"detail":"id must be a uuid"}')),
        ("/boom", httpx.Response(500, text='{"detail":"kaboom"}')),
    ]:
        respx.get(host="api.example.com", path=path).mock(return_value=response)

    coverage = await _coverage(manager, [
        _op("GET", "/ok"), _op("GET", "/secret"), _op("GET", "/gone"),
        _op("GET", "/strict"), _op("GET", "/boom"), _op("DELETE", "/ok"),
    ])
    status = {e.path + ":" + e.method: e.status for e in coverage.endpoints}
    assert status["/ok:GET"] == TESTED
    assert status["/secret:GET"] == NEEDS_CREDENTIALS
    assert status["/gone:GET"] == NOT_FOUND
    assert status["/strict:GET"] == REJECTED
    assert status["/boom:GET"] == SERVER_ERROR
    assert status["/ok:DELETE"] == NOT_BASELINED

    assert coverage.tested == 1 and coverage.total == 6
    # A write is not "untested" — it was deliberately not baselined, and its inputs
    # are still fuzzed. Counting it as a gap would cry wolf on every write endpoint.
    assert {e.path for e in coverage.untested} == {"/secret", "/gone", "/strict", "/boom"}


@respx.mock
async def test_the_validators_own_words_are_kept(manager: ScopeManager) -> None:
    """The rejection message names the field it did not like, which is the only thing
    that tells an operator how to fix the sample."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com", path="/strict").mock(
        return_value=httpx.Response(422, text='{"detail":"id must be a valid uuid"}'))
    coverage = await _coverage(manager, [_op("GET", "/strict")])
    assert "must be a valid uuid" in coverage.endpoints[0].detail


@respx.mock
async def test_a_write_is_never_sent_to_measure_coverage(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    route = respx.delete(host="api.example.com", path="/orders/1").mock(
        return_value=httpx.Response(200))
    coverage = await _coverage(manager, [_op("DELETE", "/orders/1")])
    assert not route.called
    assert coverage.endpoints[0].status == NOT_BASELINED


@respx.mock
async def test_an_unreachable_endpoint_is_recorded_not_dropped(
    manager: ScopeManager,
) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com", path="/down").mock(
        side_effect=httpx.ConnectError("refused"))
    coverage = await _coverage(manager, [_op("GET", "/down")])
    assert coverage.endpoints[0].status == UNREACHABLE
    assert coverage.tested == 0
