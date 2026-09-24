"""A GraphQL schema as the attack surface.

A GraphQL API is one URL. Without the schema a scan sees `POST /graphql` and tests a
single parameter on a single path, whatever is behind it — so the schema is not an
optimisation here, it is the difference between testing the API and testing nothing.

The hard part is types. GraphQL validates a document before executing it, so a probe
whose variable types do not match the schema is rejected by the *validator*, the
endpoint looks answered, and nothing was tested — the same failure the OpenAPI
request-fidelity work exists to prevent, with a stricter server.
"""

from __future__ import annotations

import json

import httpx
import respx

from detection.checks.graphql_depth import GraphqlDepthLimitCheck, _find_cycle
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.importers import detect_format, parse_definition
from scanner.importers.graphql import parse_graphql
from scanner.scope import ScopeManager
from scanner.transport import mutate

SDL = """
# A shop.
type Query {
  user(id: ID!): User
  search(term: String, limit: Int = 10, tags: [String!], active: Boolean): [Product!]!
}
type Mutation {
  createUser(input: NewUser!): User
}
input NewUser { email: String!, age: Int!, nick: String }
type User { id: ID!, email: String, address: Address }
type Address { city: String }
type Product { id: ID!, name: String }
enum Role { USER ADMIN }
interface Node { id: ID! }
"""

ENDPOINT = "https://api.example.com/graphql"


def _parsed():  # type: ignore[no-untyped-def]
    return parse_graphql(SDL, base_url=ENDPOINT)


def _document_for(result, name: str) -> str:  # type: ignore[no-untyped-def]
    return next(i for i in result.inputs if i.name == name).siblings["/query"]


# ------------------------------------------------------------- detection

def test_both_schema_forms_are_recognised() -> None:
    assert detect_format(SDL) == "graphql"
    introspection = json.dumps({"data": {"__schema": {"types": []}}})
    assert detect_format(introspection) == "graphql"
    # And a definition of another kind is still itself.
    assert detect_format('{"openapi":"3.0.0","paths":{}}') == "openapi"


# --------------------------------------------------------- the surface

def test_every_root_field_becomes_an_operation() -> None:
    keys = {op.key for op in _parsed().operations}
    assert keys == {"POST query user", "POST query search", "POST mutation createUser"}


def test_a_mutation_is_a_write_and_a_query_is_not() -> None:
    """Both are POSTs to the same URL, so the HTTP method cannot tell them apart. If
    it decided, the endpoint list would tick every read as a write — or worse, send
    mutations unasked."""
    ops = {op.key: op for op in _parsed().operations}
    assert ops["POST query user"].writes is False
    assert ops["POST query search"].writes is False
    assert ops["POST mutation createUser"].writes is True


def test_introspection_meta_types_are_not_attack_surface() -> None:
    doc = {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [
                {"name": "me", "type": {"kind": "OBJECT", "name": "User"}, "args": []}]},
            {"kind": "OBJECT", "name": "User", "fields": [
                {"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}]},
            {"kind": "OBJECT", "name": "__Type", "fields": [
                {"name": "name", "type": {"kind": "SCALAR", "name": "String"}}]},
        ]}}}
    result = parse_graphql(json.dumps(doc), base_url=ENDPOINT)
    assert {op.key for op in result.operations} == {"POST query me"}


def test_skipped_sdl_constructs_are_reported() -> None:
    """A schema built mostly from interfaces would import as almost nothing; saying
    so beats an empty result that looks like an API with no surface."""
    warnings = " ".join(_parsed().warnings)
    assert "interface" in warnings and "enum" in warnings


# ------------------------------------------------------------- typing

def test_a_variable_is_declared_with_the_schemas_own_type() -> None:
    """Declaring `$id: String` where the schema says `ID!` is rejected before the
    query runs — every probe would be testing GraphQL's validator."""
    assert "$id: ID!" in _document_for(_parsed(), "/variables/id")


def test_numeric_and_boolean_arguments_are_inlined_not_passed_as_strings() -> None:
    """Variables carry JSON, and the sibling map holds strings — so an `Int` argument
    passed as a variable goes out as `"1"` and is refused on type grounds."""
    document = _document_for(_parsed(), "/variables/term")
    assert "limit: 1" in document and "active: true" in document
    assert "$limit" not in document and "$active" not in document


def test_a_list_argument_keeps_its_list_shape() -> None:
    document = _document_for(_parsed(), "/variables/tags")
    assert "tags: [$tags]" in document


def test_a_nested_input_object_field_is_reachable() -> None:
    """`createUser(input: NewUser!)` is the common mutation shape. Passing the whole
    object as a string variable is rejected, so the object is written as literal
    syntax with its text fields lifted out — otherwise the mutation imports with
    nothing that can be tested."""
    result = _parsed()
    names = {i.name for i in result.inputs if "createUser" in i.operation}
    assert names == {"/variables/input_email", "/variables/input_nick"}
    document = _document_for(result, "/variables/input_email")
    assert "input: {email: $input_email, age: 1, nick: $input_nick}" in document
    # The non-null field keeps its non-null declaration.
    assert "$input_email: String!" in document


def test_a_probe_carries_the_payload_as_data_not_syntax() -> None:
    """Inlining a payload into the document would make a quote change what the
    document *means* rather than what the argument holds — testing the parser."""
    probe = mutate(next(i for i in _parsed().inputs if i.name == "/variables/term"),
                   "' OR 1=1--")
    body = json.loads(probe.content)
    assert body["variables"]["term"] == "' OR 1=1--"
    assert "OR 1=1" not in body["query"]
    assert probe.headers["Content-Type"] == "application/json"


def test_every_operation_gets_a_selection_set() -> None:
    """A query with no selection set is a syntax error, so an object-returning field
    needs one or the probe never reaches a resolver."""
    document = _document_for(_parsed(), "/variables/id")
    assert "{id email address{city}}" in document


# --------------------------------------------------------- the depth check

CYCLIC = """
type Query { author(id: ID!): Author }
type Author { name: String, books: [Book!] }
type Book { title: String, author: Author }
"""


def test_a_cycle_is_found_from_the_schema_itself() -> None:
    schema = parse_graphql(CYCLIC, base_url=ENDPOINT).graphql_schema
    assert _find_cycle(schema) == ("author", ["books", "author"])


def test_a_schema_without_a_cycle_is_left_alone() -> None:
    """No cycle means no cheap way to ask for unbounded work, and inventing field
    names would only produce a syntax error the server refuses for the wrong reason."""
    schema = parse_graphql(
        "type Query { me: User }\ntype User { id: ID! }", base_url=ENDPOINT
    ).graphql_schema
    assert _find_cycle(schema) is None


async def _run_depth(manager: ScopeManager, schema, operations):  # type: ignore[no-untyped-def]
    async with GuardedHttpEngine(manager) as engine:
        check = GraphqlDepthLimitCheck(operations, schema)
        return await check.run([], [], Executor(engine))


@respx.mock
async def test_an_unlimited_depth_is_reported(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.post(host="api.example.com", path="/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"author": {"books": []}}}))
    result = parse_graphql(CYCLIC, base_url=ENDPOINT)

    findings = await _run_depth(manager, result.graphql_schema, result.operations)
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "graphql-no-depth-limit" and f.cwe == "CWE-770"
    assert f.evidence["cycle"] == "books → author"
    assert "per-route rate limit does not see it" in f.evidence["note"]


@respx.mock
async def test_a_depth_limit_is_not_reported(manager: ScopeManager) -> None:
    """GraphQL reports refusal in the body with a 200, so the status code alone would
    read a rejected query as an accepted one."""
    manager.authorize("api.example.com", authorized_by="tester@corp")

    def respond(request: httpx.Request) -> httpx.Response:
        depth = json.loads(request.content)["query"].count("author {")
        if depth > 4:
            return httpx.Response(200, json={
                "errors": [{"message": "Query exceeds maximum depth of 4"}]})
        return httpx.Response(200, json={"data": {"author": {}}})

    respx.post(host="api.example.com", path="/graphql").mock(side_effect=respond)
    result = parse_graphql(CYCLIC, base_url=ENDPOINT)
    assert await _run_depth(manager, result.graphql_schema, result.operations) == []


@respx.mock
async def test_an_endpoint_that_refuses_the_shallow_query_is_not_judged(
    manager: ScopeManager,
) -> None:
    """If the shallow probe fails there is nothing to compare against, and reporting
    would be a guess."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.post(host="api.example.com", path="/graphql").mock(
        return_value=httpx.Response(400, text="Bad Request"))
    result = parse_graphql(CYCLIC, base_url=ENDPOINT)
    assert await _run_depth(manager, result.graphql_schema, result.operations) == []


async def test_the_depth_check_is_inert_without_a_schema(manager: ScopeManager) -> None:
    async with GuardedHttpEngine(manager) as engine:
        assert await GraphqlDepthLimitCheck().run([], [], Executor(engine)) == []


# ------------------------------------------------------------ dispatcher

def test_graphql_goes_through_the_one_dispatcher() -> None:
    result = parse_definition("auto", SDL, base_url=ENDPOINT)
    assert {op.key for op in result.operations} == {
        "POST query user", "POST query search", "POST mutation createUser"
    }
    assert result.endpoints == [ENDPOINT]


# ------------------------------------------------------------- coverage

@respx.mock
async def test_a_graphql_query_is_baselined_and_a_mutation_is_not(
    manager: ScopeManager,
) -> None:
    """Coverage judged by HTTP method alone would report a whole GraphQL API as
    unreachable — every operation is a POST — while each one was in fact tested."""
    from detection.api_coverage import NOT_BASELINED, TESTED
    from detection.api_coverage import measure as measure_coverage

    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.post(host="api.example.com", path="/graphql").mock(
        return_value=httpx.Response(200, json={"data": {"user": {"id": "1"}}}))

    result = parse_graphql(SDL, base_url=ENDPOINT)
    async with GuardedHttpEngine(manager) as engine:
        coverage = await measure_coverage(result.operations, Executor(engine))

    status = {e.operation: e.status for e in coverage.endpoints}
    assert status["POST query user"] == TESTED
    assert status["POST query search"] == TESTED
    assert status["POST mutation createUser"] == NOT_BASELINED
    assert coverage.tested == 2


@respx.mock
async def test_a_graphql_error_is_not_counted_as_reached(manager: ScopeManager) -> None:
    """GraphQL reports refusal in the body with a 200, so reading the status alone
    would mark a rejected operation as tested — the exact reading the coverage table
    exists to prevent."""
    from detection.api_coverage import REJECTED
    from detection.api_coverage import measure as measure_coverage

    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.post(host="api.example.com", path="/graphql").mock(
        return_value=httpx.Response(200, json={
            "errors": [{"message": "Cannot query field 'user'"}]}))

    result = parse_graphql(SDL, base_url=ENDPOINT)
    async with GuardedHttpEngine(manager) as engine:
        coverage = await measure_coverage(result.operations, Executor(engine))

    assert coverage.tested == 0
    queries = [e for e in coverage.endpoints if e.operation.startswith("POST query")]
    assert queries and all(e.status == REJECTED for e in queries)
