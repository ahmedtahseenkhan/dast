"""BOLA on path parameters — the shape every OWASP API1 example actually takes.

``GET /orders/{id}`` is *the* canonical broken-object-level-authorization surface,
and the IDOR check previously refused path inputs outright: it accepted only QUERY
and BODY. A spec-driven API scan therefore tested its query strings and left its
identifiers, which is most of what an API exposes, untouched.
"""

from __future__ import annotations

import httpx
import respx

from detection.checks.idor import IdorCheck, _alt_value, _is_id_name, _looks_like_object_ref
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager


def _inp(**over) -> InjectableInput:  # type: ignore[no-untyped-def]
    base = dict(url="https://api.example.com/orders/{id}", method="GET",
                location=InputLocation.PATH, name="id", example_value="1",
                operation="GET /orders/{id}")
    base.update(over)
    return InjectableInput(**base)  # type: ignore[arg-type]


def test_a_spec_path_parameter_is_an_object_reference() -> None:
    assert _looks_like_object_ref(_inp()) is True


def test_a_crawled_path_segment_is_not_assumed_to_be_one() -> None:
    """Without a definition we are guessing which segment was an identifier; the
    importer templated the spec's, so only those are trusted."""
    assert _looks_like_object_ref(_inp(operation="")) is False


def test_nested_body_identifiers_are_reachable() -> None:
    """``/order/customer_id`` references a customer. Matching only the whole pointer
    would miss every identifier inside a body."""
    assert _looks_like_object_ref(_inp(
        location=InputLocation.JSON_POINTER, name="/order/customer_id",
        example_value="", operation="POST /orders")) is True


def test_identifier_names_are_matched_by_suffix_not_a_fixed_list() -> None:
    for name in ("id", "Id", "customer_id", "workspaceId", "order-id", "account_id"):
        assert _is_id_name(name), name
    # Words that merely end in those letters are not identifiers.
    for name in ("uuid", "valid", "android", "paid", "hybrid"):
        assert not _is_id_name(name), name


def test_the_control_identifier_keeps_the_real_one_s_shape() -> None:
    """The control request exists to prove the endpoint does not return the same
    thing for any id. Handing a validating API a malformed id gets a 422 — the
    control 'differs' for a reason that has nothing to do with authorization, and the
    check would report a finding it never established."""
    assert _alt_value("42").isdigit()
    alt = _alt_value("3f2504e0-4f89-41d3-9a0c-0305e82c3301")
    assert len(alt) == 36 and alt.count("-") == 4
    assert alt != "3f2504e0-4f89-41d3-9a0c-0305e82c3301"


@respx.mock
async def test_bola_on_a_path_parameter_is_reported(manager: ScopeManager) -> None:
    """Identity B asks for A's object by id and gets it; a control id it should not
    have returns something else."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    owned = '{"id":1,"customer":"alice","card":"4111111111111111","total":"119.00"}'

    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/orders/1":
            return httpx.Response(200, text=owned, headers={"content-type": "application/json"})
        return httpx.Response(404, text='{"detail":"not found"}')

    respx.get(host="api.example.com").mock(side_effect=respond)

    async with GuardedHttpEngine(manager) as a, GuardedHttpEngine(manager) as b:
        findings = await IdorCheck(Executor(b)).run([_inp()], [], Executor(a))

    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "idor-bola" and f.param == "id"
    # The finding identifies the *operation*, so its fingerprint is stable across
    # scans even though the id differs; the concrete ids are in the evidence, which
    # is what a reviewer replays.
    assert f.target_url == "https://api.example.com/orders/{id}"
    assert f.evidence["object_id"] == "1"
    assert f.evidence["control_id"] != "1"


@respx.mock
async def test_a_public_endpoint_is_not_reported(manager: ScopeManager) -> None:
    """Everyone sees the same thing for any id — that is a public catalogue, not a
    broken authorization boundary. The control request is what tells them apart."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com").mock(return_value=httpx.Response(
        200, text='{"status":"ok","data":"the same public payload for every id"}',
        headers={"content-type": "application/json"}))

    async with GuardedHttpEngine(manager) as a, GuardedHttpEngine(manager) as b:
        findings = await IdorCheck(Executor(b)).run([_inp()], [], Executor(a))
    assert findings == []


async def test_without_a_second_identity_the_check_is_inert(manager: ScopeManager) -> None:
    """Authorization cannot be judged from one identity, so the check does not guess."""
    async with GuardedHttpEngine(manager) as a:
        assert await IdorCheck(None).run([_inp()], [], Executor(a)) == []
