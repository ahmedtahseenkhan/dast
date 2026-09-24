"""A page-size parameter the client can raise without limit.

This check is easy to get wrong, which is why it was held back until the design was
right. Sending ``limit=100000`` and seeing a normal response cannot distinguish "the
server capped the page" from "the table has forty rows". Measuring the jump *up from*
``limit=1`` does not fix it either: an endpoint clamped at 100 rows shows a hundredfold
increase and reads as unbounded.

What separates them is whether the response is still growing after any plausible
ceiling would have been reached — so both probes are large, ``limit=5000`` and
``limit=10000``. Two of the tests below are exactly the cases that defeated the first
attempt, and they are the point of the file.
"""

from __future__ import annotations

import json

import httpx
import respx

from detection.checks.api_pagination import ApiPaginationLimitCheck, _is_page_size
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager


def _inp(name: str = "limit", **over) -> InjectableInput:  # type: ignore[no-untyped-def]
    base = dict(url="https://api.example.com/users", method="GET",
                location=InputLocation.QUERY, name=name, example_value="20")
    base.update(over)
    return InjectableInput(**base)  # type: ignore[arg-type]


def _rows(n: int) -> str:
    return json.dumps({"items": [{"id": i, "name": f"user{i}", "email": f"u{i}@x.com"}
                                 for i in range(n)]})


async def _run(manager: ScopeManager, inputs):  # type: ignore[no-untyped-def]
    async with GuardedHttpEngine(manager) as engine:
        return await ApiPaginationLimitCheck().run(inputs, [], Executor(engine))


def test_page_size_names_are_recognised() -> None:
    for name in ("limit", "per_page", "pageSize", "COUNT", "take", "top"):
        assert _is_page_size(_inp(name)), name
    for name in ("q", "offset", "page", "sort", "cursor"):
        assert not _is_page_size(_inp(name)), name


def test_only_query_parameters_on_reads_are_considered() -> None:
    assert not _is_page_size(_inp(location=InputLocation.BODY))
    assert not _is_page_size(_inp(location=InputLocation.PATH))


@respx.mock
async def test_an_uncapped_page_size_is_reported(manager: ScopeManager) -> None:
    """The server honours the value in both directions, so nothing stops a client
    asking for the whole table."""
    manager.authorize("api.example.com", authorized_by="tester@corp")

    def respond(request: httpx.Request) -> httpx.Response:
        asked = int(request.url.params.get("limit", "20"))
        return httpx.Response(200, text=_rows(min(asked, 50_000)),
                              headers={"content-type": "application/json"})

    respx.get(host="api.example.com", path="/users").mock(side_effect=respond)
    findings = await _run(manager, [_inp()])

    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "unbounded-page-size" and f.cwe == "CWE-770"
    assert f.param == "limit" and f.verified is True
    # Doubling the requested rows doubled the bytes — still growing at 5 000.
    assert f.evidence["growth"] >= 1.6


@respx.mock
async def test_a_server_side_cap_is_not_reported(manager: ScopeManager) -> None:
    """The correct behaviour: the request is accepted and the page is clamped."""
    manager.authorize("api.example.com", authorized_by="tester@corp")

    def respond(request: httpx.Request) -> httpx.Response:
        asked = int(request.url.params.get("limit", "20"))
        return httpx.Response(200, text=_rows(min(asked, 100)),
                              headers={"content-type": "application/json"})

    respx.get(host="api.example.com", path="/users").mock(side_effect=respond)
    # This is the case that broke the first design. Measuring from limit=1 shows a
    # 100x jump here and reads as unbounded; measuring between 5 000 and 10 000 shows
    # no growth at all, because the ceiling was reached long before either.
    findings = await _run(manager, [_inp()])
    assert findings == [], "a clamped page size is correct behaviour, not a finding"


@respx.mock
async def test_a_small_collection_cannot_produce_a_false_positive(
    manager: ScopeManager,
) -> None:
    """The other case that broke the first design: forty rows in the table looks
    exactly like a server that capped the page, and measuring up from limit=1 cannot
    tell either of them from an endpoint with no ceiling."""
    manager.authorize("api.example.com", authorized_by="tester@corp")

    def respond(request: httpx.Request) -> httpx.Response:
        asked = int(request.url.params.get("limit", "20"))
        return httpx.Response(200, text=_rows(min(asked, 40)))

    respx.get(host="api.example.com", path="/users").mock(side_effect=respond)
    assert await _run(manager, [_inp()]) == []


@respx.mock
async def test_an_ignored_parameter_is_not_reported(manager: ScopeManager) -> None:
    """Identical bytes at both sizes means the parameter does nothing. That may be
    worth knowing, but it is not unbounded consumption and this check does not guess
    at which of the two it is."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com", path="/users").mock(
        return_value=httpx.Response(200, text=_rows(500)))
    assert await _run(manager, [_inp()]) == []


@respx.mock
async def test_a_rejected_large_value_is_a_ceiling(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")

    def respond(request: httpx.Request) -> httpx.Response:
        asked = int(request.url.params.get("limit", "20"))
        if asked > 100:
            return httpx.Response(422, text='{"detail":"limit must be <= 100"}')
        return httpx.Response(200, text=_rows(asked))

    respx.get(host="api.example.com", path="/users").mock(side_effect=respond)
    assert await _run(manager, [_inp()]) == []


@respx.mock
async def test_the_probe_is_two_reads_and_nothing_else(manager: ScopeManager) -> None:
    """It must stay safe to run unprompted: no writes, and a bounded number of
    requests even against a spec with many list endpoints."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    route = respx.get(host="api.example.com", path="/users").mock(
        return_value=httpx.Response(200, text=_rows(10)))
    await _run(manager, [_inp()])
    assert route.call_count == 2
    assert all(c.request.method == "GET" for c in route.calls)


@respx.mock
async def test_many_endpoints_are_capped(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    route = respx.get(host="api.example.com").mock(
        return_value=httpx.Response(200, text=_rows(5)))
    inputs = [_inp(url=f"https://api.example.com/list{n}") for n in range(50)]
    await _run(manager, inputs)
    assert route.call_count <= 24, "the probe budget is not bounded"
