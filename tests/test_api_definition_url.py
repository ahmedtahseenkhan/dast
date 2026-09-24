"""A definition fetched at scan time, and noticing when the contract moves.

Uploading a file pins a scan to the API as it was the day someone exported it. For a
schedule or a CI job that is the wrong default: routes ship, the spec moves with them,
and a scan of last month's contract reports clean about endpoints it never knew
existed. These tests pin the fetch, its refusals, and the drift report that stops an
old "clean" being read as evidence about new routes.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from scanner.http_engine import GuardedHttpEngine
from scanner.importers import DefinitionError, fetch_definition
from scanner.scope import ScopeManager

SPEC = '{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{}}}}'


async def _fetch(manager: ScopeManager, url: str):  # type: ignore[no-untyped-def]
    async with GuardedHttpEngine(manager) as engine:
        return await fetch_definition(url, engine)


@respx.mock
async def test_a_definition_is_fetched_and_digested(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com", path="/openapi.json").mock(
        return_value=httpx.Response(200, text=SPEC, headers={
            "content-type": "application/json", "etag": 'W/"abc"'}))

    fetched = await _fetch(manager, "https://api.example.com/openapi.json")
    assert fetched.content == SPEC
    assert fetched.etag == 'W/"abc"'
    assert len(fetched.digest) == 64
    # The digest is what makes "the contract changed" distinguishable from "we ran
    # again", so it must depend only on the document.
    assert fetched.digest == (await _fetch(manager, "https://api.example.com/openapi.json")).digest


@respx.mock
async def test_naming_a_url_cannot_make_the_scanner_fetch_anywhere(
    manager: ScopeManager,
) -> None:
    """Fetching a document is a real outbound request. If a definition URL bypassed
    the gate, "point the scanner at a spec" would be a way to make it touch hosts
    nobody authorized."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    with pytest.raises(DefinitionError, match="refused by the scope gate"):
        await _fetch(manager, "https://not-authorized.example.com/openapi.json")


@respx.mock
async def test_a_spec_url_that_became_a_login_page_fails_loudly(
    manager: ScopeManager,
) -> None:
    """The commonest real failure: the spec moves behind auth. Parsing the login page
    yields zero endpoints, which is indistinguishable from an API with nothing to
    test — so it has to be an error, not an empty scan."""
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com", path="/openapi.json").mock(
        return_value=httpx.Response(
            200, text="<!DOCTYPE html><html><body>Sign in</body></html>",
            headers={"content-type": "text/html"}))
    with pytest.raises(DefinitionError, match="HTML page, not a definition"):
        await _fetch(manager, "https://api.example.com/openapi.json")


@respx.mock
@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(404, text="nope"), "returned 404"),
        (httpx.Response(401, text="{}"), "returned 401"),
        (httpx.Response(200, text="   "), "empty document"),
    ],
)
async def test_every_failure_says_what_to_do(
    manager: ScopeManager, response: httpx.Response, message: str
) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com", path="/openapi.json").mock(return_value=response)
    with pytest.raises(DefinitionError, match=message):
        await _fetch(manager, "https://api.example.com/openapi.json")


@respx.mock
async def test_an_oversized_document_is_refused(manager: ScopeManager) -> None:
    manager.authorize("api.example.com", authorized_by="tester@corp")
    respx.get(host="api.example.com", path="/openapi.json").mock(
        return_value=httpx.Response(200, text="x" * (10 * 1024 * 1024 + 1)))
    with pytest.raises(DefinitionError, match="larger than 10 MB"):
        await _fetch(manager, "https://api.example.com/openapi.json")


# ------------------------------------------------------------------- schema

def test_a_definition_needs_exactly_one_source() -> None:
    """Accepting both would leave it ambiguous which one a later run re-reads, and
    that ambiguity surfaces months later as "the scan tested the old spec"."""
    from api.schemas import ApiDefinitionIn

    assert ApiDefinitionIn(content=SPEC).source_url == ""
    assert ApiDefinitionIn(source_url="https://x/s.json").content == ""
    for bad in ({}, {"content": SPEC, "source_url": "https://x/s.json"}):
        with pytest.raises(ValueError, match="not both and not neither"):
            ApiDefinitionIn(**bad)


# -------------------------------------------------------------------- drift

def test_drift_names_the_routes_an_old_clean_result_cannot_cover() -> None:
    from api.state import AppState, ScanRecord
    from scanner.importers import Operation

    state = AppState(audit_path=None)
    record = ScanRecord(
        id="s2", seed_url="https://api.example.com", target="api.example.com",
        imported_operations=[
            Operation(method="GET", path="/a", url="https://api.example.com/a"),
            Operation(method="GET", path="/admin/purge",
                      url="https://api.example.com/admin/purge"),
        ],
    )
    # A previous scan of the same target that saw a different set of operations.
    state.repo.create_scan({
        "id": "s1", "seed_url": "https://api.example.com", "target": "api.example.com",
        "status": "completed", "max_depth": 0, "max_pages": 1, "active": True,
        "created_at": _earlier(), "result": {
            "api_definition": {"digest": "old"},
            "api_coverage": {"endpoints": [
                {"operation": "GET /a"}, {"operation": "GET /b"},
            ]},
        },
    })
    state.repo.create_scan({
        "id": "s2", "seed_url": "https://api.example.com", "target": "api.example.com",
        "status": "running", "max_depth": 0, "max_pages": 1, "active": True,
        "created_at": _now(), "result": None,
    })

    drift = state.api_contract_drift(record)
    assert drift is not None
    assert drift["added"] == ["GET /admin/purge"]
    assert drift["removed"] == ["GET /b"]
    assert drift["baseline_scan_id"] == "s1"


def test_no_drift_is_reported_without_an_api_baseline() -> None:
    """A web scan of the same host is not a contract to diff against; reporting every
    endpoint as "new" on the first API scan would be noise that trains people to
    ignore the warning."""
    from api.state import AppState, ScanRecord
    from scanner.importers import Operation

    state = AppState(audit_path=None)
    record = ScanRecord(
        id="s2", seed_url="https://api.example.com", target="api.example.com",
        imported_operations=[Operation(method="GET", path="/a")],
    )
    state.repo.create_scan({
        "id": "s1", "seed_url": "https://api.example.com", "target": "api.example.com",
        "status": "completed", "max_depth": 2, "max_pages": 50, "active": True,
        "created_at": _earlier(), "result": {"pages_crawled": 12},
    })
    state.repo.create_scan({
        "id": "s2", "seed_url": "https://api.example.com", "target": "api.example.com",
        "status": "running", "max_depth": 0, "max_pages": 1, "active": True,
        "created_at": _now(), "result": None,
    })
    assert state.api_contract_drift(record) is None


def _earlier():  # type: ignore[no-untyped-def]
    from datetime import UTC, datetime, timedelta

    return datetime.now(UTC) - timedelta(hours=1)


def _now():  # type: ignore[no-untyped-def]
    from datetime import UTC, datetime

    return datetime.now(UTC)
