"""Saved targets and server-side API definitions.

A target stores a seed URL, scan settings, encrypted credentials and an encrypted API
definition, so the dashboard, a schedule or a CI pipeline can start a fully
configured scan by id or name. API definitions also ride on ordinary scans, and a
worker (a fresh process) re-parses them from the database.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from scanner.http_engine import FormLoginConfig
from scanner.importers import DefinitionError, detect_format, parse_definition
from scanner.inputs import InputLocation
from scheduling import ScheduleSpec

OPENAPI = json.dumps({
    "openapi": "3.0.0",
    "info": {"title": "Orders", "version": "1"},
    "paths": {
        "/users/{id}": {"get": {"parameters": [
            {"name": "id", "in": "path", "schema": {"type": "integer"}},
            {"name": "q", "in": "query", "schema": {"type": "string"}},
        ]}},
        "/orders": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object",
            "properties": {"item": {"type": "string"}, "qty": {"type": "integer"}},
        }}}}}},
    },
})
POSTMAN = json.dumps({
    "info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/"},
    "item": [{"name": "search", "request": {"method": "GET", "url": "{{baseUrl}}/search?q=a"}}],
    "variable": [{"key": "baseUrl", "value": "https://api.example.com"}],
})
HAR = json.dumps({"log": {"version": "1.2", "entries": [{
    "request": {"method": "GET", "url": "https://api.example.com/items?sort=asc",
                "headers": [], "queryString": [{"name": "sort", "value": "asc"}]},
    "response": {"status": 200, "content": {"mimeType": "application/json"}},
}]}})
API = "https://api.example.com/v1"


# ------------------------------------------------------------------ importers
def test_detect_format_recognises_each_supported_document() -> None:
    assert detect_format(OPENAPI) == "openapi"
    assert detect_format("openapi: 3.0.0\npaths: {}\n") == "openapi"
    assert detect_format(POSTMAN) == "postman"
    assert detect_format(HAR) == "har"
    assert detect_format("<definitions/>") is None
    assert detect_format("   ") is None


def test_parse_definition_rejects_unknown_empty_and_oversized() -> None:
    with pytest.raises(DefinitionError, match="could not tell"):
        parse_definition("auto", "just some text")
    with pytest.raises(DefinitionError, match="no endpoints"):
        parse_definition("openapi", json.dumps({"openapi": "3.0.0", "paths": {}}), API)
    # A format name we do not implement. gRPC is the honest example: it is
    # explicitly out of scope because the engine does not speak HTTP/2 framing.
    with pytest.raises(DefinitionError, match="unsupported"):
        parse_definition("grpc", "<x/>")
    # And a supported format given a document with nothing in it is a different,
    # more specific error — not "unsupported".
    with pytest.raises(DefinitionError, match="no endpoints"):
        parse_definition("wsdl", "<definitions/>")
    with pytest.raises(DefinitionError, match="larger than"):
        parse_definition("openapi", "x" * (10 * 1024 * 1024 + 1))


def test_parse_definition_uses_the_seed_url_as_base() -> None:
    result = parse_definition("auto", OPENAPI, API)
    assert all(i.url.startswith(API) for i in result.inputs)
    assert {i.location for i in result.inputs} >= {
        InputLocation.PATH, InputLocation.QUERY, InputLocation.JSON_POINTER,
    }


# ------------------------------------------------------------ state / worker
def test_api_definition_roundtrips_encrypted_to_a_worker(tmp_path) -> None:  # type: ignore[no-untyped-def]
    db = f"sqlite:///{tmp_path}/d.db"
    api_state = AppState(audit_path=None, db_url=db)
    record = api_state.create_scan(
        API, api_definition={"format": "auto", "content": OPENAPI, "filename": "orders.json"},
    )
    assert record.imported_inputs and record.api_summary["format"] == "openapi"
    assert record.api_summary["filename"] == "orders.json"
    # The summary is plain; the document itself is not.
    assert api_state.repo.get_scan(record.id)["api_definition"]["endpoints"] >= 1
    assert "Orders" not in str(api_state.repo.get_scan(record.id))

    worker = AppState(audit_path=None, db_url=db)
    loaded = worker.load_scan_for_run(record.id)
    assert loaded is not None and loaded.definition_error is None
    assert {i.key for i in loaded.imported_inputs} == {i.key for i in record.imported_inputs}

    worker.delete_scan(record.id)
    assert worker.repo.get_scan_api_definition(record.id) is None


def test_unusable_definition_is_refused_before_anything_is_stored() -> None:
    st = AppState(audit_path=None)
    with pytest.raises(DefinitionError):
        st.create_scan(API, api_definition={"content": "not a spec"})
    assert st.repo.list_scans() == []


async def test_missing_stored_definition_fails_the_scan_instead_of_crawling(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from sqlalchemy import delete

    from storage.models import ScanApiDefinitionRow

    db = f"sqlite:///{tmp_path}/m.db"
    st = AppState(audit_path=None, db_url=db)
    record = st.create_scan(API, api_definition={"content": OPENAPI})
    with st.repo._db.Session() as s, s.begin():  # a rotated key reads as "gone"
        s.execute(delete(ScanApiDefinitionRow))
    worker = AppState(audit_path=None, db_url=db)
    await worker.run_scan_by_id(record.id)
    row = worker.repo.get_scan(record.id)
    assert row["status"] == "failed" and row["error"].startswith("api_definition:")


def test_secondary_identity_survives_the_queue(tmp_path) -> None:  # type: ignore[no-untyped-def]
    db = f"sqlite:///{tmp_path}/s.db"
    st = AppState(audit_path=None, db_url=db)
    login = FormLoginConfig(login_url="https://app.example.com/login", username_field="u",
                            password_field="p", username="a", password="pa")
    second = FormLoginConfig(login_url="https://app.example.com/login", username_field="u",
                             password_field="p", username="b", password="pb")
    record = st.create_scan("https://app.example.com/", login=login, secondary_login=second)
    loaded = AppState(audit_path=None, db_url=db).load_scan_for_run(record.id)
    assert loaded.secondary_login == second and loaded.login == login


# ------------------------------------------------------------------ API
@pytest.fixture
def client(monkeypatch):  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)
    launched: list[str] = []
    monkeypatch.setattr(apimain.state, "launch", lambda rec: launched.append(rec.id))
    c = TestClient(apimain.app)
    c.launched = launched  # type: ignore[attr-defined]
    return c


def _target(client, **extra):  # type: ignore[no-untyped-def]
    body = {
        "name": "orders-api", "seed_url": API, "authorized_by": "sec@example.com",
        "confirm": True, "profile": "light",
        "auth_headers": {"Authorization": "Bearer t0ken"},
        "api_definition": {"content": OPENAPI, "filename": "orders.json"},
        **extra,
    }
    r = client.post("/targets", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def test_quickscan_accepts_an_api_definition(client) -> None:  # type: ignore[no-untyped-def]
    r = client.post("/quickscan", json={
        "target_url": API, "authorized_by": "t", "confirm": True,
        "api_definition": {"content": POSTMAN, "format": "postman"},
    })
    assert r.status_code == 201, r.text
    assert r.json()["api_definition"]["format"] == "postman"
    assert client.launched == [r.json()["id"]]


def test_quickscan_with_a_bad_definition_is_a_422(client) -> None:  # type: ignore[no-untyped-def]
    r = client.post("/quickscan", json={
        "target_url": API, "authorized_by": "t", "confirm": True,
        "api_definition": {"content": "{\"hello\": 1}"},
    })
    assert r.status_code == 422 and "api_definition" in r.json()["detail"]
    assert apimain.state.repo.list_scans() == []


def test_quickscan_oauth_authorizes_only_the_token_endpoint(client) -> None:  # type: ignore[no-untyped-def]
    r = client.post("/quickscan", json={
        "target_url": API, "authorized_by": "t", "confirm": True,
        "oauth": {"token_url": "https://idp.example.org/oauth2/token", "client_id": "svc",
                  "client_secret": "shh"},
    })
    assert r.status_code == 201, r.text
    scope = apimain.state.scope
    assert scope.is_authorized("idp.example.org")
    assert scope.evaluate("https://idp.example.org/oauth2/token").allowed
    assert not scope.evaluate("https://idp.example.org/admin").allowed
    loaded = apimain.state.load_scan_for_run(r.json()["id"])
    assert loaded.oauth is not None and loaded.oauth.client_secret == "shh"


def test_target_crud_never_returns_secrets(client) -> None:  # type: ignore[no-untyped-def]
    t = _target(client, login={"login_url": f"{API}/login", "username": "alice",
                               "password": "hunter2"})
    assert t["kind"] == "api" and t["api_definition"]["format"] == "openapi"
    assert t["auth_kinds"] == ["auth_headers", "login"]
    assert t["auth_header_names"] == ["Authorization"] and t["login"]["username"] == "alice"
    body = json.dumps(client.get("/targets").json())
    assert "hunter2" not in body and "t0ken" not in body and "Orders" not in body
    assert client.get("/targets/orders-api").json()["id"] == t["id"]  # by name

    r = client.patch(f"/targets/{t['id']}", json={"name": "orders", "login": None,
                                                  "max_pages": 120})
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "orders" and r.json()["auth_kinds"] == ["auth_headers"]
    assert r.json()["max_pages"] == 120

    assert client.post("/targets", json={
        "name": "orders", "seed_url": API, "authorized_by": "x", "confirm": True,
    }).status_code == 409
    assert client.delete(f"/targets/{t['id']}").status_code == 204
    assert client.get(f"/targets/{t['id']}").status_code == 404


def test_target_requires_attestation(client) -> None:  # type: ignore[no-untyped-def]
    r = client.post("/targets", json={
        "name": "x", "seed_url": API, "authorized_by": "x", "confirm": False,
    })
    assert r.status_code == 400
    assert apimain.state.repo.list_targets() == []


def test_scan_from_target_carries_credentials_and_definition(client) -> None:  # type: ignore[no-untyped-def]
    t = _target(client)
    r = client.post("/targets/orders-api/scan")
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["saved_target_id"] == t["id"] and scan["profile"] == "light"
    assert scan["api_definition"]["format"] == "openapi"
    loaded = apimain.state.load_scan_for_run(scan["id"])
    assert loaded.auth_headers == {"Authorization": "Bearer t0ken"}
    assert loaded.imported_inputs

    # A CI job overrides the definition (the spec from the commit under test) and
    # the profile for one scan; the target itself is unchanged.
    r = client.post(f"/targets/{t['id']}/scan", json={
        "profile": "deep", "api_definition": {"content": POSTMAN},
    })
    assert r.status_code == 201, r.text
    assert r.json()["profile"] == "deep" and r.json()["api_definition"]["format"] == "postman"
    assert client.get(f"/targets/{t['id']}").json()["api_definition"]["format"] == "openapi"
    history = client.get(f"/targets/{t['id']}/scans").json()
    assert [s["id"] for s in history][0] == r.json()["id"] and len(history) == 2
    assert client.get(f"/targets/{t['id']}").json()["last_scan"]["id"] == r.json()["id"]


def test_target_scan_refused_once_authorization_is_revoked(client) -> None:  # type: ignore[no-untyped-def]
    t = _target(client)
    apimain.state.scope._authorizations.clear()  # type: ignore[attr-defined]
    r = client.post(f"/targets/{t['id']}/scan")
    assert r.status_code == 403


def test_api_definition_upload_and_removal(client) -> None:  # type: ignore[no-untyped-def]
    t = _target(client, api_definition=None)
    assert t["kind"] == "web" and t["api_definition"] is None
    r = client.put(f"/targets/{t['id']}/api-definition", json={"content": HAR})
    assert r.status_code == 200 and r.json()["api_definition"]["format"] == "har"
    assert client.put(f"/targets/{t['id']}/api-definition",
                      json={"content": "nope"}).status_code == 422
    r = client.delete(f"/targets/{t['id']}/api-definition")
    assert r.json()["kind"] == "web"


def test_rerun_keeps_the_api_definition(client) -> None:  # type: ignore[no-untyped-def]
    t = _target(client)
    first = client.post(f"/targets/{t['id']}/scan").json()
    r = client.post(f"/scans/{first['id']}/rerun")
    assert r.status_code == 201, r.text
    assert r.json()["api_definition"]["format"] == "openapi"
    assert r.json()["saved_target_id"] == t["id"]


def test_target_schedule_fires_a_fully_configured_scan(client) -> None:  # type: ignore[no-untyped-def]
    t = _target(client)
    r = client.post("/schedules", json={"target_id": "orders-api", "cron": "0 3 * * *"})
    assert r.status_code == 201, r.text
    assert r.json()["target_id"] == t["id"]
    assert client.get(f"/targets/{t['id']}").json()["schedule_ids"] == [r.json()["id"]]

    st = apimain.state
    fired = st.run_due_schedules(
        now=datetime.now(UTC) + timedelta(days=2), dispatch=lambda rec: None
    )
    assert len(fired) == 1
    loaded = st.load_scan_for_run(fired[0])
    assert loaded.saved_target_id == t["id"] and loaded.imported_inputs
    assert loaded.auth_headers == {"Authorization": "Bearer t0ken"}

    # Deleting the target takes its schedules with it.
    client.delete(f"/targets/{t['id']}")
    assert client.get("/schedules").json() == []


def test_schedule_of_a_vanished_target_disables_itself() -> None:
    st = AppState(audit_path=None)
    sched = st.add_schedule(API, ScheduleSpec(cron="0 3 * * *"), target_id="gone")
    fired = st.run_due_schedules(
        now=datetime.now(UTC) + timedelta(days=2), dispatch=lambda rec: None
    )
    assert fired == [] and st.repo.get_schedule(sched.id)["enabled"] is False


def test_url_schedule_still_needs_url_and_attestation(client) -> None:  # type: ignore[no-untyped-def]
    assert client.post("/schedules", json={"cron": "0 3 * * *"}).status_code == 422
    r = client.post("/schedules", json={"target_url": API, "cron": "0 3 * * *"})
    assert r.status_code == 400


# ---------------------------------------------------- what counts as the latest scan
def test_an_unlinked_scan_of_the_same_origin_is_the_targets_latest(client) -> None:  # type: ignore[no-untyped-def]
    """A quick scan or "Edit & re-run" of a target's site carries no target id. The
    dashboard read such a target as stale — its linked history was older — while
    the day-old scan sat in the list underneath. The newer scan wins, and its
    failure reason rides along so the pill can say why."""
    t = _target(client)
    linked = client.post("/targets/orders-api/scan").json()
    assert client.get(f"/targets/{t['id']}").json()["last_scan"]["id"] == linked["id"]

    quick = client.post("/quickscan", json={
        "target_url": API, "authorized_by": "t", "confirm": True,
    }).json()
    assert quick["saved_target_id"] is None
    apimain.state.repo.update_scan(
        quick["id"], status="failed", error="ConnectError: connection refused",
        result={"stop_reason": None},
    )
    last = client.get(f"/targets/{t['id']}").json()["last_scan"]
    assert last["id"] == quick["id"] and last["status"] == "failed"
    assert last["error"] == "ConnectError: connection refused"

    # A scan of another port on the same host is a different service, not this one.
    other = client.post("/quickscan", json={
        "target_url": "https://api.example.com:8443/", "authorized_by": "t", "confirm": True,
    })
    assert other.status_code == 201, other.text
    assert client.get(f"/targets/{t['id']}").json()["last_scan"]["id"] == quick["id"]


# ------------------------------------------------------- credentials across re-runs
def test_rerun_keeps_every_kind_of_credential(client) -> None:  # type: ignore[no-untyped-def]
    """Re-run copied the form login, headers and OAuth client but not the dynamic
    token, query or cookie credentials, so a re-run of such a scan ran logged out."""
    r = client.post("/quickscan", json={
        "target_url": API, "authorized_by": "t", "confirm": True,
        "auth_query": {"api_key": "k"},
        "auth_cookies": {"sid": "c"},
        "dynamic_token": {
            "token_url": "https://api.example.com/auth/login", "method": "POST",
            "body": "username=scanner&password=pw", "extract_kind": "json",
            "extract_expr": "access_token", "apply_location": "header",
            "apply_name": "Authorization", "apply_prefix": "Bearer ", "refresh_every_s": 600,
        },
    })
    assert r.status_code == 201, r.text
    rerun = client.post(f"/scans/{r.json()['id']}/rerun")
    assert rerun.status_code == 201, rerun.text
    loaded = apimain.state.load_scan_for_run(rerun.json()["id"])
    assert loaded.auth_query == {"api_key": "k"} and loaded.auth_cookies == {"sid": "c"}
    assert loaded.dynamic_token is not None
    assert loaded.dynamic_token.token_url == "https://api.example.com/auth/login"


def test_token_service_on_another_port_of_the_target_host_is_authorized(client) -> None:  # type: ignore[no-untyped-def]
    """A SPA at :5173 whose API — and login — live at :8000 on the same host. The
    host rule for the SPA said nothing about :8000, yet its existence made the token
    endpoint look "already scoped", so nothing was added and the scan was refused."""
    r = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "dynamic_token": {
            "token_url": "https://app.example.com:8000/api/auth/login", "method": "POST",
            "body": "username=admin&password=admin123", "extract_kind": "json",
            "extract_expr": "access_token", "apply_location": "header",
            "apply_name": "Authorization", "apply_prefix": "Bearer ", "refresh_every_s": 600,
        },
    })
    assert r.status_code == 201, r.text
    scope = apimain.state.scope
    assert scope.evaluate("https://app.example.com:8000/api/auth/login").allowed
    # Only the login path on that port: configuring a token service never widens
    # what the scanner may touch.
    assert not scope.evaluate("https://app.example.com:8000/api/users").allowed
    assert scope.evaluate("https://app.example.com/anything").allowed
