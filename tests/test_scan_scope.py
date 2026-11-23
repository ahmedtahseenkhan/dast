"""Each scan reaches only its own origins: its seed, the additional origins named for
it, its own login and token endpoints, and what the operator imported. Scope and
authorizations are global, so before this a token from one app's login was sent to
any other authorized app the crawl found a link to."""

from __future__ import annotations

import http.server
import threading

import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from scanner.http_engine import FormLoginConfig
from scanner.http_engine.oauth import OAuth2Config
from scanner.scope import (
    AuditLog,
    OutOfScopeError,
    ScanScope,
    ScopeConfig,
    ScopeManager,
    ScopeRule,
    scan_origins,
)
from scanner.scope.blocked import fixable_by_adding_origin

SEED = "https://app.example.com/"
API = "https://api.example.com"
OTHER = "https://other-customer.example.net"


def _global(*hosts: str) -> ScopeManager:
    scope = ScopeManager(ScopeConfig(rules=tuple(
        ScopeRule(host=h, schemes=frozenset({"http", "https"})) for h in hosts
    )), audit=AuditLog())
    for h in hosts:
        scope.authorize(h, authorized_by="t")
    return scope


# ------------------------------------------------------------------ the gate
def test_only_the_scans_own_origins_pass() -> None:
    base = _global("app.example.com", "api.example.com", "other-customer.example.net")
    scope = ScanScope(base, [SEED, API])
    assert scope.evaluate(SEED + "page").allowed
    assert scope.evaluate(API + "/v1/me").allowed
    refused = scope.evaluate(OTHER + "/")
    assert not refused.allowed and refused.reason == "not_in_this_scan"
    # Globally it is still in scope: only this scan is held back.
    assert base.evaluate(OTHER + "/").allowed


def test_a_refusal_is_audited_and_raised_before_anything_is_sent() -> None:
    base = _global("app.example.com", "other-customer.example.net")
    scope = ScanScope(base, [SEED])
    with pytest.raises(OutOfScopeError):
        scope.guard(OTHER + "/x")
    last = base.audit.find("request.blocked")[-1]
    assert last.detail["reason"] == "not_in_this_scan"


def test_the_global_gates_still_apply_to_a_scans_origins() -> None:
    base = _global("app.example.com")  # api.example.com listed, never scoped
    scope = ScanScope(base, [SEED, API])
    assert not scope.evaluate(API + "/").allowed
    assert scope.evaluate(API + "/").reason == "no_matching_host_rule"


def test_the_app_may_upgrade_itself_to_https_but_not_change_port() -> None:
    base = _global("app.example.com")
    scope = ScanScope(base, ["http://app.example.com/"])
    assert scope.evaluate("https://app.example.com/login").allowed
    assert not scope.evaluate("http://app.example.com:8080/").allowed


def test_a_port_is_its_own_origin() -> None:
    base = ScopeManager(ScopeConfig(rules=(
        ScopeRule(host="10.0.0.5", schemes=frozenset({"http"}), ports=frozenset({3000, 9000})),
    )), audit=AuditLog())
    base.authorize("10.0.0.5", authorized_by="t")
    scope = ScanScope(base, ["http://10.0.0.5:3000/"])
    assert scope.evaluate("http://10.0.0.5:3000/a").allowed
    # Another app someone authorized on the same machine.
    assert not scope.evaluate("http://10.0.0.5:9000/").allowed


def test_a_refused_origin_is_offered_to_the_operator() -> None:
    base = _global("app.example.com", "api.example.com")
    scope = ScanScope(base, [SEED])
    assert fixable_by_adding_origin(scope, API + "/v1/me")


def test_grants_and_scope_changes_reach_the_global_manager() -> None:
    base = _global("app.example.com")
    scope = ScanScope(base, [SEED, API])
    scope.set_config(ScopeConfig(rules=(*base.config.rules, ScopeRule(host="api.example.com"))))
    scope.authorize("api.example.com", authorized_by="t")
    assert base.is_authorized("api.example.com")
    assert scope.config is base.config
    assert scope.evaluate(API + "/").allowed


def test_the_origins_a_scan_may_reach() -> None:
    assert scan_origins(
        "https://App.example.com/start", [API, API + "/"],
        auth_urls=["https://login.example.com/sign-in", None],
        imported_urls=["https://api.example.com/v1/x", "ftp://nope"],
    ) == ["https://app.example.com", API, "https://login.example.com"]


def test_a_record_reaches_its_login_and_token_endpoints() -> None:
    state = AppState(audit_path=None)
    record = state.create_scan(
        SEED,
        additional_origins=[API],
        login=FormLoginConfig(
            login_url="https://sso.example.com/login", username_field="u", password_field="p",
            username="a", password="b", verify_url="https://app.example.com/home"),
        oauth=OAuth2Config(token_url="https://auth.example.com/token", client_id="c",
                           client_secret="s"),
    )
    assert state.scan_origins(record) == [
        "https://app.example.com", API, "https://sso.example.com", "https://auth.example.com",
    ]


async def test_only_a_running_scan_sees_its_own_scope() -> None:
    state = AppState(audit_path=None)
    seen: list[object] = []

    async def body(record) -> None:  # type: ignore[no-untyped-def]
        seen.append(state.scope)

    state._run_scan = body  # type: ignore[method-assign]
    record = state.create_scan(SEED, additional_origins=[API])
    await state.run_scan(record)
    assert isinstance(seen[0], ScanScope)
    assert seen[0].origins >= {"https://app.example.com", API}
    assert not isinstance(state.scope, ScanScope)


# --------------------------------------------------------- a real scan
def _serve(handler):  # type: ignore[no-untyped-def]
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def two_apps():  # type: ignore[no-untyped-def]
    """Two authorized apps on one machine; the first links to the second."""
    hits: list[tuple[str, str | None]] = []

    class Other(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a) -> None:  # type: ignore[no-untyped-def]
            pass

        def do_GET(self) -> None:
            hits.append((self.path, self.headers.get("Authorization")))
            raw = b"<html><body>other customer</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    other = _serve(Other)
    other_origin = f"http://127.0.0.1:{other.server_port}"

    class App(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a) -> None:  # type: ignore[no-untyped-def]
            pass

        def do_GET(self) -> None:
            raw = (
                f'<html><body><a href="{other_origin}/account">partner</a>'
                '<a href="/about">about</a></body></html>'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    app = _serve(App)
    app_origin = f"http://127.0.0.1:{app.server_port}"
    yield app_origin, other_origin, hits
    for server in (app, other):
        server.shutdown()
        server.server_close()


def _state_for(*origins: str) -> AppState:
    state = AppState(audit_path=None)
    ports = frozenset(int(o.rsplit(":", 1)[1]) for o in origins)
    state.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host="127.0.0.1", schemes=frozenset({"http"}), ports=ports),
    )))
    state.authorize("127.0.0.1", authorized_by="t")
    return state


async def test_a_scans_token_never_reaches_another_authorized_app(two_apps) -> None:  # type: ignore[no-untyped-def]
    app, other, hits = two_apps
    state = _state_for(app, other)
    record = state.create_scan(
        app + "/", max_depth=1, max_pages=5, active=False, profile="light",
        auth_headers={"Authorization": "Bearer app-token"}, rate_limit_rps=100,
    )
    await state.run_scan(record)
    assert record.status in {"completed", "stopped"}, record.error
    assert hits == []
    assert record.attestation["scan_origins"] == [app]


async def test_a_named_origin_is_scanned_with_the_token(two_apps) -> None:  # type: ignore[no-untyped-def]
    app, other, hits = two_apps
    state = _state_for(app, other)
    record = state.create_scan(
        app + "/", max_depth=1, max_pages=5, active=False, profile="light",
        auth_headers={"Authorization": "Bearer app-token"}, rate_limit_rps=100,
        additional_origins=[other],
    )
    await state.run_scan(record)
    assert record.status in {"completed", "stopped"}, record.error
    assert ("/account", "Bearer app-token") in hits


# ---------------------------------------------------------------- the API
@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    apimain.state.launch = lambda record: None  # type: ignore[method-assign]
    return TestClient(apimain.app)


def _quick(**over) -> dict:  # type: ignore[no-untyped-def]
    return {"target_url": SEED, "authorized_by": "t", "confirm": True, **over}


def test_a_scan_keeps_its_origins_and_a_rerun_carries_them(client: TestClient) -> None:
    scan = client.post("/quickscan", json=_quick(additional_origins=[API + "/"])).json()
    assert scan["additional_origins"] == [API]
    stored = apimain.state.load_scan_for_run(scan["id"])
    assert stored.additional_origins == [API]
    again = client.post(f"/scans/{scan['id']}/rerun").json()
    assert again["additional_origins"] == [API]


def test_start_scan_takes_only_origins_already_in_scope(client: TestClient) -> None:
    client.post("/quickscan", json=_quick())
    refused = client.post("/scans", json={"seed_url": SEED, "additional_origins": [API]})
    assert refused.status_code == 403 and API in refused.json()["detail"]
    client.post("/quickscan", json=_quick(additional_origins=[API]))
    ok = client.post("/scans", json={"seed_url": SEED, "additional_origins": [API]})
    assert ok.status_code == 201, ok.text
    assert ok.json()["additional_origins"] == [API]


def _target(**over) -> dict:  # type: ignore[no-untyped-def]
    return {"name": "app", "seed_url": SEED, "authorized_by": "t", "confirm": True, **over}


def test_a_saved_targets_scans_reach_its_origins(client: TestClient) -> None:
    target = client.post("/targets", json=_target(additional_origins=[API])).json()
    assert target["additional_origins"] == [API]
    scan = client.post(f"/targets/{target['id']}/scan", json={}).json()
    assert scan["additional_origins"] == [API]


def test_editing_a_target_keeps_or_clears_its_origins(client: TestClient) -> None:
    target = client.post("/targets", json=_target(additional_origins=[API])).json()
    url = f"/targets/{target['id']}"
    # The same list again grants nothing new: no attestation needed.
    same = client.patch(url, json={"notes": "x", "additional_origins": [API]})
    assert same.status_code == 200 and same.json()["additional_origins"] == [API]
    # A new origin does need it.
    new = client.patch(url, json={"additional_origins": [API, "https://cdn.example.com"]})
    assert new.status_code == 400
    cleared = client.patch(url, json={"additional_origins": []})
    assert cleared.status_code == 200 and cleared.json()["additional_origins"] == []


def test_moving_a_target_to_another_port_needs_the_attestation(client: TestClient) -> None:
    target = client.post("/targets", json=_target(seed_url="http://10.1.2.3:3000/")).json()
    url = f"/targets/{target['id']}"
    moved = client.patch(url, json={"seed_url": "http://10.1.2.3:9000/"})
    assert moved.status_code == 400
    attested = client.patch(
        url, json={"seed_url": "http://10.1.2.3:9000/", "authorized_by": "t", "confirm": True})
    assert attested.status_code == 200, attested.text
    assert apimain.state.scope.evaluate("http://10.1.2.3:9000/").allowed


def test_a_schedule_fires_scans_with_its_origins(client: TestClient) -> None:
    sched = client.post("/schedules", json={
        "target_url": SEED, "authorized_by": "t", "confirm": True,
        "interval_seconds": 3600, "additional_origins": [API],
    })
    assert sched.status_code == 201, sched.text
    assert sched.json()["additional_origins"] == [API]
    from datetime import UTC, datetime, timedelta

    fired = apimain.state.run_due_schedules(
        now=datetime.now(UTC) + timedelta(hours=2), dispatch=lambda r: None)
    record = apimain.state.load_scan_for_run(fired[0])
    assert record.additional_origins == [API]


async def test_a_skipped_link_to_another_origin_of_the_site_is_reported(two_apps) -> None:  # type: ignore[no-untyped-def]
    from scanner.scope.blocked import origins_to_offer

    app, other, hits = two_apps
    state = _state_for(app, other)
    record = state.create_scan(app + "/", max_depth=1, max_pages=5, active=False,
                               profile="light", rate_limit_rps=100)
    await state.run_scan(record)
    assert hits == []
    warnings = record.result["coverage_warnings"]
    named = [w for w in warnings if w.startswith(f"The pages link to {other}, which is outside")]
    assert named, warnings
    assert origins_to_offer(record.seed_url, record.error, warnings) == [other]


def test_a_link_to_another_site_is_not_reported() -> None:
    from scanner.scope.blocked import note_linked_origin

    base = _global("app.example.com", "other-customer.example.net")
    found: list[str] = []
    for url in (OTHER + "/x", "https://twitter.com/acme", SEED + "about"):
        note_linked_origin(ScanScope(base, [SEED]), SEED, url, found)
    note_linked_origin(ScanScope(base, [SEED]), SEED, API + "/v1", found)
    assert found == [API]


@respx.mock
async def test_api_operations_declared_on_another_origin_are_named(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """The app publishes its definition on its own origin, declaring the API on
    another subdomain: those operations are left out like any other address, and the
    scan says so with the add-address offer instead of dropping them quietly."""
    import httpx

    from scanner.scope.blocked import origins_to_offer
    from tests.test_discovered_definition import SPEC

    html = {"content-type": "text/html"}
    respx.get("https://app.example.com/openapi.json").mock(
        return_value=httpx.Response(200, json=SPEC))
    respx.get(host="app.example.com").mock(
        return_value=httpx.Response(200, text="<html><body>app</body></html>", headers=html))
    api = respx.get(host="api.example.com").mock(return_value=httpx.Response(404))
    import api.state as apistate
    from tests._fake_engine import FixedFindingsEngine

    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: FixedFindingsEngine([]))
    monkeypatch.setenv("DAST_REVERIFY", "0")
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host="app.example.com"), ScopeRule(host="api.example.com"))))
    state.authorize("app.example.com", authorized_by="t")
    state.authorize("api.example.com", authorized_by="t")
    record = state.create_scan(SEED, max_pages=2)
    await state.run_scan(record)

    assert record.status == "completed", record.error
    assert not api.called
    warnings = state.coverage_warnings(record)
    assert any(w.startswith(f"The app's API definition declares endpoints on {API}, which")
               for w in warnings), warnings
    assert API in origins_to_offer(record.seed_url, record.error, warnings)
