"""An app whose API is on another origin (:3000 + :8000, app. + api.): the operator
names it on New scan, the login and the active tests reach it, and until then the
scanner says exactly which origin it blocked."""

from __future__ import annotations

import http.server
import json
import threading

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.origins import parse_origin
from api.state import AppState, ScanRecord
from scanner.crawler import CrawlConfig
from scanner.http_engine import FormLoginAuthenticator, FormLoginConfig, GuardedHttpEngine
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule
from scanner.scope.blocked import BlockedRequest, explain_login_failure, looks_like_app_api

SEED = "https://app.example.com/"
API = "https://api.example.com"


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    apimain.state.launch = lambda record: None  # type: ignore[method-assign]
    return TestClient(apimain.app)


def _quick(**over) -> dict:  # type: ignore[no-untyped-def]
    return {"target_url": SEED, "authorized_by": "t", "confirm": True, **over}


def _target(**over) -> dict:  # type: ignore[no-untyped-def]
    return {"name": "app", "seed_url": SEED, "authorized_by": "t", "confirm": True, **over}


def _allowed(url: str) -> bool:
    scope = apimain.state.scope
    return scope.evaluate(url).allowed and scope.is_authorized(url.split("/")[2].split(":")[0])


# ------------------------------------------------------------------ the entry
@pytest.mark.parametrize("value,expected", [
    (" HTTP://18.142.229.98:8000/ ", "http://18.142.229.98:8000"),
    ("https://API.Example.com:443", "https://api.example.com"),
    ("http://[2001:db8::1]:8000", "http://[2001:db8::1]:8000"),
])
def test_an_origin_is_kept_in_one_spelling(value: str, expected: str) -> None:
    assert parse_origin(value) == expected


@pytest.mark.parametrize("value", [
    "https://*.example.com", "api.example.com", "ftp://api.example.com", "//api.example.com",
    "https://u:p@api.example.com", "https://api.example.com/v1", "https://api.example.com?x=1",
    "https://api.example.com#x", "https://api.example.com:0", "https://api.example.com:99999",
    "https://api example.com", "http://2852039166", "http://127.1", "http://0xa9fea9fe",
    "https://api.example.com\\@evil.test",
])
def test_anything_but_one_exact_origin_is_refused(value: str) -> None:
    with pytest.raises(ValueError):
        parse_origin(value)


# ----------------------------------------------------------- scope + attestation
def test_without_the_field_only_the_target_is_in_scope(client: TestClient) -> None:
    assert client.post("/quickscan", json=_quick()).status_code == 201
    assert len(apimain.state.scope.config.rules) == 1
    assert not _allowed(API + "/auth/login")


def test_quickscan_scopes_and_authorizes_only_the_named_origin(client: TestClient) -> None:
    body = _quick(additional_origins=[API, API + "/"])
    assert client.post("/quickscan", json=body).status_code == 201
    assert _allowed(API + "/auth/login")
    assert len(apimain.state.scope.config.rules) == 2
    for other in ("http://api.example.com/", API + ":8443/", "https://cdn.example.com/"):
        assert not apimain.state.scope.evaluate(other).allowed
    assert [e.detail["origin"] for e in apimain.state.audit.find("scope.origin_added")] == [API]


def test_the_same_host_on_another_port(client: TestClient) -> None:
    body = _quick(target_url="http://18.142.229.98:3000/",
                  additional_origins=["http://18.142.229.98:8000"])
    assert client.post("/quickscan", json=body).status_code == 201
    assert _allowed("http://18.142.229.98:3000/")
    assert _allowed("http://18.142.229.98:8000/auth/login")
    assert not _allowed("http://18.142.229.98:5432/")


def test_the_scans_exclusions_follow_the_api(client: TestClient) -> None:
    body = _quick(additional_origins=[API], exclude_paths=["^/auth/logout"])
    assert client.post("/quickscan", json=body).status_code == 201
    assert not _allowed(API + "/auth/logout")
    assert _allowed(API + "/auth/login")


def test_no_attestation_records_nothing(client: TestClient) -> None:
    r = client.post("/quickscan", json=_quick(confirm=False, additional_origins=[API]))
    assert r.status_code == 400
    assert not apimain.state.scope.config.rules and not apimain.state.scope.authorizations()


def test_a_metadata_address_is_refused_and_records_nothing(client: TestClient) -> None:
    body = _quick(additional_origins=[API, "http://169.254.169.254"])
    r = client.post("/quickscan", json=body)
    assert r.status_code == 422 and "egress" in r.text
    assert not apimain.state.scope.config.rules and not apimain.state.scope.authorizations()


def test_every_origin_needs_ownership_verification(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_TARGET_VERIFICATION", "1")
    monkeypatch.setattr(apimain, "_host_verified", lambda host: host == "app.example.com")
    r = client.post("/quickscan", json=_quick(additional_origins=[API]))
    assert r.status_code == 422 and "api.example.com has not been verified" in r.text
    assert not apimain.state.scope.config.rules


def test_more_than_ten_is_refused(client: TestClient) -> None:
    many = [f"https://a{i}.example.com" for i in range(11)]
    assert client.post("/quickscan", json=_quick(additional_origins=many)).status_code == 422


def test_a_token_endpoint_rule_does_not_hide_the_rest_of_the_api(client: TestClient) -> None:
    apimain._authorize_token_endpoint(API + "/oauth/token", "t", "test")
    assert not _allowed(API + "/contracts")
    assert client.post("/quickscan", json=_quick(additional_origins=[API])).status_code == 201
    assert _allowed(API + "/contracts") and _allowed(API + "/oauth/token")


def test_a_hand_written_path_limit_is_not_widened(client: TestClient) -> None:
    apimain.state.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host="api.example.com", include_paths=("^/public/",)),
    )))
    r = client.post("/quickscan", json=_quick(additional_origins=[API]))
    assert r.status_code == 422 and "already limited" in r.text
    assert not _allowed(API + "/private")


def test_a_login_url_on_the_api_is_accepted_once_named(client: TestClient) -> None:
    login = {"login_url": API + "/auth/login", "username": "u", "password": "p"}
    r = client.post("/quickscan", json=_quick(login=login))
    assert r.status_code == 403 and API in r.text and "Additional in-scope origins" in r.text
    r = client.post("/quickscan", json=_quick(login=login, additional_origins=[API]))
    assert r.status_code == 201


def test_a_saved_target_takes_origins(client: TestClient) -> None:
    assert client.post("/targets", json=_target(additional_origins=[API])).status_code == 201
    assert _allowed(API + "/x")


def test_editing_a_target_needs_a_fresh_attestation(client: TestClient) -> None:
    tid = client.post("/targets", json=_target()).json()["id"]
    patch = {"additional_origins": [API]}
    assert client.patch(f"/targets/{tid}", json=patch).status_code == 400
    assert not _allowed(API + "/x")
    r = client.patch(f"/targets/{tid}", json={**patch, "authorized_by": "t", "confirm": True})
    assert r.status_code == 200, r.text
    assert _allowed(API + "/x")


def test_moving_a_target_to_another_host_takes_origins_too(client: TestClient) -> None:
    tid = client.post("/targets", json=_target()).json()["id"]
    r = client.patch(f"/targets/{tid}", json={
        "seed_url": "https://new.example.com/", "additional_origins": [API],
        "authorized_by": "t", "confirm": True,
    })
    assert r.status_code == 200, r.text
    assert _allowed(API + "/x") and _allowed("https://new.example.com/")


# ------------------------------------------------------------------- messages
def _blocked(origin: str, **over) -> BlockedRequest:  # type: ignore[no-untyped-def]
    return BlockedRequest(**{"origin": origin, "method": "POST", "resource": "fetch",
                             "app_api": True, "after_submit": True, **over})


def test_the_blocked_login_request_leads_and_beacons_are_left_out() -> None:
    said = explain_login_failure("still showing", [
        _blocked("https://stats.example.net", app_api=False), _blocked(API),
    ], SEED)
    assert said.startswith(f"the login request to {API} was blocked by scope")
    assert "stats.example.net" not in said


def test_nothing_relevant_blocked_leaves_the_message_alone() -> None:
    beacon = _blocked("https://stats.example.net", app_api=False, method="GET")
    assert explain_login_failure("wrong password", [beacon], SEED) == "wrong password"


def test_an_api_the_scanner_cannot_reach_is_not_offered_as_an_origin() -> None:
    said = explain_login_failure("x", [_blocked("http://localhost:8000")], SEED)
    assert "scanner's own machine" in said and "add http://localhost" not in said


def test_what_counts_as_the_apps_api() -> None:
    assert looks_like_app_api(API + "/me", SEED, {})
    assert looks_like_app_api("https://svc.example.org/me", SEED, {"Accept": "application/json"})
    assert not looks_like_app_api("https://stats.example.net/c", SEED, {"accept": "*/*"})
    assert not looks_like_app_api("https://b.github.io/x", "https://a.github.io/", {})


def test_a_blocked_api_is_a_coverage_warning() -> None:
    record = ScanRecord(id="s", seed_url=SEED, target="app.example.com", max_depth=1, max_pages=5)
    state = AppState(audit_path=None)
    assert not any("blocked by scope" in w for w in state.coverage_warnings(record))
    record.blocked_api_origins = [API]
    assert any(API in w and "not tested" in w for w in state.coverage_warnings(record))


# --------------------------------------------------------------- HTTP form login
def _form(action: str) -> str:
    return (f'<form method="post" action="{action}"><input name="user">'
            '<input type="password" name="password"><button>Go</button></form>')


async def _form_login(*in_scope: ScopeRule):  # type: ignore[no-untyped-def]
    scope = ScopeManager(ScopeConfig(rules=in_scope), audit=AuditLog())
    for rule in in_scope:
        scope.authorize(rule.host, authorized_by="t")
    async with GuardedHttpEngine(scope) as engine:
        return await FormLoginAuthenticator(FormLoginConfig(
            login_url=SEED + "login", username="u", password="p",
            username_field="user", password_field="password",
        )).authenticate(engine)


@respx.mock
async def test_a_form_posting_to_another_port_names_it() -> None:
    respx.get(SEED + "login").mock(return_value=httpx.Response(
        200, text=_form("https://app.example.com:8443/session")))
    result = await _form_login(ScopeRule(host="app.example.com"))
    assert not result.success
    assert "https://app.example.com:8443 was blocked by scope" in result.detail


@respx.mock
async def test_a_form_posting_to_a_subdomain_works_once_it_is_in_scope() -> None:
    page = httpx.Response(200, text=_form(API + "/session"))
    respx.get(SEED + "login").mock(return_value=page)
    respx.post(SEED + "login").mock(return_value=page)
    posted = respx.post(API + "/session").mock(return_value=httpx.Response(
        200, text="<html>Welcome</html>", headers={"set-cookie": "sid=1; Path=/"}))

    blocked = await _form_login(ScopeRule(host="app.example.com"))
    assert not blocked.success and f"{API}, which is blocked by scope" in blocked.detail
    assert not posted.called

    allowed = await _form_login(ScopeRule(host="app.example.com"),
                                ScopeRule(host="api.example.com"))
    assert allowed.success and posted.called


async def test_a_login_url_outside_scope_is_still_a_hard_stop() -> None:
    from scanner.scope import OutOfScopeError

    scope = ScopeManager(ScopeConfig(rules=(ScopeRule(host="app.example.com"),)), audit=AuditLog())
    scope.authorize("app.example.com", authorized_by="t")
    async with GuardedHttpEngine(scope) as engine:
        with pytest.raises(OutOfScopeError):
            await FormLoginAuthenticator(FormLoginConfig(
                login_url="https://elsewhere.example.net/login", username="u", password="p",
                username_field="user", password_field="password",
            )).authenticate(engine)


# ------------------------------------------------------ a real two-origin app
PAGE = """<!doctype html><html><head>
<link rel="stylesheet" href="http://fonts.invalid/css"></head>
<body><div id="root"></div><script>
const API = '%s';
const root = document.getElementById('root');
async function app() {
  const h = {Authorization: 'Bearer ' + localStorage.getItem('token')};
  root.innerHTML = '<h1>Contracts</h1>';
  for (const p of ['/me', '/contracts/4711', '/search?term=lease']) {
    try { await (await fetch(API + p, {headers: h})).json(); } catch (e) {}
  }
}
function login() {
  root.innerHTML = `<form><label>Email</label><input type="email">
    <label>Password</label><input type="password"><div role="alert"></div>
    <button>Sign in</button></form>`;
  root.querySelector('form').onsubmit = async (e) => {
    e.preventDefault();
    const [email, password] = [...root.querySelectorAll('input')].map((i) => i.value);
    try {
      const r = await fetch(API + '/auth/login', {method: 'POST',
        headers: {'Content-Type': 'application/json'}, body: JSON.stringify({email, password})});
      if (!r.ok) { root.querySelector('[role=alert]').textContent = 'Invalid credentials'; return; }
      localStorage.setItem('token', (await r.json()).access_token);
      app();
    } catch (err) { root.querySelector('[role=alert]').textContent = "Couldn't sign in."; }
  };
}
localStorage.getItem('token') ? app() : login();
</script></body></html>"""


def _serve(handler):  # type: ignore[no-untyped-def]
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def split_app():  # type: ignore[no-untyped-def]
    pytest.importorskip("playwright")
    seen: list[tuple[str, str, bool, str]] = []

    class Api(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a) -> None:  # type: ignore[no-untyped-def]
            pass

        def _send(self, status: int, body: dict | None = None) -> None:
            raw = json.dumps(body or {}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", pages)
            self.send_header("Access-Control-Allow-Headers", "authorization, content-type")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:
            self._send(200)

        def do_GET(self) -> None:
            signed_in = self.headers.get("Authorization") == "Bearer t0k"
            seen.append(("GET", self.path, signed_in, self.headers.get("User-Agent", "")))
            self._send(200 if signed_in else 401, {"ok": signed_in})

        def do_POST(self) -> None:
            data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append(("POST", self.path, False, self.headers.get("User-Agent", "")))
            good = self.path == "/auth/login" and b'"pw"' in data
            self._send(200 if good else 401, {"access_token": "t0k"} if good else {})

    api = _serve(Api)
    api_origin = f"http://127.0.0.1:{api.server_port}"

    class Pages(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a) -> None:  # type: ignore[no-untyped-def]
            pass

        def do_GET(self) -> None:
            found = self.path.split("?")[0] in {"/", "/login"}
            raw = (PAGE % api_origin).encode() if found else b"not found"
            self.send_response(200 if found else 404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    web = _serve(Pages)
    pages = f"http://127.0.0.1:{web.server_port}"
    yield pages, api_origin, seen
    for server in (web, api):
        server.shutdown()
        server.server_close()


def _scope(*origins: str) -> ScopeManager:
    ports = frozenset(int(o.rsplit(":", 1)[1]) for o in origins)
    scope = ScopeManager(ScopeConfig(rules=(
        ScopeRule(host="127.0.0.1", schemes=frozenset({"http"}), ports=ports),
    )), audit=AuditLog())
    scope.authorize("127.0.0.1", authorized_by="t")
    return scope


async def _browser_login(scope: ScopeManager, pages: str, password: str = "pw"):  # type: ignore[no-untyped-def]
    from scanner.crawler.browser_login import browser_login

    return await browser_login(
        scope, login_url=pages + "/login", username="a@b.test", password=password)


async def test_browser_login_names_the_blocked_api_with_its_port(split_app) -> None:  # type: ignore[no-untyped-def]
    pages, api, seen = split_app
    ok, detail, _ = await _browser_login(_scope(pages), pages)
    assert not ok and not seen
    assert detail.startswith(f"the login request to {api} was blocked by scope")
    assert "Additional in-scope origins" in detail and "Couldn't sign in." in detail
    assert "fonts.invalid" not in detail


async def test_browser_login_works_once_the_api_is_in_scope(split_app) -> None:  # type: ignore[no-untyped-def]
    pages, api, _ = split_app
    ok, detail, session = await _browser_login(_scope(pages, api), pages)
    assert ok, detail
    assert session.local_storage[pages]["token"] == "t0k"


async def test_a_wrong_password_is_not_blamed_on_scope(split_app) -> None:  # type: ignore[no-untyped-def]
    pages, api, _ = split_app
    ok, detail, _ = await _browser_login(_scope(pages, api), pages, "wrong")
    assert not ok and "Invalid credentials" in detail and "blocked" not in detail


async def test_the_crawl_reports_a_blocked_api_then_tests_it_once_allowed(split_app) -> None:  # type: ignore[no-untyped-def]
    from scanner.crawler import DynamicCrawler

    pages, api, _ = split_app
    for in_scope, blocked in (((pages,), [api]), ((pages, api), [])):
        crawl = await DynamicCrawler(
            _scope(*in_scope), CrawlConfig(max_depth=0, max_pages=1),
            local_storage={"token": "t0k"},
        ).crawl(pages + "/")
        assert crawl.blocked_api_origins == blocked
        if blocked:
            assert not crawl.api_endpoints
    assert {api + "/me", api + "/contracts/4711"} <= set(crawl.api_endpoints)
    assert any(i.url.startswith(api) and i.name == "term" for i in crawl.inputs)


async def test_a_full_scan_signs_in_and_probes_the_api(split_app) -> None:  # type: ignore[no-untyped-def]
    pages, api, seen = split_app
    state = AppState(audit_path=None)
    ports = frozenset(int(o.rsplit(":", 1)[1]) for o in (pages, api))
    state.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host="127.0.0.1", schemes=frozenset({"http"}), ports=ports),
    )))
    state.authorize("127.0.0.1", authorized_by="t")
    record = state.create_scan(
        pages + "/", max_depth=1, max_pages=3, active=True, dynamic=True, rate_limit_rps=100,
        additional_origins=[api],
        login=FormLoginConfig(
            login_url=pages + "/login", username="a@b.test", password="pw",
            username_field="username", password_field="password", browser=True),
    )
    await state.run_scan(record)

    assert record.status in {"completed", "stopped"}, record.error
    assert record.result["authenticated"] is True
    probes = [p for method, p, signed_in, agent in seen if signed_in and "Chrome" not in agent]
    assert any(p.startswith("/me") for p in probes), "the parameterless endpoint was not tested"
    assert any(p.startswith("/search") and "term=lease" not in p for p in probes), probes[:20]


# ------------------------------------------------- "Add this address & re-run"
IP_SEED = "http://18.142.229.98:3000/"
IP_API = "http://18.142.229.98:8000"


def _offered(seed: str, error: str = "", warnings: list[str] | None = None) -> list[str]:
    from api.schemas import ScanOut

    return ScanOut(id="s", target="t", seed_url=seed, status="failed", error=error,
                   result={"coverage_warnings": warnings or []}).model_dump()["addable_origins"]


@pytest.mark.parametrize("how", [
    {},  # the login request itself
    {"resource": "document", "method": "GET"},  # where signing in went on to
    {"after_submit": False, "method": "GET"},  # the API calls that may be why
])
def test_each_login_message_offers_its_origin(how: dict) -> None:
    said = explain_login_failure("still showing", [_blocked(IP_API, **how)], IP_SEED)
    assert _offered(IP_SEED, f"authentication_failed: {said}") == [IP_API]


async def test_the_form_login_message_offers_its_origin() -> None:
    with respx.mock:
        respx.get(SEED + "login").mock(return_value=httpx.Response(
            200, text=_form("https://app.example.com:8443/session")))
        result = await _form_login(ScopeRule(host="app.example.com"))
    assert _offered(SEED, f"authentication_failed: {result.detail}") == [
        "https://app.example.com:8443"]


@pytest.mark.parametrize("attr", ["blocked_api_origins", "blocked_redirect_origins"])
def test_each_coverage_warning_offers_its_origin(attr: str) -> None:
    record = ScanRecord(id="s", seed_url=SEED, target="app.example.com", max_depth=1, max_pages=5)
    setattr(record, attr, [API])
    assert _offered(SEED, warnings=AppState(audit_path=None).coverage_warnings(record)) == [API]


def test_text_from_the_target_cannot_choose_the_offered_address() -> None:
    planted = "https://admin.example.com"
    alert = (f"the login page is still showing after signing in: “the login request to {planted} "
             "was blocked by scope, so the password was probably never checked”")
    assert _offered(SEED, f"authentication_failed: {alert}") == []
    assert _offered(SEED, warnings=[f"Notes: The target redirected to {planted}, which is outside "
                                    "the scan's scope"]) == []
    said = explain_login_failure(alert, [_blocked(API)], SEED)
    assert _offered(SEED, f"authentication_failed: {said}") == [API]


def test_another_site_is_named_but_never_offered() -> None:
    other = "https://api.payments.example.net"
    said = explain_login_failure("x", [_blocked(other), _blocked(API)], SEED)
    assert other in said and _offered(SEED, f"authentication_failed: {said}") == [API]


def test_the_scanners_own_machine_is_never_offered() -> None:
    said = explain_login_failure("x", [_blocked("http://localhost:8000")], SEED)
    assert _offered(SEED, f"authentication_failed: {said}") == []


def test_an_ordinary_failure_offers_nothing() -> None:
    assert _offered(SEED, "authentication_failed: the login page is still showing") == []
