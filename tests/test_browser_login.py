"""Logging in through a real browser, and reusing a session a person recorded.

The site under test is shaped like the apps that defeated every other login mode:
the form is drawn by JavaScript with no ``name`` attributes and labels that are not
linked to their inputs, an "Organization" field sits beside e-mail and password, a
"Sign in with SSO" button sits beside the real one, and the session is an HttpOnly
cookie plus a "signed in" marker in localStorage that the page checks for itself.
The login page stays at ``/`` and does not redirect a signed-in visitor, so a crawl
that starts there sees the form again. Against that, a token or a posted form gets
one page; a browser login gets the app.
"""

from __future__ import annotations

import http.server
import json
import threading

import pytest

pytest.importorskip("playwright")

from api.state import AppState  # noqa: E402
from scanner.crawler.browser_login import (  # noqa: E402
    BrowserSession,
    browser_login,
    replayable_headers,
    session_from_text,
)
from scanner.http_engine import (  # noqa: E402
    FormLoginAuthenticator,
    FormLoginConfig,
    GuardedHttpEngine,
    SessionKeeper,
    jar_domain,
)
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule  # noqa: E402
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult  # noqa: E402

ORG, EMAIL, PASSWORD = "acme", "admin@acme.test", "S3cret!"

LOGIN_PAGE = """<!doctype html><html><body><div id="root"></div><script>
const root = document.getElementById('root');
root.innerHTML = `<form class="card">
  <label class="label">Organization</label><input class="input" placeholder="org-slug" />
  <label class="label">Email</label><input class="input" type="email" />
  <label class="label">Password</label><input class="input" type="password" />
  <div id="err"></div>
  <button class="btn">Sign in</button>
  <button type="button" class="btn" id="sso">Sign in with SSO</button>
</form>`;
// React-style controlled inputs: the value lives in script state, set by input events.
const st = { org: '', email: '', password: '' };
const [org, email, pass] = root.querySelectorAll('input');
org.addEventListener('input', (e) => { st.org = e.target.value; });
email.addEventListener('input', (e) => { st.email = e.target.value; });
pass.addEventListener('input', (e) => { st.password = e.target.value; });
document.getElementById('sso').onclick = () => { location.href = '/sso-was-pressed'; };
root.querySelector('form').onsubmit = async (e) => {
  e.preventDefault();
  const r = await fetch('/api/login', { method: 'POST', credentials: 'include',
    headers: { 'content-type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
    body: JSON.stringify(st) });
  const body = await r.json();
  if (!r.ok) {
    document.getElementById('err').innerHTML = '<div class="error">' + body.detail + '</div>';
    return;
  }
  if (body.mfa) {
    root.innerHTML = '<form><label>Authentication code</label>'
      + '<input placeholder="123456" /><button>Verify</button></form>';
    return;
  }
  localStorage.setItem('app_session', JSON.stringify({ sid: 'abc', exp: 4102444800 }));
  location.href = '/dashboard';
};
</script></body></html>"""

TWO_STEP_PAGE = """<!doctype html><html><body><div id="root"></div><script>
const root = document.getElementById('root');
let email = '';
root.innerHTML = '<form><label>Email address</label>'
  + '<input type="email" autocomplete="username" /><button type="submit">Next</button></form>';
root.querySelector('form').onsubmit = (e) => {
  e.preventDefault();
  email = root.querySelector('input').value;
  root.innerHTML = '<form><label>Password</label><input type="password" />'
    + '<button type="submit">Sign in</button></form>';
  root.querySelector('form').onsubmit = async (e2) => {
    e2.preventDefault();
    const r = await fetch('/api/login', { method: 'POST', credentials: 'include',
      headers: { 'content-type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
      body: JSON.stringify({ org: 'acme', email, password: root.querySelector('input').value }) });
    if (r.ok) { localStorage.setItem('app_session', '{}'); location.href = '/dashboard'; }
  };
};
</script></body></html>"""

# Every app page is the same shell: it renders the app only when the page believes it
# is signed in (the localStorage marker) AND the API accepts the cookie.
APP_PAGE = """<!doctype html><html><body><div id="app"></div><script>
const app = document.getElementById('app');
const out = () => { app.innerHTML = '<a href="/">Sign in</a>'; };
if (!localStorage.getItem('app_session')) out();
else fetch('/api/me', { credentials: 'include', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
  .then((r) => r.ok ? r.json() : Promise.reject(r.status))
  .then((me) => { app.innerHTML = '<h1>Hello ' + me.name + '</h1>'
    + '<a href="/reports?range=30d">Reports</a> <a href="/users?tab=admins">Users</a>'; })
  .catch(out);
</script></body></html>"""


@pytest.fixture
def site():  # type: ignore[no-untyped-def]
    seen: list[tuple[str, str, dict[str, str]]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def _send(self, status: int, body: str, ctype: str, extra: dict | None = None) -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("content-type", ctype)
            self.send_header("content-length", str(len(data)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _json(self, status: int, body: dict, extra: dict | None = None) -> None:
            self._send(status, json.dumps(body), "application/json", extra)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?")[0]
            seen.append(("GET", self.path, {k.lower(): v for k, v in self.headers.items()}))
            if path in {"/", "/login"}:
                self._send(200, LOGIN_PAGE, "text/html")
            elif path == "/two-step":
                self._send(200, TWO_STEP_PAGE, "text/html")
            elif path == "/api/me":
                cookie = self.headers.get("cookie", "")
                if "sess=GOOD" in cookie and self.headers.get("x-requested-with"):
                    self._json(200, {"name": "Admin"})
                else:
                    self._json(401, {"detail": "not signed in"})
            elif path == "/sso-was-pressed":
                self._send(200, "<h1>wrong button</h1>", "text/html")
            else:
                self._send(200, APP_PAGE, "text/html")

        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
            seen.append(("POST", self.path, {k.lower(): v for k, v in self.headers.items()}))
            if not body.get("org"):
                self._json(400, {"detail": "Organization is required"})
            elif body.get("password") != PASSWORD or body.get("org") != ORG:
                self._json(401, {"detail": "Invalid credentials"})
            elif body.get("email") == "mfa@acme.test":
                self._json(200, {"mfa": True})
            elif body.get("email") == EMAIL:
                self._json(200, {"ok": True}, {
                    "set-cookie": "sess=GOOD; HttpOnly; SameSite=Strict; Path=/",
                })
            else:
                self._json(401, {"detail": "Invalid credentials"})

        def log_message(self, *args) -> None:  # noqa: ANN002
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://localhost:{port}", port, seen
    finally:
        httpd.shutdown()


def _scope(port: int) -> ScopeManager:
    rule = ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({port}))
    mgr = ScopeManager(ScopeConfig(rules=(rule,)), audit=AuditLog())
    mgr.authorize("localhost", authorized_by="tester@corp")
    return mgr


def _login(base: str, **over: object) -> FormLoginConfig:
    cfg: dict = dict(
        login_url=base + "/", username_field="username", password_field="password",
        username=EMAIL, password=PASSWORD, extra_fields={"Organization": ORG}, browser=True,
    )
    cfg.update(over)
    return FormLoginConfig(**cfg)  # type: ignore[arg-type]


# ------------------------------------------------------------- logging in


async def test_browser_login_fills_a_javascript_form_and_keeps_the_whole_session(site) -> None:  # type: ignore[no-untyped-def]
    base, port, seen = site
    ok, detail, session = await browser_login(
        _scope(port), login_url=base + "/", username=EMAIL, password=PASSWORD,
        extra_fields={"Organization": ORG},
    )
    assert ok, detail
    assert session is not None
    # The HttpOnly cookie no script could read, and the marker the page checks.
    assert any(c["name"] == "sess" and c["value"] == "GOOD" for c in session.cookies)
    assert "app_session" in session.local_storage[base]
    # Where the app landed, so the crawl can start inside it.
    assert session.landing_url == base + "/dashboard"
    # The header the app's API demands, seen on its own calls.
    assert session.headers.get("x-requested-with") == "XMLHttpRequest"
    # The real button, not "Sign in with SSO" beside it.
    assert not any(path == "/sso-was-pressed" for _, path, _ in seen)


async def test_wrong_password_says_what_the_page_said(site) -> None:  # type: ignore[no-untyped-def]
    base, port, _ = site
    ok, detail, session = await browser_login(
        _scope(port), login_url=base + "/", username=EMAIL, password="nope",
        extra_fields={"Organization": ORG},
    )
    assert not ok and session is None
    assert "Invalid credentials" in detail


async def test_a_required_field_left_out_is_reported_from_the_page(site) -> None:  # type: ignore[no-untyped-def]
    base, port, _ = site
    ok, detail, _ = await browser_login(
        _scope(port), login_url=base + "/", username=EMAIL, password=PASSWORD,
    )
    assert not ok and "Organization is required" in detail


async def test_a_named_field_the_page_does_not_have_is_refused_before_signing_in(site) -> None:  # type: ignore[no-untyped-def]
    base, port, seen = site
    ok, detail, _ = await browser_login(
        _scope(port), login_url=base + "/", username=EMAIL, password=PASSWORD,
        extra_fields={"Tenant ID": ORG},
    )
    assert not ok and "'Tenant ID'" in detail
    assert not any(method == "POST" for method, _, _ in seen)  # nothing was submitted


async def test_mfa_is_recognised_rather_than_mistaken_for_success(site) -> None:  # type: ignore[no-untyped-def]
    """After the password the app asks for a code: no password field remains, which
    a naive check reads as "logged in"."""
    base, port, _ = site
    ok, detail, _ = await browser_login(
        _scope(port), login_url=base + "/", username="mfa@acme.test", password=PASSWORD,
        extra_fields={"Organization": ORG},
    )
    assert not ok and "one-time code" in detail


async def test_two_step_login_enters_the_address_then_the_password(site) -> None:  # type: ignore[no-untyped-def]
    base, port, _ = site
    ok, detail, session = await browser_login(
        _scope(port), login_url=base + "/two-step", username=EMAIL, password=PASSWORD,
    )
    assert ok, detail
    assert session is not None and any(c["name"] == "sess" for c in session.cookies)


async def test_the_engine_gets_the_browsers_cookie_and_headers(site) -> None:  # type: ignore[no-untyped-def]
    """The active pass runs on the HTTP engine, not the browser: it must hold the same
    HttpOnly cookie and send the header the API checks, or every probe is anonymous."""
    base, port, _ = site
    async with GuardedHttpEngine(_scope(port)) as engine:
        result = await FormLoginAuthenticator(_login(base)).authenticate(engine)
        assert result.success, result.detail
        me = await engine.get(base + "/api/me")
    assert me.status_code == 200 and me.json() == {"name": "Admin"}
    assert engine.browser_session is not None


async def test_login_never_leaves_scope(site) -> None:  # type: ignore[no-untyped-def]
    """A request the login page makes to a host outside scope is aborted, not sent."""
    base, port, _ = site
    other = ScopeManager(
        ScopeConfig(rules=(ScopeRule(host="example.org"),)), audit=AuditLog()
    )
    ok, detail, _ = await browser_login(
        other, login_url=base + "/", username=EMAIL, password=PASSWORD,
    )
    assert not ok and "could not open the login page" in detail


# ------------------------------------------------------------- whole scans


async def test_a_browser_login_scan_crawls_the_app_not_the_login_page(site) -> None:  # type: ignore[no-untyped-def]
    """The regression this exists for: a signed-in scan of an app that keeps its
    login at "/" crawled one page. It must reach the pages behind the login."""
    base, port, _ = site
    state = AppState(audit_path=None)
    rule = ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({port}))
    state.set_scope_config(ScopeConfig(rules=(rule,)))
    state.authorize("localhost", authorized_by="tester@corp")
    record = state.create_scan(
        base + "/", max_pages=10, max_depth=2, active=False, dynamic=True, login=_login(base),
    )
    await state.run_scan(record)

    assert record.status == "completed", record.error
    assert record.result["authenticated"] is True
    assert record.result["pages_crawled"] > 1
    names = {i.name for i in record.inputs}
    assert {"range", "tab"} <= names  # only rendered for a signed-in visitor


async def test_a_recorded_session_scan_reaches_the_app_too(site) -> None:  # type: ignore[no-untyped-def]
    """The same app, logged into by a person (record-session): no password at all."""
    base, port, _ = site
    _, _, session = await browser_login(
        _scope(port), login_url=base + "/", username=EMAIL, password=PASSWORD,
        extra_fields={"Organization": ORG},
    )
    assert session is not None
    saved = session.to_json()

    state = AppState(audit_path=None)
    rule = ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({port}))
    state.set_scope_config(ScopeConfig(rules=(rule,)))
    state.authorize("localhost", authorized_by="tester@corp")
    login = FormLoginConfig(
        login_url="", username_field="username", password_field="password",
        username="", password="", verify_url=base + "/dashboard", browser_state=saved,
    )
    record = state.create_scan(
        base + "/", max_pages=10, max_depth=2, active=False, dynamic=True, login=login,
    )
    await state.run_scan(record)

    assert record.status == "completed", record.error
    assert {"range", "tab"} <= {i.name for i in record.inputs}


# ------------------------------------------------------------- saved sessions


def test_a_session_file_round_trips() -> None:
    s = BrowserSession(
        cookies=[{"name": "sess", "value": "v", "domain": "app.example.com", "path": "/",
                  "httpOnly": True, "secure": True, "sameSite": "Strict"}],
        local_storage={"https://app.example.com": {"marker": "1"}},
        session_storage={"https://app.example.com": {"tab": "2"}},
        landing_url="https://app.example.com/dashboard",
    )
    back = session_from_text(s.to_json(), None)
    assert back.cookies == s.cookies and back.local_storage == s.local_storage
    assert back.session_storage == s.session_storage and back.landing_url == s.landing_url


def test_console_copies_of_browser_storage_are_accepted_with_the_sites_address() -> None:
    both = session_from_text(
        '{"localStorage": {"m": "1"}, "sessionStorage": {"t": "2"}}', "https://a.example/x"
    )
    assert both.local_storage == {"https://a.example": {"m": "1"}}
    assert both.session_storage == {"https://a.example": {"t": "2"}}
    bare = session_from_text('{"m": "1", "n": {"deep": true}}', "https://a.example/")
    assert bare.local_storage == {"https://a.example": {"m": "1", "n": '{"deep": true}'}}
    with pytest.raises(ValueError, match="site's address"):
        session_from_text('{"m": "1"}', None)


def test_unusable_session_text_is_refused_with_a_reason() -> None:
    with pytest.raises(ValueError, match="not valid JSON"):
        session_from_text("cookie=1", "https://a.example")
    with pytest.raises(ValueError, match="JSON object"):
        session_from_text("[1, 2]", "https://a.example")
    with pytest.raises(ValueError, match="2 MB"):
        session_from_text('"' + "x" * 2_000_001 + '"', "https://a.example")


def test_only_session_carrying_headers_are_replayed() -> None:
    kept = replayable_headers({
        "authorization": "Bearer t", "x-requested-with": "XMLHttpRequest",
        "x-csrf-token": "c", "x-nexusline-session": "cookie", "cookie": "a=b",
        "content-type": "application/json", "accept": "*/*", "user-agent": "x",
    })
    assert kept == {
        "authorization": "Bearer t", "x-requested-with": "XMLHttpRequest",
        "x-csrf-token": "c", "x-nexusline-session": "cookie",
    }


# ------------------------------------------------------------- a login page at "/"


class _Once:
    """A prober that answers every probe the same way."""

    def __init__(self, status: int, location: str = "") -> None:
        self.status, self.location = status, location

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        tx = HttpTransaction(
            method="GET", url=probe.url, status_code=self.status,
            response_headers={"location": self.location} if self.location else {},
            text="", elapsed_ms=1.0,
        )
        return ProbeResult(request=probe, transaction=tx)


@pytest.mark.parametrize(("status", "location", "lost"), [
    (302, "/", True),             # bounced to the login page at the root
    (302, "/reports/2", False),   # an ordinary redirect inside the app
    (200, "", False),
])
async def test_a_root_login_page_neither_disables_nor_floods_logout_detection(
    status: int, location: str, lost: bool,
) -> None:
    """With the login page at "/", the old substring test made every path "the login
    page" (detection off) and every redirect "back to the login page" (all logouts)."""
    keeper = SessionKeeper(
        _Once(status, location), engine=None, reauthenticator=None,  # type: ignore[arg-type]
        login_path="/", lost_threshold=1,
    )
    await keeper.send(ProbeRequest(method="GET", url="https://app.example.com/reports"))
    assert keeper.session_lost is lost


# ------------------------------------------------------------- dot-less hosts


def test_dotless_hosts_are_filed_where_the_cookie_jar_looks() -> None:
    assert jar_domain("localhost") == "localhost.local"
    assert jar_domain("dvwa") == "dvwa.local"  # a Docker service name
    assert jar_domain("app.example.com") == "app.example.com"
    assert jar_domain(".example.com") == ".example.com"
    assert jar_domain("") == ""


async def test_a_pasted_session_cookie_reaches_a_localhost_target(site) -> None:  # type: ignore[no-untyped-def]
    """Stored under plain "localhost", a pasted cookie was kept and never sent, so a
    session-cookie scan of a local app ran logged out."""
    base, port, seen = site
    login = FormLoginConfig(
        login_url="", username_field="username", password_field="password",
        username="", password="", session_cookie="sess=GOOD",
        verify_url=base + "/dashboard",
    )
    async with GuardedHttpEngine(_scope(port)) as engine:
        result = await FormLoginAuthenticator(login).authenticate(engine)
    assert result.success, result.detail
    verify = [h for _, path, h in seen if path == "/dashboard"][-1]
    assert "sess=GOOD" in verify.get("cookie", "")
