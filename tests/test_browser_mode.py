"""Browser-mode scans see the same app run to run (scan-reproducibility V2, V11-V14, V16).

Each case reproduces what the NexusLine scans hit, against a local server in a real
headless Chromium:

* V2  — an app shell that shows "Loading…" until its own scripts draw the
  navigation was read as soon as the network went quiet: 2 pages one run, 26 the next.
* V11 — a WAF challenge page in browser mode was never recognised.
* V12 — a sign-out link was followed; record pages (/risks/101, /risks/102, …) used
  up the page budget.
* V13 — the DOM checks rendered every page in a fresh, signed-out browser.
* V14 — a form that resets its fields after they are filled logged in one run and
  failed "Invalid credentials" the next.
* V16 — a login session was renewed only after the app had already signed it out.

Skipped automatically if Playwright or its browser binary isn't installed.
"""

from __future__ import annotations

import http.server
import json
import threading
import time

import pytest

pytest.importorskip("playwright")

import scanner.crawler.dynamic as dynamic  # noqa: E402
from scanner.crawler import CrawlConfig, DynamicCrawler  # noqa: E402
from scanner.crawler.browser_login import browser_login  # noqa: E402
from scanner.crawler.dom_probe import PlaywrightDomRenderer  # noqa: E402
from scanner.http_engine.auth import FormLoginConfig  # noqa: E402
from scanner.http_engine.session import FormLoginReauthenticator, SessionKeeper  # noqa: E402
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule  # noqa: E402
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult  # noqa: E402

HTML = {"content-type": "text/html; charset=utf-8"}

# "Loading…" until the app's own code draws its navigation, 1.5 s after load, with no
# network traffic in between: network idle fires long before the links exist.
SLOW_SHELL = """<!doctype html><html><body><div id="app">Loading…</div><script>
setTimeout(() => {
  document.getElementById('app').innerHTML =
    '<a href="/reports">Reports</a> <a href="/users">Users</a>';
}, 1500);
</script></body></html>"""

CHALLENGE = ("<!doctype html><html><head><title>Just a moment...</title></head><body>"
             "<div id='cf-chl-widget'></div></body></html>")

RECORDS = "<!doctype html><html><body>" + "".join(
    f'<a href="/risks/{n}">risk {n}</a>' for n in range(101, 111)
) + '<a href="/logout">Sign out</a></body></html>'

# The page notes the cookie it was opened with, the way an app keeps a signed-in view.
STORAGE_PAGE = """<!doctype html><html><body><script>
localStorage.setItem('opened_with', document.cookie || 'nothing');
</script></body></html>"""

# Each field is emptied once, right after it is first filled: what a controlled
# input does when the framework re-renders it with its initial state.
RESETTING_LOGIN = """<!doctype html><html><body><form id="f">
<label>Email</label><input type="email" name="email" />
<label>Password</label><input type="password" name="password" />
<button>Sign in</button></form><script>
for (const el of document.querySelectorAll('input')) {
  el.addEventListener('input', () => {
    if (!el.dataset.reset) { el.dataset.reset = '1'; setTimeout(() => { el.value = ''; }, 0); }
  });
}
document.getElementById('f').onsubmit = async (e) => {
  e.preventDefault();
  const [email, password] = [...document.querySelectorAll('input')].map((i) => i.value);
  const r = await fetch('/api/login', { method: 'POST',
    headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password }) });
  if (r.ok) location.href = '/home';
  else document.body.insertAdjacentHTML('beforeend', '<p>Invalid credentials</p>');
};
</script></body></html>"""


@pytest.fixture
def site():  # type: ignore[no-untyped-def]
    hits: list[str] = []
    pages: dict[str, tuple[int, dict[str, str], str]] = {
        "/slow": (200, HTML, SLOW_SHELL),
        "/challenge": (403, {**HTML, "cf-mitigated": "challenge"}, CHALLENGE),
        "/records": (200, HTML, RECORDS),
        "/storage": (200, HTML, STORAGE_PAGE),
        "/login": (200, HTML, RESETTING_LOGIN),
        "/home": (200, HTML, "<!doctype html><html><body><h1>Welcome</h1></body></html>"),
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: ANN002
            pass

        def _send(self, status: int, headers: dict[str, str], body: str) -> None:
            data = body.encode()
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?")[0]
            hits.append(path)
            self._send(*pages.get(path, (200, HTML, "<html><body>leaf</body></html>")))

        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers["content-length"])) or b"{}")
            good = body == {"email": "a@b.test", "password": "pw"}
            self._send(200 if good else 401, {"content-type": "application/json"},
                       json.dumps({"ok": good}))

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://localhost:{httpd.server_address[1]}", httpd.server_address[1], hits
    finally:
        httpd.shutdown()


def _scope(port: int) -> ScopeManager:
    rule = ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({port}))
    mgr = ScopeManager(ScopeConfig(rules=(rule,)), audit=AuditLog())
    mgr.authorize("localhost", authorized_by="tester@corp")
    return mgr


async def test_a_shell_that_draws_its_links_late_is_read_once_it_has(site) -> None:  # type: ignore[no-untyped-def]
    base, port, _ = site
    result = await DynamicCrawler(_scope(port), CrawlConfig(max_depth=1, max_pages=5)).crawl(
        f"{base}/slow")
    assert {f"{base}/reports", f"{base}/users"} <= set(result.urls_visited)


async def test_a_waf_challenge_is_recognised_in_browser_mode(site) -> None:  # type: ignore[no-untyped-def]
    base, port, _ = site
    result = await DynamicCrawler(_scope(port), CrawlConfig(max_depth=0, max_pages=2)).crawl(
        f"{base}/challenge")
    assert result.challenge == "Cloudflare" and result.seed_status == 403


async def test_sign_out_links_are_never_followed_and_records_collapse(site) -> None:  # type: ignore[no-untyped-def]
    base, port, hits = site
    result = await DynamicCrawler(_scope(port), CrawlConfig(max_depth=1, max_pages=20)).crawl(
        f"{base}/records")
    assert "/logout" not in hits
    fetched = [h for h in hits if h.startswith("/risks/")]
    assert len(fetched) == 2 and result.templates_collapsed == 1
    assert any(i.location == "path" for i in result.inputs)  # the id is still an input


async def test_the_dom_renderer_renders_inside_the_scans_session(site) -> None:  # type: ignore[no-untyped-def]
    base, port, _ = site
    seed = dynamic.SessionSeed(cookies=[{"name": "sid", "value": "s3ss10n", "domain": "localhost",
                                 "path": "/"}])
    renderer = PlaywrightDomRenderer(_scope(port), session=seed)
    try:
        storage = await renderer.read_storage(f"{base}/storage")
    finally:
        await renderer.aclose()
    assert storage.get("local:opened_with") == "sid=s3ss10n"


async def test_a_login_form_that_resets_its_fields_still_logs_in(site) -> None:  # type: ignore[no-untyped-def]
    base, port, _ = site
    ok, detail, _ = await browser_login(
        _scope(port), login_url=f"{base}/login", username="a@b.test", password="pw",
        success_contains="Welcome")
    assert ok, detail


# ---------------------------------------------------------- session renewal (V16)
class _Ok:
    async def send(self, probe: ProbeRequest) -> ProbeResult:
        return ProbeResult(request=probe, transaction=HttpTransaction(
            method="GET", url=probe.url, status_code=200, response_headers={}, text="ok",
            elapsed_ms=1))


class _CountingLogin(FormLoginReauthenticator):
    def __init__(self, login: FormLoginConfig, refresh_after: float | None) -> None:
        super().__init__(login, refresh_after=refresh_after)
        self.logins = 0

    async def reauthenticate(self, engine) -> bool:  # type: ignore[no-untyped-def]
        self.logins += 1
        self._last = time.monotonic()
        return True


def _login(**kw) -> FormLoginConfig:  # type: ignore[no-untyped-def]
    return FormLoginConfig(login_url="https://app.test/login", username_field="u",
                           password_field="p", username="u", password="p", **kw)


async def test_a_login_session_is_renewed_before_it_expires() -> None:
    auth = _CountingLogin(_login(), refresh_after=0.05)
    keeper = SessionKeeper(_Ok(), engine=None, reauthenticator=auth)  # type: ignore[arg-type]
    await keeper.send(ProbeRequest("GET", "https://app.test/a"))
    assert auth.logins == 0
    time.sleep(0.06)
    await keeper.send(ProbeRequest("GET", "https://app.test/b"))
    assert auth.logins == 1
    assert keeper.renewals == {"after_sign_out": 0, "scheduled": 1}


def test_a_session_someone_else_logged_into_is_never_renewed() -> None:
    auth = FormLoginReauthenticator(_login(session_cookie="sid=1"), refresh_after=0.0001)
    time.sleep(0.01)
    assert auth.needs_refresh() is False
    assert FormLoginReauthenticator(_login(), refresh_after=None).needs_refresh() is False
