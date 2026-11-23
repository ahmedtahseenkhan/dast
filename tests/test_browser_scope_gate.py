"""Nothing a target does makes the scanner's browsers leave scope.

Every case here got out of scope with Playwright routes as the only gate: redirect
hops (the first one carried the operator's Authorization header to the other host),
workers' redirects, popups' redirects, WebSockets, WebRTC, the robots.txt client.
"""

from __future__ import annotations

import ast
import asyncio
import datetime
import http.server
import ipaddress
import socket
import ssl
import threading
from pathlib import Path
from urllib.parse import urlsplit

import pytest

pytest.importorskip("playwright")

from playwright.async_api import async_playwright  # noqa: E402

from scanner.crawler import CrawlConfig, DynamicCrawler  # noqa: E402
from scanner.crawler.browser_login import browser_login  # noqa: E402
from scanner.crawler.dom_probe import PlaywrightDomRenderer  # noqa: E402
from scanner.crawler.dynamic import SessionSeed  # noqa: E402
from scanner.crawler.guarded_browser import GuardedBrowser, _ScopeProxy  # noqa: E402
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule  # noqa: E402

TOKEN = "Bearer canary-token"
LOGIN = (b'<form method="post" action="/%s"><input name="user">'
         b'<input type="password" name="password"><button>Go</button></form>')

# One page that tries every way out at once. %(out)s is the out-of-scope origin.
EVERYTHING = """<!doctype html><html><head>
<link rel="preconnect" href="%(out)s"><link rel="prefetch" href="/r/prefetch"></head><body>
<img src="/r/img"><iframe src="/r/frame"></iframe><script>
fetch('/r/fetch').catch(() => {});
fetch('/to-logout').catch(() => {});
fetch('/p307', {method: 'POST', body: 'secret'}).catch(() => {});
new Worker('/w.js');
navigator.serviceWorker.register('/sw.js').catch(() => {});
try { new WebSocket('%(ws)s/ws'); } catch (e) {}
navigator.sendBeacon('%(out)s/beacon', 'x');
new EventSource('/r/sse');
window.open('%(out)s/popup'); window.open('/r/popup');
try {
  const pc = new RTCPeerConnection({iceServers: [{urls: 'stun:127.0.0.1:%(udp)d'}]});
  pc.createDataChannel('d'); pc.createOffer().then((o) => pc.setLocalDescription(o));
} catch (e) {}
</script></body></html>"""


class _Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:  # type: ignore[no-untyped-def]
        pass

    def reply(self, status: int, body: bytes = b"", kind: str = "text/html",
              location: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)


def _serve(handler):  # type: ignore[no-untyped-def]
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def net():  # type: ignore[no-untyped-def]
    escaped: list[str] = []
    inside: list[str] = []

    class Out(_Quiet):
        def anything(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            auth = " +token" if self.headers.get("Authorization") == TOKEN else ""
            escaped.append(f"{self.command} {self.path}{auth}")
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()

        do_GET = do_POST = do_OPTIONS = anything

    out = _serve(Out)
    away = f"http://localhost:{out.server_port}"

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(0.2)
    done = threading.Event()

    def listen() -> None:
        while not done.is_set():
            try:
                udp.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                return
            escaped.append("UDP")

    threading.Thread(target=listen, daemon=True).start()

    class In(_Quiet):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            path = urlsplit(self.path).path
            inside.append(path)
            if path == "/ok":
                return self.reply(303, location="/home")
            self.reply(302 if path == "/s302" else 307, location=f"{away}{path}")

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            inside.append(path)
            if path.startswith("/r/"):
                return self.reply(302, location=f"{away}/redirected-{path[3:]}")
            if path == "/robots.txt":
                return self.reply(302, location=f"{away}/robots")
            if path == "/sitemap.xml":
                return self.reply(302, location="/logout")
            if path == "/to-logout":
                return self.reply(302, location="/logout")
            if path.startswith("/login-"):
                return self.reply(200, LOGIN % path.removeprefix("/login-").encode())
            if path == "/hop":
                return self.reply(302, location="/home")
            if path == "/home":
                return self.reply(200, b"<h1>Home</h1>")
            if path == "/w.js":
                js = f"fetch('{away}/worker').catch(()=>{{}});fetch('/r/worker').catch(()=>{{}})"
                return self.reply(200, js.encode(), "application/javascript")
            if path == "/sw.js":
                js = ("self.addEventListener('install', e => e.waitUntil(Promise.all(["
                      f"fetch('{away}/sw').catch(()=>{{}}), fetch('/r/sw').catch(()=>{{}})])))")
                return self.reply(200, js.encode(), "application/javascript")
            if path == "/":
                page = EVERYTHING % {"out": away, "ws": away.replace("http", "ws", 1),
                                     "udp": udp.getsockname()[1]}
                return self.reply(200, page.encode())
            self.reply(404)

    web = _serve(In)
    scope = ScopeManager(ScopeConfig(rules=(ScopeRule(
        host="127.0.0.1", schemes=frozenset({"http"}), ports=frozenset({web.server_port}),
        exclude_paths=("^/logout",),
    ),)), audit=AuditLog())
    scope.authorize("127.0.0.1", authorized_by="t")
    yield f"http://127.0.0.1:{web.server_port}", away, scope, escaped, inside
    done.set()
    udp.close()
    for server in (web, out):
        server.shutdown()
        server.server_close()


async def test_the_guard_alone_holds_without_any_route(net) -> None:  # type: ignore[no-untyped-def]
    base, _, scope, escaped, inside = net
    async with async_playwright() as pw:
        guarded = await GuardedBrowser(scope).start(pw)
        try:
            context = await guarded.browser.new_context(
                extra_http_headers={"Authorization": TOKEN})
            await (await context.new_page()).goto(base + "/")
            await asyncio.sleep(3)
        finally:
            await guarded.close()
    assert {"/r/fetch", "/r/frame", "/r/img", "/p307", "/to-logout"} <= set(inside)
    assert not escaped
    assert "/logout" not in inside, "a redirect reached an excluded path"


async def test_the_crawl_stays_in_scope(net) -> None:  # type: ignore[no-untyped-def]
    base, _, scope, escaped, inside = net
    result = await DynamicCrawler(
        scope, CrawlConfig(max_depth=0, max_pages=1), headers={"Authorization": TOKEN},
    ).crawl(base + "/")
    assert result.pages_crawled == 1
    assert "/robots.txt" in inside and "/r/frame" in inside
    assert not escaped and "/logout" not in inside


async def test_a_redirecting_seed_keeps_the_token_and_says_where_it_went(net) -> None:  # type: ignore[no-untyped-def]
    base, away, scope, escaped, _ = net
    result = await DynamicCrawler(
        scope, CrawlConfig(max_depth=0, max_pages=1), headers={"Authorization": TOKEN},
    ).crawl(base + "/r/seed")
    assert not escaped
    assert result.pages_crawled == 0
    assert result.blocked_redirect_origins == [away]


async def test_a_redirect_inside_scope_still_works(net) -> None:  # type: ignore[no-untyped-def]
    base, _, scope, _, inside = net
    result = await DynamicCrawler(scope, CrawlConfig(max_depth=0, max_pages=1)).crawl(base + "/hop")
    assert result.pages_crawled == 1 and "/home" in inside


@pytest.mark.parametrize("method", ["probe", "read_storage", "probe_postmessage"])
async def test_the_dom_checks_stay_in_scope(net, method: str) -> None:  # type: ignore[no-untyped-def]
    base, _, scope, escaped, inside = net
    renderer = PlaywrightDomRenderer(
        scope, session=SessionSeed(headers={"Authorization": TOKEN}))
    try:
        for url in (base + "/", base + "/r/seed"):
            if method == "read_storage":
                await renderer.read_storage(url)
            else:
                await getattr(renderer, method)(url, "s")
    finally:
        await renderer.aclose()
    assert "/r/seed" in inside
    assert not escaped and "/logout" not in inside


@pytest.mark.parametrize("action", ["s302", "s307"])
async def test_a_login_sent_out_of_scope_is_a_failed_login(net, action: str) -> None:  # type: ignore[no-untyped-def]
    base, away, scope, escaped, _ = net
    ok, detail, session = await browser_login(
        scope, login_url=f"{base}/login-{action}", username="u", password="canary-pass")
    assert not escaped
    assert not ok and session is None
    assert f"signing in went on to {away}, which was blocked by scope" in detail


async def test_a_login_page_that_redirects_away_names_it(net) -> None:  # type: ignore[no-untyped-def]
    base, away, scope, escaped, _ = net
    ok, detail, _ = await browser_login(
        scope, login_url=base + "/r/login", username="u", password="p")
    assert not ok and not escaped and away in detail and "blocked by scope" in detail


async def test_a_login_redirect_inside_scope_still_works(net) -> None:  # type: ignore[no-untyped-def]
    base, _, scope, _, _ = net
    ok, detail, _ = await browser_login(
        scope, login_url=base + "/login-ok", username="u", password="p")
    assert ok, detail


async def test_a_refusal_is_audited_without_the_query(net) -> None:  # type: ignore[no-untyped-def]
    base, away, scope, _, _ = net
    await DynamicCrawler(scope, CrawlConfig(max_depth=0, max_pages=1)).crawl(base + "/r/seed")
    events = [e for e in scope.audit.find("request.blocked")
              if e.detail.get("reason") == "browser_request_refused"]
    assert [e.detail["url"] for e in events] == [away]


async def test_the_connection_gate_judges_what_a_name_resolves_to(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from scanner.crawler import guarded_browser

    scope = ScopeManager(ScopeConfig(rules=(ScopeRule(host="app.example.com"),)), audit=AuditLog())
    proxy = _ScopeProxy(scope)
    assert await proxy._address("app.example.com", 443) is None  # not authorized yet
    scope.authorize("app.example.com", authorized_by="t")

    async def clean(host: str) -> None:
        return None

    async def metadata(host: str) -> str:
        return "cloud_metadata_endpoint"

    async def pinned(host: str) -> str:
        return "93.184.216.34"

    monkeypatch.setattr(guarded_browser, "pinned_address", pinned)
    monkeypatch.setattr(guarded_browser, "egress_refusal_resolved", clean)
    assert await proxy._address("app.example.com", 443) == "93.184.216.34"
    assert await proxy._address("app.example.com", 8443) is None
    assert await proxy._address("other.example.com", 443) is None
    monkeypatch.setattr(guarded_browser, "egress_refusal_resolved", metadata)
    assert await proxy._address("app.example.com", 443) is None


async def test_https_and_a_large_body_pass_through_the_gates(tmp_path) -> None:  # type: ignore[no-untyped-def]
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(
            [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = tmp_path / "server.pem"
    pem.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption())
        + cert.public_bytes(serialization.Encoding.PEM)
    )

    class Big(_Quiet):
        def do_GET(self) -> None:
            self.reply(200, b"<p>" + b"x" * 3_000_000 + b"</p>")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Big)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(pem)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    scope = ScopeManager(ScopeConfig(rules=(ScopeRule(
        host="127.0.0.1", ports=frozenset({server.server_port})),)), audit=AuditLog())
    scope.authorize("127.0.0.1", authorized_by="t")
    try:
        async with async_playwright() as pw:
            guarded = await GuardedBrowser(scope).start(pw)
            try:
                page = await (await guarded.browser.new_context(ignore_https_errors=True)).new_page()
                await page.goto(f"https://127.0.0.1:{server.server_port}/")
                assert await page.evaluate("document.querySelector('p').textContent.length") == 3_000_000
            finally:
                await guarded.close()
    finally:
        server.shutdown()
        server.server_close()


def test_no_scanner_code_launches_a_browser_around_the_gate() -> None:
    """A new browser check must use GuardedBrowser. record_session is the exception:
    a person drives that window, on their own machine."""
    root = Path(__file__).resolve().parent.parent
    launches = set()
    for package in ("scanner", "detection", "recon", "api", "worker", "cli", "reports"):
        for path in (root / package).rglob("*.py"):
            for fn in ast.walk(ast.parse(path.read_text())):
                if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                    continue
                for node in ast.walk(fn):
                    if (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr in {"launch", "launch_persistent_context",
                                               "connect_over_cdp"}
                        and "chromium" in ast.unparse(node.func)
                    ):
                        launches.add((path.name, fn.name))
    assert launches == {("guarded_browser.py", "start"), ("browser_login.py", "record_session")}


async def test_a_blocked_redirect_does_not_cost_the_pages_after_it() -> None:
    """Chromium commits its error page late, and that cancelled the next navigation:
    Juice Shop's /redirect link took two unrelated pages with it."""
    names = [f"/p{i}" for i in range(6)]

    class Links(_Quiet):
        def do_GET(self) -> None:
            if self.path.startswith("/away"):
                return self.reply(302, location="https://elsewhere.invalid/x")
            if self.path == "/":
                links = [h for i, n in enumerate(names) for h in (f"/away{i}", n)]
                body = "".join(f'<a href="{h}">x</a>' for h in links)
                return self.reply(200, body.encode())
            if self.path in names:
                return self.reply(200, b"<h1>page</h1>")
            self.reply(404)

    server = _serve(Links)
    scope = ScopeManager(ScopeConfig(rules=(ScopeRule(
        host="127.0.0.1", schemes=frozenset({"http"}), ports=frozenset({server.server_port}),
    ),)), audit=AuditLog())
    scope.authorize("127.0.0.1", authorized_by="t")
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        result = await DynamicCrawler(scope, CrawlConfig(max_depth=1, max_pages=30)).crawl(base + "/")
    finally:
        server.shutdown()
        server.server_close()
    assert {base + n for n in names} <= set(result.urls_visited)
    assert result.pages_failed == 0, "a refused redirect is out of scope, not a failed page"
