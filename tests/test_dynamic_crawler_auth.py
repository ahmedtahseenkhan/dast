"""The browser crawler must inherit the scan's session.

Without this, a dynamic scan of a logged-in SPA renders as an anonymous visitor:
the app's router sees no token, redirects to /login, and the crawl ends at one page
with zero inputs — indistinguishable, in the report, from a site that is simply
clean. These tests pin the three carriers (headers, cookies, localStorage).
"""

from __future__ import annotations

import http.server
import threading

import pytest

from scanner.crawler.dynamic import playwright_cookies, storage_seed_from_headers

pytest.importorskip("playwright")

from scanner.crawler import CrawlConfig, DynamicCrawler  # noqa: E402
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule  # noqa: E402

# A token-based SPA: the server always returns the same shell with no links in it.
# Only client-side JS decides what to render, and only when a token is present —
# exactly the shape that defeats the static crawler.
SPA = """<!doctype html><html><body><div id="app"></div>
<script>
  var t = localStorage.getItem('token');
  document.getElementById('app').innerHTML = t
    ? "<a href='/dashboard?tab=users'>users</a><a href='/reports?range=30d'>reports</a>"
    : "<a href='/login'>sign in</a>";
</script>
</body></html>"""


@pytest.fixture
def site():  # type: ignore[no-untyped-def]
    """Serve the SPA shell on every path and record the headers/cookies received."""
    seen: list[dict[str, str]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            seen.append({k.lower(): v for k, v in self.headers.items()})
            body = SPA.encode()
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:  # noqa: ANN002
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://localhost:{port}", port, seen
    finally:
        httpd.shutdown()


def _manager(port: int) -> ScopeManager:
    rule = ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({port}))
    mgr = ScopeManager(ScopeConfig(rules=(rule,)), audit=AuditLog())
    mgr.authorize("localhost", authorized_by="tester@corp")
    return mgr


# --- the seed helpers (pure, no browser) ------------------------------------

def test_storage_seed_extracts_the_bearer_token() -> None:
    seed = storage_seed_from_headers({"Authorization": "Bearer abc.def.ghi"})
    assert seed["token"] == "abc.def.ghi"
    assert seed["accessToken"] == "abc.def.ghi"  # key name is app-specific — cover both


def test_storage_seed_ignores_non_bearer_auth() -> None:
    # Basic auth and API keys travel as headers; nothing belongs in localStorage.
    assert storage_seed_from_headers({"Authorization": "Basic dXNlcjpwdw=="}) == {}
    assert storage_seed_from_headers({"X-API-Key": "k123"}) == {}
    assert storage_seed_from_headers(None) == {}


def test_playwright_cookies_anchors_domainless_cookies_to_the_seed() -> None:
    class _C:
        def __init__(self, name, value, domain, path):  # type: ignore[no-untyped-def]
            self.name, self.value, self.domain, self.path = name, value, domain, path

    out = playwright_cookies(
        [_C("sess", "abc", "app.example.com", "/app"), _C("bare", "xyz", "", "")],
        "https://app.example.com/dashboard",
    )
    assert {"name": "sess", "value": "abc", "domain": "app.example.com", "path": "/app"} in out
    assert {"name": "bare", "value": "xyz", "domain": "app.example.com", "path": "/"} in out


# --- the browser actually carrying the session ------------------------------

async def test_unauthenticated_browser_crawl_finds_nothing(site) -> None:  # type: ignore[no-untyped-def]
    """The regression this fixes: no session in, one dead-end page out."""
    base, port, _ = site

    result = await DynamicCrawler(_manager(port), CrawlConfig(max_depth=2, max_pages=10)).crawl(
        base + "/"
    )

    names = {i.name for i in result.inputs}
    assert "tab" not in names and "range" not in names


async def test_seeded_local_storage_unlocks_the_authenticated_ui(site) -> None:  # type: ignore[no-untyped-def]
    base, port, _ = site
    headers = {"Authorization": "Bearer test-token-123"}

    result = await DynamicCrawler(
        _manager(port),
        CrawlConfig(max_depth=2, max_pages=10),
        headers=headers,
        local_storage=storage_seed_from_headers(headers),
    ).crawl(base + "/")

    names = {i.name for i in result.inputs}
    assert "tab" in names  # only reachable once the SPA believes it is logged in
    assert "range" in names
    assert result.pages_crawled > 1


async def test_auth_header_reaches_the_target(site) -> None:  # type: ignore[no-untyped-def]
    base, port, seen = site
    headers = {"Authorization": "Bearer test-token-123"}

    await DynamicCrawler(
        _manager(port),
        CrawlConfig(max_depth=1, max_pages=5),
        headers=headers,
        local_storage=storage_seed_from_headers(headers),
    ).crawl(base + "/")

    assert seen and all(r.get("authorization") == "Bearer test-token-123" for r in seen)


async def test_cookies_reach_the_target(site) -> None:  # type: ignore[no-untyped-def]
    """Form-login / session-cookie scans hand the browser the engine's jar."""
    base, port, seen = site

    await DynamicCrawler(
        _manager(port),
        CrawlConfig(max_depth=1, max_pages=5),
        cookies=[{"name": "sess", "value": "abc123", "domain": "localhost", "path": "/"}],
    ).crawl(base + "/")

    assert seen and "sess=abc123" in seen[0].get("cookie", "")
