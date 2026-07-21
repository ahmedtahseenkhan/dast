"""Dynamic (Playwright) crawler: finds JS-rendered inputs the static crawler can't,
and enforces scope at the browser level.

Skipped automatically if Playwright or its browser binary isn't installed.
"""

from __future__ import annotations

import functools
import http.server
import threading
from pathlib import Path

import pytest

pytest.importorskip("playwright")

from scanner.crawler import CrawlConfig, Crawler, DynamicCrawler  # noqa: E402
from scanner.http_engine import GuardedHttpEngine  # noqa: E402
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule  # noqa: E402

# A page whose links/forms are injected by JavaScript, plus an out-of-scope link
# and an out-of-scope image subresource.
INDEX = """<!doctype html><html><body>
<h1>SPA</h1><div id="app"></div>
<script>
  document.getElementById('app').innerHTML =
    "<a href='/api/search?category=books'>search</a>" +
    "<a href='https://out-of-scope.example/'>external</a>" +
    "<img src='https://out-of-scope.example/pixel.png'>" +
    "<form method='post' action='/api/subscribe'><input name='email'></form>";
</script>
</body></html>"""


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D401, ANN002
        pass


@pytest.fixture
def site(tmp_path: Path):  # type: ignore[no-untyped-def]
    (tmp_path / "index.html").write_text(INDEX)
    handler = functools.partial(_Quiet, directory=str(tmp_path))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://localhost:{port}", port
    finally:
        httpd.shutdown()


def _manager(port: int) -> ScopeManager:
    rule = ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({port}))
    mgr = ScopeManager(ScopeConfig(rules=(rule,)), audit=AuditLog())
    mgr.authorize("localhost", authorized_by="tester@corp")
    return mgr


async def test_dynamic_crawler_finds_js_rendered_inputs(site) -> None:  # type: ignore[no-untyped-def]
    base, port = site
    mgr = _manager(port)

    result = await DynamicCrawler(mgr, CrawlConfig(max_depth=1, max_pages=5)).crawl(base + "/")

    names = {(i.name, i.method, str(i.location)) for i in result.inputs}
    assert ("category", "GET", "query") in names  # from a JS-injected link
    assert ("email", "POST", "body") in names  # from a JS-injected form
    # Out-of-scope link/image were never navigated to.
    assert result.skipped_out_of_scope >= 1
    assert all("out-of-scope.example" not in u for u in result.urls_visited)


async def test_static_crawler_misses_js_rendered_inputs(site) -> None:  # type: ignore[no-untyped-def]
    base, port = site
    mgr = _manager(port)

    async with GuardedHttpEngine(mgr) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=1)).crawl(base + "/")

    # The static crawler never runs the JS, so it sees none of the injected inputs.
    names = {i.name for i in result.inputs}
    assert "category" not in names
    assert "email" not in names
