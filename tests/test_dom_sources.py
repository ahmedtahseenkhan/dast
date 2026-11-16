"""DOM XSS where the proof run missed it (DVWA and Juice Shop, 2026-11-16).

* DVWA's DOM page writes ``decodeURI`` of its own URL into the page. The check sent
  every payload fully percent-encoded and guarded with ``&&``; decodeURI keeps ``%26``,
  ``%3D`` and ``%2F`` as they are, so none ever ran. A link carries ``<script>`` as
  typed, and the probe now does the same.
* DVWA was scanned with JavaScript rendering off, and the browser checks ran only in
  browser mode: the page was never rendered at all.
* Juice Shop's search is a box its script turns into ``#/search?q=``, a route linked
  from nowhere, and a hash-route parameter was not a source the check tried.
* Once DVWA's pages were rendered, its reflected-XSS page was reported as DOM-based
  too: a browser runs a payload the server wrote as readily as one the page's script
  wrote. The reflected check reports that one.

The browser cases run a real headless Chromium against a local server and are skipped
when Playwright isn't installed.
"""

from __future__ import annotations

import functools
import http.server
import threading
from contextlib import AsyncExitStack
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest

from api.state import AppState
from detection.checks.dom_xss import _payloads, _with_param, route_query
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


def test_a_payload_goes_into_the_query_as_a_link_carries_it() -> None:
    url = _with_param("https://app.example.com/lang/", "default", "<script>f('a b')</script>")
    query = urlsplit(url).query
    assert query.startswith("default=<script>") and query.endswith("</script>")
    assert "%20" in query and unquote(query) == "default=<script>f('a b')</script>"
    # Only what would end or change the value is encoded.
    assert _with_param("https://a.example/", "q", "x&y#z+1%") == (
        "https://a.example/?q=x%26y%23z%2B1%25")
    assert not [p for p in _payloads("dd1") if "&" in p]


def test_a_hash_routes_parameters_are_read_from_its_fragment() -> None:
    assert route_query("https://a.example/#/search?q=test&page=2") == (
        "/search", [("q", "test"), ("page", "2")])
    assert route_query("https://a.example/#!/item?id=") == ("!/item", [("id", "")])
    assert route_query("https://a.example/#/about") is None
    assert route_query("https://a.example/page?q=1#top") is None


# ------------------------------------------------------------ real browser
# DVWA's DOM XSS page, cut down: the language picker writes the rest of its own URL.
DECODE_URI = """<!doctype html><html><body><form><select name="default"><script>
if (document.location.href.indexOf("default=") >= 0) {
  var lang = document.location.href.substring(document.location.href.indexOf("default=") + 8);
  document.write("<option value='" + lang + "'>" + decodeURI(lang) + "</option>");
}
</script></select></form></body></html>"""

# A hash-routed app whose search box has no name, id or label: only its container is
# named for search. Enter goes to #/search?q=…, which renders the term as HTML.
SEARCH_APP = """<!doctype html><html><body>
<nav><div class="search-bar"><input type="text"></div> <a href="#/about">About</a></nav>
<main id="view"></main>
<script>
  document.querySelector('.search-bar input').addEventListener('keyup', (e) => {
    if (e.key === 'Enter') location.hash = '#/search?q=' + encodeURIComponent(e.target.value);
  });
  function render() {
    const view = document.getElementById('view');
    if (location.hash.startsWith('#/search')) {
      const q = new URLSearchParams(location.hash.split('?')[1] || '').get('q') || '';
      view.innerHTML = 'Results for ' + q;
    } else {
      view.textContent = location.hash === '#/about' ? 'about' : 'home';
    }
  }
  window.addEventListener('hashchange', render);
  render();
</script></body></html>"""


class _Quiet(http.server.SimpleHTTPRequestHandler):
    """Serves the pages; ``/echo/`` writes its ``name`` parameter into the page as
    is, the server-side reflection DVWA's reflected-XSS page does."""

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        if parts.path != "/echo/":
            return super().do_GET()
        name = parse_qs(parts.query).get("name", [""])[0]
        body = f"<!doctype html><html><body><p>Hello {name}</p></body></html>".encode()
        self.send_response(200)
        self.send_header("content-type", "text/html")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        return None

    def log_message(self, *args):  # noqa: D401, ANN002
        pass


class _Http:
    """A prober that sends straight to the local server."""

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        async with httpx.AsyncClient() as client:
            r = await client.get(probe.url)
        return ProbeResult(probe, HttpTransaction("GET", probe.url, r.status_code,
                                                  dict(r.headers), r.text, 1.0))


@pytest.fixture
def site(tmp_path: Path):  # type: ignore[no-untyped-def]
    pytest.importorskip("playwright")
    for folder, page in (("lang", DECODE_URI), ("app", SEARCH_APP)):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "index.html").write_text(page)
    handler = functools.partial(_Quiet, directory=str(tmp_path))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    rule = ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({port}))
    mgr = ScopeManager(ScopeConfig(rules=(rule,)), audit=AuditLog())
    mgr.authorize("localhost", authorized_by="tester@corp")
    try:
        yield f"http://localhost:{port}", mgr
    finally:
        httpd.shutdown()


async def _dom_findings(mgr, inputs, endpoints):  # type: ignore[no-untyped-def]
    from detection.checks import DomXssCheck
    from scanner.crawler.dom_probe import PlaywrightDomRenderer

    renderer = PlaywrightDomRenderer(mgr)
    try:
        return await DomXssCheck(renderer).run(inputs, endpoints, prober=_Http())
    finally:
        await renderer.aclose()


async def test_a_page_that_decodes_its_url_with_decode_uri_runs_the_payload(site) -> None:  # type: ignore[no-untyped-def]
    base, mgr = site
    lang = InjectableInput(url=f"{base}/lang/", method="GET", location=InputLocation.QUERY,
                           name="default", example_value="English")
    (found,) = await _dom_findings(mgr, [lang], [])
    assert (found.target_url, found.location) == (f"{base}/lang/", "query:default")


async def test_a_payload_the_server_wrote_is_not_dom_based(site) -> None:  # type: ignore[no-untyped-def]
    base, mgr = site
    echo, lang = (InjectableInput(url=f"{base}/{page}/", method="GET",
                                  location=InputLocation.QUERY, name=name)
                  for page, name in (("echo", "name"), ("lang", "default")))
    found = await _dom_findings(mgr, [echo, lang], [])
    assert [f.target_url for f in found] == [f"{base}/lang/"]


async def test_a_hash_route_parameter_is_a_source(site) -> None:  # type: ignore[no-untyped-def]
    base, mgr = site
    (found,) = await _dom_findings(mgr, [], [f"{base}/app/#/search?q=test"])
    assert (found.target_url, found.location) == (f"{base}/app/#/search", "route:q")


async def test_the_browser_crawl_searches_with_the_pages_search_box(site) -> None:  # type: ignore[no-untyped-def]
    from scanner.crawler import CrawlConfig, DynamicCrawler

    base, mgr = site
    result = await DynamicCrawler(mgr, CrawlConfig(max_depth=1, max_pages=5)).crawl(
        f"{base}/app/")
    assert f"{base}/app/#/search?q=test" in result.urls_visited
    assert f"{base}/app/#/about" in result.urls_visited


async def test_a_scan_without_js_rendering_still_runs_the_browser_checks(
        monkeypatch) -> None:  # type: ignore[no-untyped-def]
    pytest.importorskip("playwright")
    state = AppState(audit_path=None)
    record = state.create_scan("https://app.example.com/", active=True, dynamic=False)

    monkeypatch.setenv("DAST_BROWSER_CHECKS", "1")
    async with AsyncExitStack() as stack:
        assert await state._dom_renderer(record, stack) is not None
    assert not any("No browser was available" in w for w in state.coverage_warnings(record))

    # Turned off, the scan says which checks it did not run.
    monkeypatch.setenv("DAST_BROWSER_CHECKS", "0")
    async with AsyncExitStack() as stack:
        assert await state._dom_renderer(record, stack) is None
    (warned,) = [w for w in state.coverage_warnings(record) if "No browser was available" in w]
    assert "DOM-based XSS" in warned
