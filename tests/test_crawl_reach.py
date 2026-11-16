"""What the crawl reaches on a hash-routed app (proof run, Juice Shop, 2026-11-16).

A browser-mode scan of Juice Shop crawled 2 pages and tested two endpoints. The
browser crawler stripped every fragment, so ``#/login``, ``#/about`` … were all "/";
both crawlers dropped a query parameter with a blank value, so the app's own call
``/rest/products/search?q=`` gave no input and its SQL injection was never tested;
and Socket.IO's per-connection ``sid`` became an input (read as a session id in the
URL) and part of the cleartext-WebSocket finding's URL, which was new in every scan.
The browser crawl did not read robots.txt or the sitemap, and directory listing was
checked at seven fixed folders, with no signature for Express's ``serve-index``, so
the ``/ftp/`` listing robots.txt names was never reported.
"""

from __future__ import annotations

import functools
import http.server
import threading
from pathlib import Path

import httpx
import pytest
import respx

import api.state as apistate
import recon.cloud_storage as cloud
from api.state import AppState
from detection.checks import ServerConfigCheck
from detection.checks.server_config import listing_candidates
from scanner.crawler import CrawlConfig, Crawler
from scanner.crawler.discovery import query_inputs
from scanner.crawler.dynamic import crawl_target
from scanner.http_engine import GuardedHttpEngine
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult
from scanner.websocket import unencrypted_ws

SOCKET = "ws://app.example.com/socket.io/?EIO=4&transport=websocket&sid="


def _names(url: str) -> list[tuple[str, str]]:
    return [(i.name, i.example_value) for i in query_inputs(url)]


def test_a_blank_query_value_is_still_an_input() -> None:
    assert _names("https://app.example.com/rest/products/search?q=") == [("q", "")]
    assert _names("https://app.example.com/list?page=2&filter=") == [("page", "2"),
                                                                       ("filter", "")]


def test_a_transport_librarys_polling_request_is_not_the_apps_input() -> None:
    assert _names("https://app.example.com/socket.io/?EIO=4&transport=polling&sid=Ab1") == []
    assert _names("https://app.example.com/signalr/connect?transport=longPolling"
                  "&connectionToken=xyz") == []
    assert _names("https://app.example.com/hub/negotiate?negotiateVersion=1") == []


def test_a_route_fragment_is_a_page_and_an_anchor_is_not() -> None:
    assert crawl_target("https://app.example.com/#/about") == "https://app.example.com/#/about"
    assert crawl_target("https://app.example.com/#!/login") == "https://app.example.com/#!/login"
    assert crawl_target("https://app.example.com/docs#install") == "https://app.example.com/docs"
    assert crawl_target("https://app.example.com/a?b=1") == "https://app.example.com/a?b=1"


def test_a_socket_is_one_finding_whatever_its_connection_id() -> None:
    (weak,) = unencrypted_ws([SOCKET + "tdJvxtWN", SOCKET + "iXAS45-q"])
    assert weak.url == "ws://app.example.com/socket.io/"


@respx.mock
async def test_the_static_crawler_keeps_a_blank_parameter(manager) -> None:  # type: ignore[no-untyped-def]
    respx.get("https://app.example.com/").mock(return_value=httpx.Response(
        200, headers={"content-type": "text/html"},
        text='<html><a href="/search?q=">Search</a></html>'))
    respx.get(url__regex=r"https://app\.example\.com/search.*").mock(
        return_value=httpx.Response(200, headers={"content-type": "text/html"}, text="ok"))
    manager.authorize("app.example.com", authorized_by="tester@corp")
    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=1, max_pages=3)).crawl(
            "https://app.example.com/")
    assert ("q", "") in {(i.name, i.example_value) for i in result.inputs}


# --------------------------------------------------------- directory listing
SERVE_INDEX = ("<!DOCTYPE html><html><head><title>listing directory /ftp/</title></head>"
               "<body><ul id='files'><li><a href='/ftp/acquisitions.md'>acquisitions.md</a>"
               "</li></ul></body></html>")


def test_listing_is_checked_in_the_folders_robots_and_the_crawl_name() -> None:
    dirs = listing_candidates("https://app.example.com/",
                              ["https://app.example.com/ftp/legal.md",
                               "https://app.example.com/rest/products/search",
                               "https://cdn.example.net/lib/x.js"],
                              ["/ftp", "/private/*", "/notes.txt", "/admin/"])
    assert {"ftp/", "admin/", "rest/", "rest/products/"} <= set(dirs)
    assert dirs[:2] == ["", "uploads/"]                       # the fixed set leads
    assert not [d for d in dirs if d.startswith(("private", "lib", "notes"))]


class _Site:
    """robots.txt names /ftp; /ftp/ is an Express serve-index listing; else 404."""

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        path = probe.url.split("app.example.com", 1)[1]
        status, ctype, body = {
            "/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /ftp\n"),
            "/ftp/": (200, "text/html", SERVE_INDEX),
        }.get(path, (404, "text/html", "not found"))
        return ProbeResult(probe, HttpTransaction("GET", probe.url, status,
                                                  {"content-type": ctype}, body, 1.0))


async def test_a_serve_index_listing_in_a_robots_folder_is_reported() -> None:
    found = await ServerConfigCheck().scan("https://app.example.com/", [], _Site())
    assert [f.target_url for f in found if f.check_id == "directory-listing"] == [
        "https://app.example.com/ftp/"]


async def test_a_private_bucket_the_app_loads_from_is_not_a_note(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def probe(host, *, referenced=()):  # type: ignore[no-untyped-def]
        return [cloud.BucketFinding("s3", "github-cloud", "https://github-cloud.s3.amazonaws.com/",
                                    "present", "denied listing", referenced=True)]

    monkeypatch.setattr(apistate, "probe_cloud_storage", probe)
    record = apistate.ScanRecord(id="s1", target="www.acme.com", seed_url="https://www.acme.com/")
    assert await AppState(audit_path=None)._cloud_storage_findings(record) == []


# ------------------------------------------------------------ real browser
ROUTED = """<!doctype html><html><body>
<nav><a href="#/products">Products</a> <a href="#/about">About</a> <a href="#top">Top</a></nav>
<main id="view"></main>
<script>
  function render() {
    const view = document.getElementById('view');
    if (location.hash === '#/products') {
      view.innerHTML = "<a href='/api/items?id=7'>item</a>";
      fetch('/api/search?q=');
    } else if (location.hash === '#/about') {
      view.innerHTML = "<p>about</p>";
    } else {
      view.innerHTML = "<p>home</p>";
    }
  }
  window.addEventListener('hashchange', render);
  render();
</script>
</body></html>"""


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D401, ANN002
        pass


@pytest.fixture
def routed_site(tmp_path: Path):  # type: ignore[no-untyped-def]
    (tmp_path / "index.html").write_text(ROUTED)
    (tmp_path / "robots.txt").write_text("User-agent: *\nDisallow: /files/\n")
    (tmp_path / "files").mkdir()
    (tmp_path / "files" / "notes.txt").write_text("x")
    handler = functools.partial(_Quiet, directory=str(tmp_path))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()


async def test_the_browser_crawl_visits_each_route_of_a_hash_routed_app(routed_site) -> None:  # type: ignore[no-untyped-def]
    pytest.importorskip("playwright")
    from scanner.crawler import DynamicCrawler

    port = routed_site
    rule = ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({port}))
    mgr = ScopeManager(ScopeConfig(rules=(rule,)), audit=AuditLog())
    mgr.authorize("localhost", authorized_by="tester@corp")
    base = f"http://localhost:{port}/"
    result = await DynamicCrawler(mgr, CrawlConfig(max_depth=1, max_pages=5)).crawl(base)

    # Each route, and the folder robots.txt names (the browser crawl never read it).
    assert set(result.urls_visited) == {base, base + "#/products", base + "#/about",
                                        base + "files/"}
    inputs = {(i.url.rsplit("/", 2)[-1], i.name, i.example_value) for i in result.inputs}
    assert ("search", "q", "") in inputs   # the route's own call, blank value kept
    assert ("items", "id", "7") in inputs  # a link only the route renders
