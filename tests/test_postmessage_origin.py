"""The postMessage probe sends from another origin (checks-config-passive-recon.md).

It posted the message from the page's own window, so ``event.origin`` was the page's
origin and a handler that checks it correctly still fired: the finding said "a
cross-origin postMessage was acted on" of a test that was never run. A local server
and a real headless Chromium; skipped if Playwright or its browser isn't installed.
"""

from __future__ import annotations

import http.server
import threading

import pytest

pytest.importorskip("playwright")

from scanner.crawler.dom_probe import PlaywrightDomRenderer  # noqa: E402
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule  # noqa: E402

_SINK = "document.body.insertAdjacentHTML('beforeend', String(e.data));"
PAGES = {
    "/unchecked": f"<script>addEventListener('message', (e) => {{ {_SINK} }});</script>",
    "/checked": ("<script>addEventListener('message', (e) => {"
                 f" if (e.origin !== location.origin) return; {_SINK} }});</script>"),
}


@pytest.fixture
def site():  # type: ignore[no-untyped-def]
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: ANN002
            pass

        def do_GET(self) -> None:  # noqa: N802
            body = ("<!doctype html><html><body>"
                    + PAGES.get(self.path, "") + "</body></html>").encode()
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()


async def _probe(port: int, path: str) -> bool:
    rule = ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({port}))
    mgr = ScopeManager(ScopeConfig(rules=(rule,)), audit=AuditLog())
    mgr.authorize("localhost", authorized_by="tester@corp")
    renderer = PlaywrightDomRenderer(mgr)
    try:
        return await renderer.probe_postmessage(f"http://localhost:{port}{path}",
                                                "dastpm0123456789")
    finally:
        await renderer.aclose()


async def test_a_handler_without_an_origin_check_is_driven_from_another_origin(site) -> None:  # type: ignore[no-untyped-def]
    assert await _probe(site, "/unchecked") is True


async def test_a_handler_that_checks_the_origin_is_not_flagged(site) -> None:  # type: ignore[no-untyped-def]
    assert await _probe(site, "/checked") is False
