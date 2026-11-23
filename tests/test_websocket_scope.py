"""WebSockets are held to scope like any other request.

The browser's connection gate sees a socket's host and port, never its path, so a
page could open ``/ws/admin`` on an in-scope port although scope excluded it. And
the scanner's own Cross-Site WebSocket Hijacking probe checked only that the host was
authorized: not the port, not path exclusions, not the scan's own origins, not the
egress policy."""

from __future__ import annotations

import asyncio
import http.server
import threading

import pytest

from api.state import AppState
from scanner.scope import AuditLog, ScanScope, ScopeConfig, ScopeManager, ScopeRule
from scanner.websocket import http_twin


def test_a_socket_is_judged_as_its_handshake() -> None:
    assert http_twin("ws://h:8080/live?x=1#f") == "http://h:8080/live?x=1"
    assert http_twin("wss://h/socket") == "https://h/socket"


async def _ws_server(paths: list[str]):  # type: ignore[no-untyped-def]
    websockets = pytest.importorskip("websockets")

    async def handler(conn) -> None:  # type: ignore[no-untyped-def]
        paths.append(conn.request.path)
        await conn.close()

    return await websockets.serve(handler, "127.0.0.1", 0)


def _serve_page(html: str):  # type: ignore[no-untyped-def]
    raw = html.encode()

    class Page(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a) -> None:  # type: ignore[no-untyped-def]
            pass

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


async def test_the_browser_opens_no_socket_scope_refuses() -> None:
    pytest.importorskip("playwright")
    from playwright.async_api import async_playwright

    from scanner.crawler.guarded_browser import GuardedBrowser

    paths: list[str] = []
    ws = await _ws_server(paths)
    other = await _ws_server(paths)
    port, other_port = ws.sockets[0].getsockname()[1], other.sockets[0].getsockname()[1]
    page_server = _serve_page(f"""<script>
      for (const u of ["ws://127.0.0.1:{port}/ok", "ws://127.0.0.1:{port}/admin/ws",
                       "ws://127.0.0.1:{other_port}/other"]) {{
        try {{ new WebSocket(u) }} catch (e) {{}}
      }}
    </script>""")
    page_port = page_server.server_port
    try:
        base = ScopeManager(ScopeConfig(rules=(ScopeRule(
            host="127.0.0.1", schemes=frozenset({"http"}),
            ports=frozenset({page_port, port, other_port}), exclude_paths=(r"^/admin",),
        ),)), audit=AuditLog())
        base.authorize("127.0.0.1", authorized_by="t")
        # This scan: the page and the socket port, not the other app's port.
        scope = ScanScope(base, [f"http://127.0.0.1:{page_port}", f"http://127.0.0.1:{port}"])
        async with async_playwright() as pw:
            guarded = await GuardedBrowser(scope).start(pw)
            try:
                context = await guarded.browser.new_context()
                page = await context.new_page()
                await page.goto(f"http://127.0.0.1:{page_port}/")
                await page.wait_for_timeout(1500)
            finally:
                await guarded.close()
        assert paths == ["/ok"]
        refused = {e.detail.get("url") for e in base.audit.find("request.blocked")}
        assert f"http://127.0.0.1:{port}" in refused  # the excluded path, by origin
    finally:
        page_server.shutdown()
        page_server.server_close()
        for server in (ws, other):
            server.close()
            await server.wait_closed()


async def test_the_hijacking_probe_goes_through_the_scan_scope() -> None:
    paths: list[str] = []
    ws = await _ws_server(paths)
    port = ws.sockets[0].getsockname()[1]
    try:
        state = AppState(audit_path=None)
        state.set_scope_config(ScopeConfig(rules=(ScopeRule(
            host="127.0.0.1", schemes=frozenset({"http"}), ports=frozenset({port, 1}),
            exclude_paths=(r"^/admin",),
        ),)))
        state.authorize("127.0.0.1", authorized_by="t")
        record = state.create_scan(f"http://127.0.0.1:{port}/", active=True)
        record.discovered_websockets = [
            f"ws://127.0.0.1:{port}/admin/ws",  # excluded path
            f"ws://127.0.0.1:{port}/live",      # allowed: probed
        ]

        async def body(r) -> None:  # type: ignore[no-untyped-def]
            r.result = {"ids": [f.check_id for f in await state._websocket_findings(r)]}

        state._run_scan = body  # type: ignore[method-assign]
        await state.run_scan(record)
        assert paths == ["/live"]
        assert "websocket-no-origin-validation" in record.result["ids"]

        # Another scan of the same host, started on another port: the socket port is
        # authorized and in global scope, but not this scan's.
        paths.clear()
        record2 = state.create_scan("http://127.0.0.1:1/", active=True)
        record2.discovered_websockets = [f"ws://127.0.0.1:{port}/live"]
        state._run_scan = body  # type: ignore[method-assign]
        await state.run_scan(record2)
        assert paths == []
    finally:
        ws.close()
        await ws.wait_closed()
        await asyncio.sleep(0)


async def test_the_pdf_browser_fetches_only_the_logo() -> None:
    pytest.importorskip("playwright")
    from reports.pdf_report import html_to_pdf

    seen: list[str] = []

    class Site(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a) -> None:  # type: ignore[no-untyped-def]
            pass

        def do_GET(self) -> None:
            seen.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "image/gif")
            self.end_headers()
            self.wfile.write(b"GIF89a")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        html = (f'<img src="{base}/logo.gif"><img src="{base}/evidence-ping">'
                f'<link rel="stylesheet" href="{base}/x.css">')
        pdf = await html_to_pdf(html, logo_url=f"{base}/logo.gif")
        assert pdf.startswith(b"%PDF")
        assert seen == ["/logo.gif"]
        seen.clear()
        await html_to_pdf(html)
        assert seen == []
    finally:
        server.shutdown()
        server.server_close()
