"""Phase-4 client-side checks: sensitive data in client storage (#74) and
postMessage origin validation (#76). Tested with a fake renderer, so no browser is
needed — same approach as the DOM-XSS test."""

from __future__ import annotations

import pytest

from detection.checks import ClientStorageCheck, PostMessageCheck

PAGE = "https://app.example.com/app"


class _FakeRenderer:
    def __init__(self, storage=None, pm_fires: bool = False) -> None:
        self._storage = storage or {}
        self._pm_fires = pm_fires

    async def read_storage(self, url: str) -> dict[str, str]:
        return dict(self._storage)

    async def probe_postmessage(self, url: str, sentinel: str) -> bool:
        return self._pm_fires


# ------------------------------------------------------------- #74 client storage
async def test_secret_in_local_storage_flagged() -> None:
    renderer = _FakeRenderer(
        storage={
            "local:authToken": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.aGVsbG8sc2ln",  # JWT
            "local:theme": "dark",
        }
    )
    fs = await ClientStorageCheck(renderer).run([], [PAGE], prober=None)
    assert len(fs) >= 1
    assert fs[0].check_id == "sensitive-data-in-client-storage"


async def test_aws_key_in_session_storage_flagged() -> None:
    renderer = _FakeRenderer(storage={"session:cfg": "key=AKIAIOSFODNN7EXAMPLE more"})
    fs = await ClientStorageCheck(renderer).run([], [PAGE], prober=None)
    assert any(f.check_id == "sensitive-data-in-client-storage" for f in fs)


async def test_benign_storage_not_flagged() -> None:
    renderer = _FakeRenderer(storage={"local:theme": "dark", "local:lang": "en"})
    fs = await ClientStorageCheck(renderer).run([], [PAGE], prober=None)
    assert fs == []


async def test_client_storage_noop_without_renderer() -> None:
    assert await ClientStorageCheck(None).run([], [PAGE], prober=None) == []


# ------------------------------------------------------------- #76 postMessage
async def test_postmessage_unsafe_handler_flagged() -> None:
    fs = await PostMessageCheck(_FakeRenderer(pm_fires=True)).run([], [PAGE], prober=None)
    assert len(fs) == 1
    assert fs[0].check_id == "postmessage-no-origin-validation"


async def test_postmessage_safe_handler_not_flagged() -> None:
    fs = await PostMessageCheck(_FakeRenderer(pm_fires=False)).run([], [PAGE], prober=None)
    assert fs == []


async def test_postmessage_noop_without_renderer() -> None:
    assert await PostMessageCheck(None).run([], [PAGE], prober=None) == []


# ---------------------------------------- the scanner's own token is not the app's storage
async def test_a_token_the_scanner_planted_is_not_reported_as_the_apps() -> None:
    """A bearer-token scan copies its token into localStorage under guessed keys so a
    token-in-storage SPA is signed in. Read back, those copies were "JWT exposed in
    client storage" (occurrences: 7, one per key) on a contracts app that keeps its
    token in memory (owner review, 2026-11-23). A token the app writes itself is still
    found."""
    import http.server
    import threading

    pytest.importorskip("playwright")
    from scanner.crawler.dom_probe import PlaywrightDomRenderer
    from scanner.crawler.dynamic import SessionSeed, storage_seed_from_headers
    from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule

    jwt = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsImV4cCI6OTk5OTk5OTk5OX0"
           ".c2lnbmF0dXJlLXZhbHVlLXRoYXQtaXMtbG9uZw")
    own = jwt.replace("YWxpY2", "Ym9iIi")  # a different token the app stores itself

    class Pages(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            script = (f"<script>localStorage.setItem('session', '{own}')</script>"
                      if self.path == "/stores" else "")
            body = f"<html><body>app{script}</body></html>".encode()
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:  # type: ignore[no-untyped-def]
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Pages)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_port
    scope = ScopeManager(ScopeConfig(rules=(ScopeRule(
        host="127.0.0.1", schemes=frozenset({"http"}), ports=frozenset({port})),)),
        audit=AuditLog())
    scope.authorize("127.0.0.1", authorized_by="t")
    headers = {"Authorization": f"Bearer {jwt}"}
    renderer = PlaywrightDomRenderer(scope, session=SessionSeed(
        headers=headers, local_storage=storage_seed_from_headers(headers)))
    try:
        check = ClientStorageCheck(renderer)
        memory_only = await check.run([], [f"http://127.0.0.1:{port}/"], None)
        stores = await check.run([], [f"http://127.0.0.1:{port}/stores"], None)
    finally:
        await renderer.aclose()
        server.shutdown()
        server.server_close()
    assert memory_only == []
    assert [f.evidence["matched"] for f in stores] == ["JSON Web Token exposed in response"]
    assert stores[0].evidence["storage_finding"]["occurrences"] == 1
