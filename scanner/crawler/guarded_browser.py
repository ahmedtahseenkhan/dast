"""The only way the scanner launches a browser against a target.

A Playwright route is not a scope gate. It sees the first URL of a redirect chain and
waves the rest through, and never sees WebSockets, WebRTC, or requests it cannot tie
to a page (a worker's redirect). A crawl followed a 302 out of scope and took the
operator's Authorization header along. So two layers sit beneath the routes:

* **URL gate.** A browser-level CDP Fetch handler judges every HTTP request, each
  redirect hop included, on scheme, host, port and path (exclusions too).
* **Connection gate.** The browser's only way to the network is a SOCKS proxy in this
  process. It connects to in-scope host:port pairs alone, resolving and pinning the
  address like the HTTP engine, and so also covers WebSockets, preconnects and DNS
  rebinding. WebRTC may not send UDP around it.
* **WebSocket gate.** The proxy sees a socket's host and port, never its path, so an
  excluded path (``/ws/admin``) or a scan's narrower scope would still be opened. Every
  context the browser creates routes its pages' WebSockets: one the URL gate would
  refuse is closed in the page before it reaches the server. (A worker's socket is
  not a page's; the connection gate still holds it to in-scope host:port pairs.)

One exception, to both gates: a page's scripts, stylesheets and fonts from a fixed
list of public library CDNs, GET only and without the target's credentials (see
scanner.crawler.library_cdns). Without it most pages do not run in the crawl.

Callers keep their routes for what they record; enforcement does not depend on them.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Callable, Coroutine
from contextlib import suppress
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from scanner.scope import ScopeManager, egress_refusal, egress_refusal_resolved, origin_of
from scanner.scope.egress import pinned_address
from scanner.websocket import http_twin

from . import library_cdns

_CONNECT_TIMEOUT_S = 15.0
#: Schemes with nothing on the wire.
_LOCAL_SCHEMES = frozenset({"data", "blob", "about"})
_NO_DIRECT_UDP = (
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
)
_SOCKS_OK = b"\x05\x00\x00\x01" + bytes(6)
_SOCKS_REFUSED = b"\x05\x02\x00\x01" + bytes(6)
_SOCKS_FAILED = b"\x05\x04\x00\x01" + bytes(6)


def browser_may_fetch(scope: ScopeManager, url: str) -> bool:
    """Whether a browser the scanner drives may send this request.

    The browser makes its own connections, so the engine's wire gate never sees
    them: scope, authorization and the egress policy are all applied here.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return False
    if parts.scheme not in {"http", "https"}:
        return False
    return (
        scope.evaluate(url).allowed
        and scope.is_authorized(host)
        and egress_refusal(host) is None
    )


@dataclass(frozen=True)
class Refusal:
    """A request the URL gate stopped, one no route was given the chance to."""

    url: str
    method: str
    resource: str  # as Playwright names resource types
    headers: dict[str, str]


class _Tasks:
    def __init__(self) -> None:
        self._running: set[asyncio.Task] = set()

    def start(self, coro: Coroutine[Any, Any, None]) -> None:
        task = asyncio.ensure_future(coro)
        self._running.add(task)
        task.add_done_callback(self._running.discard)

    async def cancel(self) -> None:
        running = list(self._running)
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)


class _ScopeProxy:
    """A loopback SOCKS5 proxy that connects only where the scan may go."""

    def __init__(self, scope: ScopeManager) -> None:
        self._scope = scope
        self._tasks = _Tasks()
        self._server: asyncio.Server | None = None

    async def start(self) -> str:
        self._server = await asyncio.start_server(
            lambda reader, writer: self._tasks.start(self._serve(reader, writer)),
            "127.0.0.1", 0,
        )
        return f"socks5://127.0.0.1:{self._server.sockets[0].getsockname()[1]}"

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
        await self._tasks.cancel()

    async def _address(self, host: str, port: int) -> str | None:
        """Where to connect for ``host:port``, or None to refuse. The scheme and the
        path are the URL gate's to judge; a tunnel does not show them. A library CDN
        is reachable on 443; what may be fetched from it is the URL gate's call."""
        in_scope = self._scope.is_authorized(host) and any(
            rule.host_matches(host) and port in rule.effective_ports()
            for rule in self._scope.config.rules
        )
        if not in_scope and not library_cdns.library_host(host, port):
            return None
        if await egress_refusal_resolved(host):
            return None
        return await pinned_address(host) or host

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream: asyncio.StreamWriter | None = None
        try:
            version, count = await reader.readexactly(2)
            if version != 5:
                return
            await reader.readexactly(count)
            writer.write(b"\x05\x00")  # no authentication
            await writer.drain()
            _, command, _, kind = await reader.readexactly(4)
            if kind == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif kind == 3:
                size = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(size)).decode("ascii")
            elif kind == 4:
                host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
            else:
                return
            host = host.lower().rstrip(".")
            port = int.from_bytes(await reader.readexactly(2), "big")
            address = await self._address(host, port) if command == 1 else None
            if address is None:
                writer.write(_SOCKS_REFUSED)
                await writer.drain()
                return
            try:
                far, upstream = await asyncio.wait_for(
                    asyncio.open_connection(address, port), _CONNECT_TIMEOUT_S
                )
            except (OSError, TimeoutError):
                writer.write(_SOCKS_FAILED)
                await writer.drain()
                return
            writer.write(_SOCKS_OK)
            await writer.drain()
            await asyncio.gather(_pump(reader, upstream), _pump(far, writer))
        except (OSError, ValueError, asyncio.IncompleteReadError):
            pass  # a connection the browser dropped, or not SOCKS at all
        finally:
            for end in (writer, upstream):
                if end is not None:
                    end.close()


async def _pump(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
    try:
        while data := await source.read(65536):
            sink.write(data)
            await sink.drain()
        if sink.can_write_eof():
            sink.write_eof()
    except OSError:
        sink.close()


class GuardedBrowser:
    """Chromium behind both gates. ``browser`` is the Playwright browser."""

    def __init__(
        self, scope: ScopeManager, on_refused: Callable[[Refusal], None] | None = None
    ) -> None:
        self._scope = scope
        self._on_refused = on_refused
        self._proxy = _ScopeProxy(scope)
        self._tasks = _Tasks()
        self._audited: set[str] = set()
        self._cdp: Any = None
        self.browser: Any = None
        #: Library CDNs this browser loaded from (scanner.crawler.library_cdns).
        self.library_hosts: set[str] = set()

    async def start(self, playwright: Any) -> GuardedBrowser:
        try:
            server = await self._proxy.start()
            self.browser = await playwright.chromium.launch(
                headless=True,
                # <-loopback>: without it Chromium goes direct to localhost, which is
                # the scanner itself.
                proxy={"server": server, "bypass": "<-loopback>"},
                args=list(_NO_DIRECT_UDP),
            )
            self._gate_websockets()
            self._cdp = await self.browser.new_browser_cdp_session()
            self._cdp.on("Fetch.requestPaused", lambda e: self._tasks.start(self._judge(e)))
            # Before any context exists: it applies to network stacks created after it.
            await self._cdp.send(
                "Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}
            )
        except BaseException:
            await self.close()  # never hand out a browser with half a gate
            raise
        return self

    def _gate_websockets(self) -> None:
        """Make every context this browser creates refuse out-of-scope WebSockets.

        Installed on ``browser.new_context`` itself, so no caller can open a context
        without it."""
        new_context = self.browser.new_context
        refused = self._refuses_socket

        async def gated_context(*args: Any, **kwargs: Any) -> Any:
            context = await new_context(*args, **kwargs)
            try:
                await context.route_web_socket(refused, self._close_socket)
            except BaseException:
                await context.close()  # never hand out a context without the gate
                raise
            return context

        self.browser.new_context = gated_context

    def _refuses_socket(self, url: str) -> bool:
        return not browser_may_fetch(self._scope, http_twin(url))

    async def _close_socket(self, ws: Any) -> None:
        # Not connected to the server: closing it here means nothing was sent.
        self._report(Refusal(http_twin(ws.url), "GET", "websocket", {}))
        with suppress(Exception):
            await ws.close(code=1008, reason="blocked by scope")

    async def close(self) -> None:
        try:
            if self.browser is not None:
                await self.browser.close()
        finally:
            await self._tasks.cancel()
            await self._proxy.close()

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def __aenter__(self) -> GuardedBrowser:
        return self

    async def _judge(self, event: dict) -> None:
        refusal: Refusal | None = None
        try:
            request = event["request"]
            url = request["url"]
            if url.split(":", 1)[0] in _LOCAL_SCHEMES or browser_may_fetch(self._scope, url):
                await self._cdp.send("Fetch.continueRequest", {"requestId": event["requestId"]})
                return
            headers = {k.lower(): v for k, v in (request.get("headers") or {}).items()}
            method = request.get("method") or "GET"
            resource = (event.get("resourceType") or "other").lower()
            if library_cdns.library_request(url, method, resource):
                await self._cdp.send("Fetch.continueRequest", {
                    "requestId": event["requestId"],
                    "headers": [{"name": k, "value": v}
                                for k, v in library_cdns.library_headers(headers).items()],
                })
                self._library_used(url)
                return
            if method == "OPTIONS" and headers.get("access-control-request-method"):
                # A preflight stands for the request it asks about.
                method, resource = headers["access-control-request-method"], "fetch"
            refusal = Refusal(url, method.upper(), resource, headers)
            await self._fail(event)
        except Exception:  # noqa: BLE001 — cannot judge it, so it does not go out
            await self._fail(event)
        if refusal is not None:
            self._report(refusal)

    async def _fail(self, event: dict) -> None:
        with suppress(Exception):  # already cancelled, or the browser has gone
            await self._cdp.send(
                "Fetch.failRequest",
                {"requestId": event["requestId"], "errorReason": "BlockedByClient"},
            )

    def _library_used(self, url: str) -> None:
        host = urlsplit(url).hostname or ""
        if host and host not in self.library_hosts:
            self.library_hosts.add(host)
            self._scope.audit.record(
                "request.library_cdn", target=host, url=origin_of(url),
                reason="page_library_loaded",
            )

    def _report(self, refusal: Refusal) -> None:
        origin = origin_of(refusal.url)
        if origin not in self._audited and len(self._audited) < 200:
            self._audited.add(origin)
            # The origin only: a redirect's query often carries a code or a token.
            self._scope.audit.record(
                "request.blocked", target=urlsplit(refusal.url).hostname, url=origin,
                reason="browser_request_refused",
            )
        if self._on_refused is not None:
            self._on_refused(refusal)
