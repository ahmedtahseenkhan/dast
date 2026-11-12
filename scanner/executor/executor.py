"""Executor — sends probes through the scope-guarded HTTP engine.

This is the scanner-core implementation of the :class:`Prober` contract. It is the
only component that turns a detection layer's :class:`ProbeRequest` into real
network traffic, and it does so exclusively via :class:`GuardedHttpEngine`, so
every probe is scope- and authorization-checked. A transport error (timeout, reset)
is captured on the :class:`ProbeResult`; a scope violation is a bug and propagates.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from scanner.http_engine import GuardedHttpEngine
from scanner.scope import ScopeError
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult, merge_query


class Executor:
    def __init__(self, engine: GuardedHttpEngine) -> None:
        self._engine = engine

    def _cookie_header(self, url: str, override: dict[str, str]) -> str:
        """A ``Cookie`` header value merging ``override`` (the injected cookie) over
        the session jar's cookies for ``url``. Override entries come first and win a
        name clash; the remaining jar cookies (the authenticated session) follow, so
        the target still receives them and the scan stays logged in."""
        merged = dict(override)
        host = (urlsplit(url).hostname or "").lower()
        path = urlsplit(url).path or "/"
        for cookie in self._engine.cookies.jar:
            if cookie.name in merged:
                continue
            domain = (cookie.domain or "").lstrip(".").lower()
            if domain and not (host == domain or host.endswith("." + domain)):
                continue
            if not path.startswith(cookie.path or "/"):
                continue
            merged[cookie.name] = cookie.value or ""
        return "; ".join(f"{name}={value}" for name, value in merged.items())

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        url = merge_query(probe.url, probe.params)
        kwargs: dict[str, object] = {}
        if probe.data:
            kwargs["data"] = probe.data
        headers = dict(probe.headers)
        if probe.cookies:
            # COOKIE-input probe: build one ``Cookie`` header carrying the injected
            # cookie AND the session jar's other cookies for this URL, so an
            # authenticated scan does not log itself out by replacing the whole
            # header. The injected values win on a name clash. Set explicitly (rather
            # than via httpx's deprecated per-request ``cookies=``): httpx sends a
            # manual Cookie header verbatim without re-deriving it from the jar.
            headers["Cookie"] = self._cookie_header(url, probe.cookies)
        if headers:
            kwargs["headers"] = headers
        if probe.files:
            kwargs["files"] = probe.files
        if probe.content is not None:
            kwargs["content"] = probe.content

        loop = asyncio.get_event_loop()
        start = loop.time()
        try:
            resp = await self._engine.request(probe.method, url, **kwargs)
        except ScopeError as exc:
            # The scope gate blocked this probe *before* anything left the process
            # (safety preserved, and the refusal is in the audit log). Skip just this
            # probe and keep scanning — a single malformed/out-of-scope payload URL
            # must never abort the whole scan.
            return ProbeResult(
                request=probe, transaction=None, error=f"{type(exc).__name__}: {exc.reason}"
            )
        except Exception as exc:  # noqa: BLE001 — transport failures are data, not crashes
            return ProbeResult(
                request=probe, transaction=None, error=f"{type(exc).__name__}: {exc}"
            )

        # Time on the wire, not time spent here: the engine paces and backs off *inside*
        # request(), so the wall clock around it includes the scanner's own sleeps (up
        # to 60 s after a throttle). A timing check that compared those would read our
        # waiting as the server's — a held baseline made time-based detection blind, and
        # a held probe looked like a server-side delay. httpx records the send→response
        # time itself; fall back to the wall clock only when the transport did not.
        elapsed_ms = (loop.time() - start) * 1000.0
        try:
            wire = resp.elapsed.total_seconds() * 1000.0
            if wire > 0:
                elapsed_ms = wire
        except (RuntimeError, AttributeError):
            pass
        tx = HttpTransaction(
            method=probe.method,
            url=url,
            status_code=resp.status_code,
            response_headers={k.lower(): v for k, v in resp.headers.items()},
            text=resp.text,
            elapsed_ms=elapsed_ms,
            request_headers=dict(resp.request.headers) if resp.request is not None else {},
            request_body=None,
        )
        return ProbeResult(request=probe, transaction=tx)
