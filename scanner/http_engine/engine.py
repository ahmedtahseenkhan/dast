"""GuardedHttpEngine — the only sanctioned way to reach the network.

Phase 1 guarantee (unchanged): it is impossible to send an out-of-scope or
unauthorized request. ``ScopeManager.guard(url)`` runs before every public call
*and* on the actual outgoing ``httpx.Request`` via an event hook, so even a
followed redirect is gated at the wire.

Phase 2 additions:
  * session/cookie persistence across requests (httpx cookie jar, exposed);
  * custom default headers;
  * ``post()`` (needed for form login and, later, form-based probes);
  * **per-host** rate limiting (a slow target must not starve a fast one, and one
    host must not be hammered because another is idle);
  * a ``scope`` accessor so higher layers (crawler, authenticator) share the gate.

Rate limiting and concurrency caps remain ON by default — a safeguard, not a knob.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
from types import TracebackType
from urllib.parse import urlsplit

import httpx

from scanner.scope import ScopeManager


class GuardedHttpEngine:
    def __init__(
        self,
        scope: ScopeManager,
        *,
        max_concurrency: int = 5,
        per_host_interval_seconds: float = 0.1,
        timeout: float = 15.0,
        follow_redirects: bool = False,
        headers: dict[str, str] | None = None,
        verify_tls: bool = False,
    ) -> None:
        self._scope = scope
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._per_host_interval = per_host_interval_seconds
        self._host_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._host_last_sent: dict[str, float] = {}
        # TLS verification is OFF by default: scan targets (test/staging/appliances)
        # routinely present self-signed, expired, or hostname-mismatched certificates,
        # and a scanner that refuses them cannot do its job — Burp, ZAP, Nikto and
        # Nessus all skip target-cert verification for the same reason. An untrusted
        # cert is reported as a *finding* instead of aborting the scan.
        self._client = httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=follow_redirects,
            headers=headers or {},
            verify=verify_tls,
            event_hooks={"request": [self._on_request]},
        )

    @property
    def scope(self) -> ScopeManager:
        return self._scope

    @property
    def cookies(self) -> httpx.Cookies:
        """The live session cookie jar (populated by login, reused on later requests)."""
        return self._client.cookies

    def set_default_header(self, name: str, value: str) -> None:
        """Set a default header sent on every subsequent request.

        Used by OAuth2 auth to install (and later refresh) the bearer token on the
        engine, so a token acquired or renewed mid-scan applies to every probe
        without threading it through each call site.
        """
        self._client.headers[name] = value

    async def _on_request(self, request: httpx.Request) -> None:
        # Wire-level gate: fires for the initial request AND any redirect httpx
        # follows. Raising here aborts the send before bytes leave.
        self._scope.guard(str(request.url))

    async def _throttle(self, host: str) -> None:
        # One clock per host so hosts don't interfere with each other's pacing.
        async with self._host_locks[host]:
            loop = asyncio.get_event_loop()
            last = self._host_last_sent.get(host, 0.0)
            wait = self._per_host_interval - (loop.time() - last)
            if wait > 0:
                await asyncio.sleep(wait)
            self._host_last_sent[host] = loop.time()

    async def request(self, method: str, url: str, **kwargs: object) -> httpx.Response:
        # Pre-flight gate: refuse before acquiring a slot or building a request.
        self._scope.guard(url)
        host = (urlsplit(url).hostname or "").lower()
        async with self._semaphore:
            await self._throttle(host)
            return await self._client.request(method, url, **kwargs)  # type: ignore[arg-type]

    async def get(self, url: str, **kwargs: object) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str, **kwargs: object) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)

    async def post(self, url: str, **kwargs: object) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> GuardedHttpEngine:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()
