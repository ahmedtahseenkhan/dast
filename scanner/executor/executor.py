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

from scanner.http_engine import GuardedHttpEngine, host_domain
from scanner.scope import ScopeError
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult, merge_query

#: Cap on the request body kept for the report. The evidence layer truncates again
#: for display; this only bounds what a single transaction holds in memory.
_MAX_CAPTURED_BODY = 8192


def _sent_body(resp: object) -> str | None:
    """The request body httpx actually sent, decoded for the report, or None.

    Captured, not left blank: the proving transaction is what the report's "HTTP
    request" box and the ``curl`` reproduction are built from, and a transaction with
    no body made every POST/JSON/XML finding reproduce as a bodyless request —
    ``content-length: 103`` in the headers, nothing to send (a real blind SQL
    injection in a form field, client engagement 2026-11-30). A binary body (a file
    upload) is left out: it does not decode, and the file-upload check keeps its own
    evidence."""
    request = getattr(resp, "request", None)
    if request is None:
        return None
    try:
        raw = request.content  # already read for a non-streaming request
    except Exception:  # noqa: BLE001 — a streaming/unavailable body is just "no body"
        return None
    if not raw:
        return None
    try:
        return raw[:_MAX_CAPTURED_BODY].decode("utf-8")
    except UnicodeDecodeError:
        return None  # binary (e.g. a multipart file upload)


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
            domain = host_domain(cookie.domain or "", host)
            if domain and not (host == domain or host.endswith("." + domain)):
                continue
            if not path.startswith(cookie.path or "/"):
                continue
            merged[cookie.name] = cookie.value or ""
        return "; ".join(f"{name}={value}" for name, value in merged.items())

    async def _send(self, method: str, url: str, kwargs: dict, saved: list | None):  # type: ignore[no-untyped-def]
        """Send through the engine; with ``saved``, restore the jar afterwards, error
        or not."""
        try:
            return await self._engine.request(method, url, **kwargs)
        finally:
            if saved is not None:
                jar = self._engine.cookies.jar
                jar.clear()
                for cookie in saved:
                    jar.set_cookie(cookie)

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
        if probe.meta.get("timeout"):
            # A longer wait than the engine's default, for the resend of a probe that
            # got no answer the first time (detection/retry.py).
            kwargs["timeout"] = float(probe.meta["timeout"])

        # A probe that sends its own cookie or credential must not change the scan's
        # session. Its response carries whatever the server gives a caller with that
        # bad cookie — Laravel a fresh, anonymous laravel-session — and the client
        # stored it in the scan's jar over the signed-in one, so the *next* ordinary
        # request was signed out (three sign-outs in one scan of a clean Laravel app,
        # precision suite 2026-11-22). Put the jar back as it was.
        own_credential = bool(probe.cookies) or any(
            name.lower() in ("cookie", "authorization") for name in probe.headers)
        saved = list(self._engine.cookies.jar) if own_credential else None

        loop = asyncio.get_event_loop()
        start = loop.time()
        try:
            resp = await self._send(probe.method, url, kwargs, saved)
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
            request_body=_sent_body(resp),
        )
        return ProbeResult(request=probe, transaction=tx)


class FreshSessionProber:
    """A prober that starts every request from a brand-new session: it clears its
    engine's cookie jar before each send, so the server mints a fresh session
    identifier and a fresh per-session anti-CSRF token each time.

    For the checks that must compare a value *across independent sessions* — session
    identifier predictability (``session-token-quality``) and a static/global
    anti-CSRF token (``static-csrf-token``). Reading a value twice inside ONE reused
    session only re-observes the per-session value the framework issues by design
    (Laravel's 40-char session id, one CSRF token per session), which is not a
    weakness — that is the false positive this exists to avoid.

    It MUST own its engine, never the authenticated scan's: clearing the shared jar
    would log the scan out. Same ScopeManager, so every request is gated as usual.
    """

    def __init__(self, engine: GuardedHttpEngine) -> None:
        self._engine = engine
        self._inner = Executor(engine)

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self._engine.cookies.clear()
        return await self._inner.send(probe)
