"""Playwright-backed DOM renderer for the DOM-XSS check.

Loads a URL in headless Chromium with a ``__dastdom`` binding exposed; the DOM-XSS
payloads call that binding, so a fired call is browser-proof that the injected
script executed. Scope is enforced beneath the page by
:mod:`scanner.crawler.guarded_browser` — redirects, popups, workers and sockets
included — so a rendered page can never touch a third party.

Playwright is an optional dependency (``pip install '.[browser]' && playwright
install chromium``); the import is lazy so nothing here loads it until a DOM scan
actually runs. ``available()`` lets callers skip DOM XSS gracefully when it's absent.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable
from typing import TYPE_CHECKING

from scanner.scope import ScopeManager

from . import library_cdns
from .guarded_browser import GuardedBrowser, browser_may_fetch

#: The origin the postMessage probe sends from. ``.invalid`` never resolves (RFC 6761);
#: the browser is answered from a route, so nothing is ever sent there.
FOREIGN_ORIGIN = "https://dast-postmessage-origin.invalid"

if TYPE_CHECKING:
    from scanner.crawler.dynamic import SessionSeed


def available() -> bool:
    try:
        import playwright.async_api  # noqa: F401
    except Exception:  # noqa: BLE001
        return False
    return True


class PlaywrightDomRenderer:
    def __init__(self, scope: ScopeManager, timeout_ms: int = 8000, *,
                 session: SessionSeed | None = None,
                 not_pages: Iterable[str] = ()) -> None:
        """``session``: the scan's browser session. Every page renders inside it,
        so an authenticated SPA shows the DOM checks its pages, not its login
        screen (each probe used a fresh, signed-out context).

        ``not_pages``: the app's API calls (JSON the crawl saw its script fetch).
        A browser shows them as text and runs no script of theirs, so rendering one
        tests nothing and spends a probe slot a page could have had."""
        from scanner.inputs import canonical_endpoint

        self._not_pages = frozenset(canonical_endpoint(u) for u in not_pages)
        self._scope = scope
        self._timeout = timeout_ms
        self._session = session
        self._pw = None
        self._guarded = None
        self._browser = None
        self._starting: asyncio.Lock | None = None

    async def _context(self):  # type: ignore[no-untyped-def]
        from scanner.crawler.dynamic import SessionSeed, open_session_context

        return await open_session_context(self._browser, self._session or SessionSeed())

    async def _load(self, page, url: str, *, stable: bool = False) -> None:  # type: ignore[no-untyped-def]
        """Open ``url`` and wait as the crawl does (network idle, capped short for a
        probe), instead of a fixed 200-300 ms after "load"."""
        from scanner.crawler.dynamic import _settle

        await page.goto(url, wait_until="load", timeout=self._timeout)
        await _settle(page, idle_ms=2_000, stable=stable)

    async def _ensure(self) -> None:
        # The browser checks load several pages at once (detection/checks/_browser.py):
        # the first of them launches the browser, the others wait for it rather than
        # each launching their own.
        if self._browser is not None:
            return
        if self._starting is None:
            self._starting = asyncio.Lock()
        async with self._starting:
            if self._browser is None:
                from playwright.async_api import async_playwright

                self._pw = await async_playwright().start()
                self._guarded = await GuardedBrowser(self._scope).start(self._pw)
                self._browser = self._guarded.browser

    def _in_scope(self, url: str) -> bool:
        return browser_may_fetch(self._scope, url) and self.renders_page(url)

    def renders_page(self, url: str) -> bool:
        """Whether ``url`` is a page with script to test, not one of the app's API
        calls. The DOM checks skip the rest before spending a probe on them."""
        from scanner.inputs import canonical_endpoint

        return canonical_endpoint(url) not in self._not_pages

    async def probe(self, url: str, sentinel: str) -> bool:
        if not self._in_scope(url):
            return False
        await self._ensure()
        fired = {"hit": False}
        context = await self._context()
        page = await context.new_page()

        async def _record(token: str) -> None:
            if token == sentinel:
                fired["hit"] = True

        await page.expose_function("__dastdom", _record)

        async def _guard(route):  # type: ignore[no-untyped-def]
            await self._scope_guard(route)

        await page.route("**/*", _guard)
        try:
            await self._load(page, url)
        except Exception:  # noqa: BLE001 — a nav error is just "no execution"
            pass
        finally:
            await context.close()
        return fired["hit"]

    async def read_storage(self, url: str) -> dict[str, str]:
        """Load ``url`` and return local/sessionStorage as ``local:key``/``session:key``
        → value. Used by the client-storage secret scan (#74)."""
        if not self._in_scope(url):
            return {}
        await self._ensure()
        context = await self._context()
        page = await context.new_page()
        await page.route("**/*", self._scope_guard)
        out: dict[str, str] = {}
        try:
            await self._load(page, url, stable=True)  # storage is written after the app boots
            for kind in ("localStorage", "sessionStorage"):
                entries = await page.evaluate(
                    f"Object.fromEntries(Object.entries(window.{kind}))"
                )
                prefix = "local" if kind == "localStorage" else "session"
                for k, v in (entries or {}).items():
                    out[f"{prefix}:{k}"] = str(v)
            # What the scanner put there itself is not the app's storage. A bearer-token
            # scan copies its token into localStorage under guessed keys, so an SPA that
            # keeps it there is signed in; read back, those copies were reported as "JWT
            # exposed in client storage" (occurrences: 7, one per key) on an app that
            # holds its token in memory. A planted key the app has overwritten, and
            # anything a recorded browser session brought, are the app's and stay.
            planted = (self._session.local_storage if self._session else None) or {}
            for key, value in planted.items():
                if out.get(f"local:{key}") == value:
                    del out[f"local:{key}"]
        except Exception:  # noqa: BLE001 — a nav/eval error is just "no data"
            pass
        finally:
            await context.close()
        return out

    async def probe_postmessage(self, url: str, sentinel: str) -> bool:
        """Load ``url``, post it a message from another origin whose payload calls the
        sentinel binding, and report whether the page's handler fired it (#76).

        The message comes from a hidden frame on :data:`FOREIGN_ORIGIN`, which the
        browser serves from here and never requests. It used to be posted by the page
        itself, so ``event.origin`` was the page's own origin and a handler that checks
        it correctly still fired: the finding described a cross-origin test that was
        never run (checks-config-passive-recon.md). A page whose policy forbids the
        frame is simply not flagged."""
        if not self._in_scope(url):
            return False
        await self._ensure()
        fired = {"hit": False}
        context = await self._context()
        page = await context.new_page()

        async def _record(token: str) -> None:
            if token == sentinel:
                fired["hit"] = True

        await page.expose_function("__dastpm", _record)
        await page.route("**/*", self._scope_guard)
        # A handler that writes message data into a sink without an origin check runs
        # this; one that validates origin ignores the foreign frame's message.
        payload = f"<img src=x onerror=\"window.__dastpm&&window.__dastpm('{sentinel}')\">"
        sender = (f"<!doctype html><script>parent.postMessage({json.dumps(payload)}, '*')"
                  "</script>")

        async def _foreign(route):  # type: ignore[no-untyped-def]
            await route.fulfill(status=200, content_type="text/html", body=sender)

        # Registered after the scope guard, so it answers first: no request leaves.
        await page.route(f"{FOREIGN_ORIGIN}/**", _foreign)
        try:
            # An app registers its message listener once it has booted.
            await self._load(page, url, stable=True)
            await page.evaluate(
                "(src) => { const f = document.createElement('iframe');"
                " f.style.display = 'none'; f.src = src; document.body.appendChild(f); }",
                f"{FOREIGN_ORIGIN}/sender",
            )
            await page.wait_for_timeout(800)
        except Exception:  # noqa: BLE001
            pass
        finally:
            await context.close()
        return fired["hit"]

    async def _scope_guard(self, route):  # type: ignore[no-untyped-def]
        req = route.request
        if self._in_scope(req.url):
            await route.continue_()
        elif library_cdns.library_request(req.url, req.method, req.resource_type):
            # The page's own libraries (jQuery from a CDN): without them its sinks
            # never run. GET only, no credentials — see scanner.crawler.library_cdns.
            await route.continue_(headers=library_cdns.library_headers(req.headers))
        else:
            await route.abort()

    async def aclose(self) -> None:
        if self._guarded is not None:
            await self._guarded.close()
        if self._pw is not None:
            await self._pw.stop()
