"""Playwright-backed DOM renderer for the DOM-XSS check.

Loads a URL in headless Chromium with a ``__dastdom`` binding exposed; the DOM-XSS
payloads call that binding, so a fired call is browser-proof that the injected
script executed. Scope is enforced by request interception — every request the page
makes is aborted unless in scope — so a rendered page can never touch a third party.

Playwright is an optional dependency (``pip install '.[browser]' && playwright
install chromium``); the import is lazy so nothing here loads it until a DOM scan
actually runs. ``available()`` lets callers skip DOM XSS gracefully when it's absent.
"""

from __future__ import annotations

from scanner.scope import ScopeManager


def available() -> bool:
    try:
        import playwright.async_api  # noqa: F401
    except Exception:  # noqa: BLE001
        return False
    return True


class PlaywrightDomRenderer:
    def __init__(self, scope: ScopeManager, timeout_ms: int = 8000) -> None:
        self._scope = scope
        self._timeout = timeout_ms
        self._pw = None
        self._browser = None

    async def _ensure(self) -> None:
        if self._browser is None:
            from playwright.async_api import async_playwright

            self._pw = await async_playwright().start()
            self._browser = await self._pw.chromium.launch()

    def _in_scope(self, url: str) -> bool:
        from urllib.parse import urlsplit

        try:
            decision = self._scope.evaluate(url)
        except Exception:  # noqa: BLE001
            return False
        return decision.allowed and self._scope.is_authorized(urlsplit(url).hostname or "")

    async def probe(self, url: str, sentinel: str) -> bool:
        if not self._in_scope(url):
            return False
        await self._ensure()
        fired = {"hit": False}
        context = await self._browser.new_context()  # type: ignore[union-attr]
        page = await context.new_page()

        async def _record(token: str) -> None:
            if token == sentinel:
                fired["hit"] = True

        await page.expose_function("__dastdom", _record)

        async def _guard(route):  # type: ignore[no-untyped-def]
            if self._in_scope(route.request.url):
                await route.continue_()
            else:
                await route.abort()

        await page.route("**/*", _guard)
        try:
            await page.goto(url, wait_until="load", timeout=self._timeout)
            await page.wait_for_timeout(300)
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
        context = await self._browser.new_context()  # type: ignore[union-attr]
        page = await context.new_page()
        await page.route("**/*", self._scope_guard)
        out: dict[str, str] = {}
        try:
            await page.goto(url, wait_until="load", timeout=self._timeout)
            await page.wait_for_timeout(200)
            for kind in ("localStorage", "sessionStorage"):
                entries = await page.evaluate(
                    f"Object.fromEntries(Object.entries(window.{kind}))"
                )
                prefix = "local" if kind == "localStorage" else "session"
                for k, v in (entries or {}).items():
                    out[f"{prefix}:{k}"] = str(v)
        except Exception:  # noqa: BLE001 — a nav/eval error is just "no data"
            pass
        finally:
            await context.close()
        return out

    async def probe_postmessage(self, url: str, sentinel: str) -> bool:
        """Load ``url``, dispatch a cross-origin postMessage whose payload calls the
        sentinel binding, and report whether the page's handler fired it (#76)."""
        if not self._in_scope(url):
            return False
        await self._ensure()
        fired = {"hit": False}
        context = await self._browser.new_context()  # type: ignore[union-attr]
        page = await context.new_page()

        async def _record(token: str) -> None:
            if token == sentinel:
                fired["hit"] = True

        await page.expose_function("__dastpm", _record)
        await page.route("**/*", self._scope_guard)
        try:
            await page.goto(url, wait_until="load", timeout=self._timeout)
            # A handler that writes message data into a sink without an origin check
            # will execute this; one that validates origin ignores our foreign message.
            payload = (
                f"<img src=x onerror=\"window.__dastpm&&window.__dastpm('{sentinel}')\">"
            )
            await page.evaluate(
                "(p) => window.postMessage(p, '*')", payload
            )
            await page.wait_for_timeout(300)
        except Exception:  # noqa: BLE001
            pass
        finally:
            await context.close()
        return fired["hit"]

    async def _scope_guard(self, route):  # type: ignore[no-untyped-def]
        if self._in_scope(route.request.url):
            await route.continue_()
        else:
            await route.abort()

    async def aclose(self) -> None:
        if self._browser is not None:
            await self._browser.close()
        if self._pw is not None:
            await self._pw.stop()
