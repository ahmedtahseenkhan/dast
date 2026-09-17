"""Dynamic (JavaScript-rendering) crawler — Playwright, behind a feature flag.

The static crawler only sees server-rendered HTML, so it finds almost nothing on a
single-page app. This crawler drives a headless Chromium so client-side routes,
JS-injected links/forms, and XHR/fetch API calls all become discoverable inputs.

Scope is still absolute — but the browser, not our HTTP engine, makes the requests,
so enforcement moves to **request interception**: every request the page tries to
make (navigation AND every subresource: scripts, images, XHR) is checked, and
anything out of scope is aborted before it leaves. That means a rendered page can
never cause us to touch a third-party host, even for a tracker or CDN script.

The browser gets the *same session* as the HTTP engine, or it would crawl a
logged-in app as a stranger and get bounced to the login page — one rendered page
and nothing else. Three carriers, because SPAs pick different ones:
  * ``headers``       — static auth (``Authorization: Bearer …``, API keys),
  * ``cookies``       — the engine's jar after a form login / session-cookie reuse,
  * ``local_storage`` — seeded *before* any page script runs, because a token-based
    SPA reads ``localStorage`` in its router and redirects to /login before it
    would ever send the header we set.

Playwright is an optional dependency (``pip install '.[browser]' && playwright
install chromium``); importing it is lazy so the core product never requires it.
"""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Callable
from urllib.parse import parse_qsl, urldefrag, urlsplit

from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint, path_inputs
from scanner.scope import ScopeManager
from scanner.scope.egress import egress_refusal

from . import discovery
from .crawler import CrawlConfig, CrawlResult

_FETCHABLE_SCHEMES = {"http", "https"}
_CAPTURE_RESOURCE_TYPES = {"document", "xhr", "fetch"}
_BODY_METHODS = {"POST", "PUT", "PATCH"}
#: Bodies captured per crawl — an app polling an endpoint must not fill the input
#: list with duplicates (dedup handles identity; this bounds the parsing work).
_MAX_BODIES = 200

_FORM_EXTRACT_JS = """
() => Array.from(document.querySelectorAll('form')).map(f => ({
  action: f.action || location.href,
  method: (f.getAttribute('method') || 'GET').toUpperCase(),
  fields: Array.from(f.querySelectorAll('input,textarea,select'))
    .filter(el => el.name)
    .map(el => ({
      name: el.name,
      value: el.value || '',
      injectable: !['submit','button','image','reset'].includes((el.type||'').toLowerCase())
    }))
}))
"""


#: localStorage keys a token-based SPA is likely to read on boot. We seed the bearer
#: token under all of them because the key name is app-specific and unknowable from
#: the outside — the cost of an unused key is nil (the browser profile is discarded),
#: while missing the right one costs the entire authenticated crawl.
_TOKEN_STORAGE_KEYS = (
    "token", "accessToken", "access_token", "authToken", "auth_token", "jwt", "id_token",
)


def storage_seed_from_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Derive a localStorage seed from an ``Authorization: Bearer <token>`` header.

    Returns ``{}`` for Basic auth or a custom API-key header — those are sent as
    headers by the app too, so there is nothing a token-in-localStorage SPA needs.
    """
    for name, value in (headers or {}).items():
        if name.lower() != "authorization":
            continue
        scheme, _, token = value.partition(" ")
        if scheme.lower() == "bearer" and token.strip():
            return dict.fromkeys(_TOKEN_STORAGE_KEYS, token.strip())
    return {}


def playwright_cookies(jar, url: str) -> list[dict[str, str]]:  # type: ignore[no-untyped-def]
    """Convert an httpx cookie jar into Playwright's ``add_cookies`` format.

    Cookies without a domain (rare, but possible when set programmatically) are
    anchored to the seed URL so they are still sent.
    """
    host = urlsplit(url).hostname or ""
    out: list[dict[str, str]] = []
    for cookie in jar or []:
        entry = {"name": cookie.name, "value": cookie.value or ""}
        if cookie.domain:
            entry["domain"] = cookie.domain
            entry["path"] = cookie.path or "/"
        else:
            entry["domain"] = host
            entry["path"] = "/"
        out.append(entry)
    return out


class DynamicCrawler:
    def __init__(
        self,
        scope: ScopeManager,
        config: CrawlConfig | None = None,
        *,
        headers: dict[str, str] | None = None,
        cookies: list[dict[str, str]] | None = None,
        local_storage: dict[str, str] | None = None,
    ) -> None:
        self._scope = scope
        self._config = config or CrawlConfig()
        self._headers = headers or None
        self._cookies = cookies or None
        self._local_storage = local_storage or None

    def _allowed(self, url: str) -> bool:
        parts = urlsplit(url)
        if parts.scheme not in _FETCHABLE_SCHEMES:
            return False
        host = parts.hostname or ""
        # The browser makes its own connections, so the engine's wire gate never
        # sees them: apply scope, authorization AND the egress policy here.
        return (
            self._scope.evaluate(url).allowed
            and self._scope.is_authorized(host)
            and egress_refusal(host) is None
        )

    async def crawl(
        self,
        seed_url: str,
        *,
        on_page: Callable[[int, int], None] | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> CrawlResult:
        """Browser-driven crawl. ``on_page`` and ``should_stop`` behave exactly as
        on the static :class:`~scanner.crawler.crawler.Crawler` — progress reporting
        and early exit. They matter more here: every page costs a real navigation
        plus a settle delay, so a browser crawl is the slowest part of a scan."""
        try:
            from playwright.async_api import async_playwright
        except ImportError as exc:  # pragma: no cover - depends on optional install
            raise RuntimeError(
                "Dynamic crawling needs Playwright: pip install '.[browser]' && "
                "playwright install chromium"
            ) from exc

        result = CrawlResult(seed_url=seed_url)
        seen_inputs: set[tuple[str, str, str, str]] = set()
        visited: set[str] = set()
        discovered: set[str] = set()
        blocked_hosts: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(urldefrag(seed_url).url, 0)])

        def add_input(inp: InjectableInput) -> None:
            if inp.key not in seen_inputs:
                seen_inputs.add(inp.key)
                result.inputs.append(inp)

        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            context = await browser.new_context(
                ignore_https_errors=True,
                extra_http_headers=self._headers,
            )
            if self._cookies:
                await context.add_cookies(self._cookies)
            if self._local_storage:
                # Must run *before* the app's own scripts: a SPA router reads the
                # token on boot and redirects to /login if it isn't already there.
                await context.add_init_script(
                    "(() => { try { const kv = "
                    + json.dumps(self._local_storage)
                    + "; for (const k in kv) localStorage.setItem(k, kv[k]); }"
                    + " catch (e) {} })()"
                )

            bodies_seen = [0]

            async def route_handler(route) -> None:  # type: ignore[no-untyped-def]
                req = route.request
                if self._allowed(req.url):
                    # An in-scope XHR/fetch/navigation reveals endpoint params: the
                    # query string of a GET, the JSON or form body of a write.
                    if req.resource_type in _CAPTURE_RESOURCE_TYPES:
                        if req.method == "GET":
                            _capture_query_params(req.url, add_input)
                        elif req.method in _BODY_METHODS and bodies_seen[0] < _MAX_BODIES:
                            bodies_seen[0] += 1
                            for inp in _request_body_inputs(req):
                                add_input(inp)
                        for inp in path_inputs(req.url, req.method):
                            add_input(inp)
                    await route.continue_()
                else:
                    host = urlsplit(req.url).hostname or ""
                    if host and host not in blocked_hosts:
                        blocked_hosts.add(host)
                        result.skipped_out_of_scope += 1
                    await route.abort()

            await context.route("**/*", route_handler)
            page = await context.new_page()

            # Capture WebSocket endpoints the app opens. Checks are network-free and
            # cannot observe sockets, so the crawl records the URLs and the detection
            # side reasons about them. Only in-scope hosts are recorded.
            ws_seen: set[str] = set()

            def _on_websocket(ws) -> None:  # type: ignore[no-untyped-def]
                url = getattr(ws, "url", "") or ""
                host = urlsplit(url).hostname or ""
                if url and url not in ws_seen and host and self._scope.is_authorized(host):
                    ws_seen.add(url)
                    result.websockets.append(url)

            page.on("websocket", _on_websocket)

            try:
                while queue and result.pages_crawled < self._config.max_pages:
                    if should_stop is not None and should_stop():
                        break
                    url, depth = queue.popleft()
                    if url in visited:
                        continue
                    visited.add(url)
                    if not self._allowed(url):
                        continue
                    if not await self._visit(page, url):
                        continue

                    result.pages_crawled += 1
                    result.urls_visited.append(url)
                    if on_page is not None:
                        on_page(result.pages_crawled, self._config.max_pages)
                    _capture_query_params(page.url, add_input)
                    for inp in path_inputs(page.url, "GET"):
                        add_input(inp)
                    await self._extract_forms(page, add_input)
                    await self._enqueue_links(
                        page, visited, discovered, queue, depth, result, add_input
                    )
            finally:
                await browser.close()

        if self._config.emit_header_and_cookie_inputs:
            # Same synthesized header inputs as the static crawler, so a dynamic scan
            # probes the proxy/trust headers too. Cookies are not synthesized here:
            # the browser jar mixes the session we seeded with what the target set.
            endpoints: list[str] = []
            for url in result.urls_visited:
                endpoint = canonical_endpoint(url)
                if endpoint not in endpoints:
                    endpoints.append(endpoint)
            for endpoint in endpoints[: discovery.MAX_HEADER_ENDPOINTS]:
                for inp in discovery.header_inputs(endpoint, seed_url):
                    add_input(inp)
        return result

    async def _visit(self, page, url: str) -> bool:  # type: ignore[no-untyped-def]
        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=15000)
            await page.wait_for_timeout(400)  # let client-side JS run
            return True
        except Exception:  # noqa: BLE001 — a bad page must not kill the crawl
            return False

    async def _extract_forms(self, page, add_input) -> None:  # type: ignore[no-untyped-def]
        try:
            forms = await page.evaluate(_FORM_EXTRACT_JS)
        except Exception:  # noqa: BLE001
            return
        for form in forms or []:
            action = form.get("action") or page.url
            if not self._allowed(action):
                continue
            method = (form.get("method") or "GET").upper()
            location = InputLocation.BODY if method == "POST" else InputLocation.QUERY
            all_fields = {
                f["name"]: f.get("value") or "" for f in form.get("fields", []) if f.get("name")
            }
            for field in form.get("fields", []):
                name = field.get("name")
                if not name or not field.get("injectable"):
                    continue
                add_input(
                    InjectableInput(
                        url=canonical_endpoint(action),
                        method=method,
                        location=location,
                        name=name,
                        example_value=field.get("value") or "",
                        siblings={k: v for k, v in all_fields.items() if k != name},
                    )
                )

    async def _enqueue_links(  # type: ignore[no-untyped-def]
        self, page, visited, discovered, queue, depth, result, add_input
    ) -> None:
        try:
            hrefs = await page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
        except Exception:  # noqa: BLE001
            return
        for href in hrefs or []:
            target = urldefrag(href).url
            if urlsplit(target).scheme not in _FETCHABLE_SCHEMES:
                continue
            if target not in discovered:
                discovered.add(target)
                result.links_found += 1
            if not self._allowed(target):
                if target not in visited:
                    result.skipped_out_of_scope += 1
                    visited.add(target)
                continue
            # In-scope link: its query params and identifier segments are injectable
            # even if the depth/page budget stops us navigating to it.
            _capture_query_params(target, add_input)
            for inp in path_inputs(target, "GET"):
                add_input(inp)
            if depth < self._config.max_depth and target not in visited:
                queue.append((target, depth + 1))


def _capture_query_params(url: str, add_input) -> None:  # type: ignore[no-untyped-def]
    for name, value in parse_qsl(urlsplit(url).query):
        add_input(
            InjectableInput(
                url=canonical_endpoint(url),
                method="GET",
                location=InputLocation.QUERY,
                name=name,
                example_value=value,
            )
        )


def _request_body_inputs(req) -> list[InjectableInput]:  # type: ignore[no-untyped-def]
    """JSON_POINTER / BODY inputs for an intercepted write request. Playwright
    exposes the body as ``post_data`` (None when absent or binary); any parse
    problem yields no inputs rather than an exception inside the route handler,
    which would stall the navigation."""
    try:
        body = req.post_data
        headers = req.headers or {}
        content_type = headers.get("content-type", "") if isinstance(headers, dict) else ""
        return discovery.body_inputs(req.url, req.method, content_type, body)
    except Exception:  # noqa: BLE001
        return []
