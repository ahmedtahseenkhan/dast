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
and nothing else. Four carriers, because SPAs pick different ones:
  * ``headers``       — static auth (``Authorization: Bearer …``, API keys),
  * ``cookies``       — the engine's jar after a form login / session-cookie reuse,
  * ``local_storage`` — seeded *before* any page script runs, because a token-based
    SPA reads ``localStorage`` in its router and redirects to /login before it
    would ever send the header we set,
  * ``storage_state`` — a whole browser session (cookies with their real flags,
    localStorage, sessionStorage) from a browser login or one a person recorded:
    the only carrier for an app whose session is an HttpOnly cookie plus a
    "signed in" marker the page checks for itself.

What the app does with that session flows back: the cookies it holds at the end of
the crawl (a refreshed session) and the auth headers it sent to its own API, so the
active pass that follows is as logged in as the browser was.

Playwright is an optional dependency (``pip install '.[browser]' && playwright
install chromium``); importing it is lazy so the core product never requires it.
"""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urldefrag, urljoin, urlsplit

from scanner import formfill
from scanner.http_engine.engine import host_domain
from scanner.inputs import (
    InjectableInput,
    InputLocation,
    canonical_endpoint,
    path_inputs,
    template_url,
)
from scanner.scope import ScopeManager
from scanner.scope.blocked import (
    fixable_by_adding_origin,
    looks_like_app_api,
    note_linked_origin,
    origin_of,
    same_site,
)
from scanner.stack import StackObserver
from scanner.storage_refs import bucket_refs

from . import discovery, library_cdns
from .crawler import _TEMPLATE_SAMPLES, CrawlConfig, CrawlResult
from .guarded_browser import GuardedBrowser, Refusal, browser_may_fetch
from .page_signals import detect_challenge

_FETCHABLE_SCHEMES = {"http", "https"}

#: How long a rendered page may take to go quiet before its links are read. An app
#: shell that draws its navigation only after its own API calls return (session
#: check, feature flags) shows a "Loading…" placeholder with no links until then; a
#: fixed short delay read that placeholder whenever the API was a little slow, so the
#: same scan found 26 pages one run and 2 the next. Capped, because a page that polls
#: or streams never goes idle.
_NETWORK_IDLE_TIMEOUT_MS = 6000
#: After the network settles, React and friends still need a tick to paint.
_POST_IDLE_MS = 250
#: Network idle is not rendered: hydration is CPU time with no traffic, so idle can
#: fire between the bundle loading and the app's first API call, and a client-side
#: redirect lands after it (scan-reproducibility V2). The page is read once its
#: links, form fields and text stop changing between two samples and nothing says
#: "Loading", up to this long.
_STABLE_SAMPLE_MS = 300
_STABLE_CAP_MS = 10_000

_STABLE_JS = """() => {
  const b = document.body;
  if (!b) return [0, 0, 0, true];
  const text = b.innerText || '';
  const busy = !!document.querySelector('[aria-busy="true"]');
  const loading = busy || (text.length < 400 && /\\bloading\\b|loading…|please wait/i.test(text));
  return [document.querySelectorAll('a[href]').length,
          document.querySelectorAll('input,select,textarea').length, text.length, loading];
}"""


async def _settle(page, *, idle_ms: int = _NETWORK_IDLE_TIMEOUT_MS,  # type: ignore[no-untyped-def]
                  stable: bool = True) -> None:
    """Wait for client-side rendering to finish: the network goes idle (no request
    for 500 ms, Playwright's definition), bounded by ``idle_ms``; then, with
    ``stable``, until the content stops changing (see ``_STABLE_CAP_MS``). Timing
    out is normal for a polling page and is not an error. The crawl, the browser
    login and the DOM renderer all wait with this."""
    try:
        await page.wait_for_load_state("networkidle", timeout=idle_ms)
    except Exception:  # noqa: BLE001 — still busy at the cap: read what is there
        pass
    try:
        await page.wait_for_timeout(_POST_IDLE_MS)
    except Exception:  # noqa: BLE001 — the page closed under us
        return
    if stable:
        await _until_stable(page)


async def _until_stable(page) -> None:  # type: ignore[no-untyped-def]
    waited = 0
    previous = None
    try:
        while True:
            sample = await page.evaluate(_STABLE_JS)
            if not isinstance(sample, list) or len(sample) != 4:
                return  # not a page this can read; carry on as before
            if previous is not None and sample[:3] == previous[:3] and not sample[3]:
                return
            if waited >= _STABLE_CAP_MS:
                return
            previous = sample
            await page.wait_for_timeout(_STABLE_SAMPLE_MS)
            waited += _STABLE_SAMPLE_MS
    except Exception:  # noqa: BLE001 — the page navigated or closed: read what is there
        return


_CAPTURE_RESOURCE_TYPES = {"document", "xhr", "fetch"}
_BODY_METHODS = {"POST", "PUT", "PATCH"}
#: Bodies captured per crawl — an app polling an endpoint must not fill the input
#: list with duplicates (dedup handles identity; this bounds the parsing work).
_MAX_BODIES = 200
#: Endpoints kept from an API on another origin, one per route template.
_MAX_API_ENDPOINTS = 200
_MAX_BLOCKED_ORIGINS = 20
_MAX_FETCH_HOPS = 6  # redirects followed for robots.txt and sitemaps

_FORM_EXTRACT_JS = """
() => Array.from(document.querySelectorAll('form')).map(f => ({
  action: f.action || location.href,
  method: (f.getAttribute('method') || 'GET').toUpperCase(),
  // No address of its own: the page's script sends it (see _SCRIPT_SUBMIT_JS).
  scripted: (() => { const a = (f.getAttribute('action') || '').trim();
                     return a === '' || a === '#' || /^javascript:/i.test(a); })(),
  fields: Array.from(f.querySelectorAll('input,textarea,select'))
    .filter(el => el.name)
    .map(el => {
      const tag = el.tagName.toLowerCase();
      const type = tag === 'input' ? (el.type || 'text').toLowerCase() : tag;
      const lab = (el.id && document.querySelector('label[for="' + CSS.escape(el.id) + '"]'))
        || el.closest('label');
      const a = (k) => el.getAttribute(k);
      return {
        name: el.name,
        type: type,
        // The page's own default, not what the browser auto-filled.
        value: tag === 'select' ? '' : (tag === 'textarea' ? el.defaultValue : (a('value') || '')),
        checked: !!el.defaultChecked,
        id: el.id || null, placeholder: a('placeholder'), autocomplete: a('autocomplete'),
        pattern: a('pattern'), min: a('min'), max: a('max'), step: a('step'),
        minlength: a('minlength'), maxlength: a('maxlength'),
        label: lab ? lab.textContent.replace(/\\s+/g, ' ').trim().slice(0, 80) : null,
        options: tag === 'select' ? Array.from(el.options).map(o => o.value) : null,
        selected: tag === 'select'
          ? (Array.from(el.options).find(o => o.defaultSelected) || {}).value || null : null,
        injectable: !['submit','button','image','reset'].includes(type)
      };
    })
}))
"""


#: Type ``term`` into the page's first search box not yet searched and press Enter;
#: return the box's signature (null when there is none). A box is a text input that
#: is, or sits in, something named for search: Juice Shop's has no name, id or label,
#: only its container (``app-mat-search-bar#searchQuery``). The events are dispatched,
#: not typed, so a box that opens only when its icon is clicked works too; none of
#: them submits a form (a synthetic Enter does not).
_SEARCH_JS = r"""
([term, done]) => {
  const searchy = /search|query/i;
  const named = (n) => [n.tagName, n.id, typeof n.className === 'string' ? n.className : '',
    n.getAttribute('role'), n.getAttribute('aria-label'), n.getAttribute('name'),
    n.getAttribute('placeholder')].filter(Boolean).join(' ');
  for (const el of document.querySelectorAll('input')) {
    const type = (el.getAttribute('type') || 'text').toLowerCase();
    if (!['text', 'search'].includes(type) || el.disabled || el.readOnly) continue;
    let hit = type === 'search' || /^(q|s|query|search|keyword)$/i.test(el.name || '');
    const path = [];
    for (let n = el, i = 0; n && i < 4; n = n.parentElement, i++) {
      hit = hit || searchy.test(named(n));
      path.push(n.tagName + (n.id ? '#' + n.id : '') + (n.name ? '[' + n.name + ']' : ''));
    }
    const sig = path.join('<');
    if (!hit || done.includes(sig)) continue;
    el.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, term);
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
    for (const t of ['keydown', 'keypress', 'keyup'])
      el.dispatchEvent(new KeyboardEvent(t, {key: 'Enter', code: 'Enter', keyCode: 13,
                                             which: 13, bubbles: true}));
    return sig;
  }
  return null;
}
"""
_SEARCH_TERM = "test"

#: Fill form ``index`` with ``values`` and submit it the way a person does, so the
#: page's own submit handler runs. Returns whether the form was found.
_SCRIPT_SUBMIT_JS = r"""
([index, values]) => {
  const f = document.querySelectorAll('form')[index];
  if (!f) return false;
  const skip = ['hidden', 'checkbox', 'radio', 'file', 'submit', 'button', 'image', 'reset'];
  for (const el of f.querySelectorAll('input,textarea,select')) {
    if (!el.name || !(el.name in values) || el.disabled) continue;
    if (el.tagName === 'INPUT' && skip.includes((el.type || 'text').toLowerCase())) continue;
    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype
      : el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, values[el.name]);
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
  }
  // requestSubmit runs validation and fires 'submit' as a click would; a form our
  // values do not satisfy gets the event directly, which handlers see the same way.
  if (typeof f.requestSubmit === 'function' && f.checkValidity()) f.requestSubmit();
  else f.dispatchEvent(new Event('submit', {bubbles: true, cancelable: true}));
  return true;
}
"""
#: Script-run forms submitted per crawl, and how long each may take to send.
_MAX_SCRIPT_FORMS = 20
_SCRIPT_SUBMIT_IDLE_MS = 2_000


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
            # ``localhost.local`` in the jar is ``localhost`` to a browser.
            entry["domain"] = host_domain(cookie.domain, host)
            entry["path"] = cookie.path or "/"
        else:
            entry["domain"] = host
            entry["path"] = "/"
        out.append(entry)
    return out


@dataclass(frozen=True)
class SessionSeed:
    """What a browser context needs to be signed in as the scan is (the module
    docstring has why there are four carriers)."""

    headers: dict[str, str] | None = None
    cookies: list[dict[str, str]] | None = None
    local_storage: dict[str, str] | None = None
    storage_state: dict | None = None
    session_storage: dict[str, dict[str, str]] | None = None


async def open_session_context(browser, seed: SessionSeed):  # type: ignore[no-untyped-def]
    """A new browser context carrying ``seed``'s session. The crawl and the DOM
    renderer both open theirs here, so a DOM check renders the page signed in, as
    the crawl saw it, not the login screen (scan-reproducibility V13)."""
    context = await browser.new_context(
        ignore_https_errors=True,
        extra_http_headers=seed.headers or None,
        storage_state=seed.storage_state or None,
    )
    if seed.cookies:
        # The browser's own copy of a cookie (from storage_state) keeps its real
        # flags; the engine's lossy copy of the same name would replace it, and a
        # ``__Host-`` cookie without Secure is refused outright.
        native = {c.get("name") for c in (seed.storage_state or {}).get("cookies", [])}
        for cookie in seed.cookies:
            if cookie.get("name") in native:
                continue
            try:
                await context.add_cookies([cookie])
            except Exception:  # noqa: BLE001 — one bad cookie must not end the crawl
                continue
    if seed.session_storage:
        await context.add_init_script(
            "(() => { try { const all = "
            + json.dumps(seed.session_storage)
            + "; const kv = all[location.origin] || {};"
            + " for (const k in kv) if (sessionStorage.getItem(k) === null)"
            + " sessionStorage.setItem(k, kv[k]); } catch (e) {} })()"
        )
    if seed.local_storage:
        # Must run *before* the app's own scripts: a SPA router reads the token on
        # boot and redirects to /login if it isn't already there.
        await context.add_init_script(
            "(() => { try { const kv = "
            + json.dumps(seed.local_storage)
            + "; for (const k in kv) localStorage.setItem(k, kv[k]); }"
            + " catch (e) {} })()"
        )
    return context


class DynamicCrawler:
    def __init__(
        self,
        scope: ScopeManager,
        config: CrawlConfig | None = None,
        *,
        headers: dict[str, str] | None = None,
        cookies: list[dict[str, str]] | None = None,
        local_storage: dict[str, str] | None = None,
        storage_state: dict | None = None,
        session_storage: dict[str, dict[str, str]] | None = None,
        start_urls: list[str] | None = None,
    ) -> None:
        """``start_urls`` are crawled alongside the seed, at depth 0: the page a
        login landed on, which an app that keeps its login form at ``/`` is the only
        way into once signed in."""
        self._scope = scope
        self._config = config or CrawlConfig()
        self._headers = headers or None
        self._cookies = cookies or None
        self._local_storage = local_storage or None
        self._storage_state = storage_state or None
        self._session_storage = session_storage or None
        self._start_urls = [u for u in (start_urls or []) if u]

    def _allowed(self, url: str) -> bool:
        return browser_may_fetch(self._scope, url)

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
        blocked_origins: dict[str, None] = {}
        blocked_redirects: dict[str, None] = {}
        refused_document = [False]  # during the visit under way
        seed_origin = origin_of(seed_url)
        api_routes: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(crawl_target(seed_url), 0)])
        for extra in self._start_urls:
            if crawl_target(extra) != crawl_target(seed_url):
                queue.append((crawl_target(extra), 0))
        stack = StackObserver()  # technology signals from the pages the browser loads
        storage: set[str] = set()  # cloud buckets the rendered pages refer to
        template_fetches: dict[str, int] = {}
        collapsed: set[str] = set()
        seeded = False
        searched: set[str] = set()  # search boxes already tried (a top bar is on every page)
        self._last_status: int | None = None
        # While a script-run form is being submitted, every request is read for its
        # endpoint and fields and then aborted: the crawl learns where the form goes
        # without ever sending it (no login attempt, no sign-up, no message posted).
        holding: list = [False, 0]  # [holding now, requests held so far]
        self._scripted_forms: list[tuple[int, dict[str, str], str]] = []
        submitted_forms: set[str] = set()

        def add_input(inp: InjectableInput) -> None:
            if inp.key not in seen_inputs:
                seen_inputs.add(inp.key)
                result.inputs.append(inp)

        def on_refused(refusal: Refusal) -> None:
            # What no route is shown: a redirect hop, mostly.
            if refusal.resource == "document":
                refused_document[0] = True
            host = urlsplit(refusal.url).hostname or ""
            if host and host not in blocked_hosts:
                blocked_hosts.add(host)
                result.skipped_out_of_scope += 1
            if not fixable_by_adding_origin(self._scope, refusal.url):
                return
            origin = origin_of(refusal.url)
            if refusal.resource == "document":
                # The seed's own redirect (to https, to www) whatever its domain.
                if (
                    not result.pages_crawled or same_site(refusal.url, seed_url)
                ) and len(blocked_redirects) < _MAX_BLOCKED_ORIGINS:
                    blocked_redirects[origin] = None
            elif (
                refusal.resource in {"xhr", "fetch"}
                and len(blocked_origins) < _MAX_BLOCKED_ORIGINS
                and looks_like_app_api(refusal.url, seed_url, refusal.headers)
            ):
                blocked_origins[origin] = None

        async with (
            async_playwright() as pw,
            await GuardedBrowser(self._scope, on_refused).start(pw) as guarded,
        ):
            browser = guarded.browser
            context = await open_session_context(browser, SessionSeed(
                headers=self._headers, cookies=self._cookies,
                local_storage=self._local_storage, storage_state=self._storage_state,
                session_storage=self._session_storage,
            ))

            bodies_seen = [0]

            async def route_handler(route) -> None:  # type: ignore[no-untyped-def]
                req = route.request
                if self._allowed(req.url):
                    # An in-scope XHR/fetch/navigation reveals endpoint params: the
                    # query string of a GET, the JSON or form body of a write.
                    if req.resource_type in _CAPTURE_RESOURCE_TYPES:
                        if req.resource_type != "document":
                            # The app's own API calls carry its session the way the
                            # app sends it; the active pass replays those headers.
                            try:
                                result.app_headers.update(
                                    _replayable(req.headers or {})
                                )
                            except Exception:  # noqa: BLE001
                                pass
                        if req.method == "GET":
                            _capture_query_params(req.url, add_input)
                            # An API on another origin is never visited as a page, so
                            # its calls are the only place its endpoints appear.
                            if (
                                req.resource_type != "document"
                                and len(api_routes) < _MAX_API_ENDPOINTS
                                and origin_of(req.url) not in {"", seed_origin}
                                and not self._excluded(req.url)
                            ):
                                route_key = template_url(canonical_endpoint(req.url))
                                if route_key not in api_routes:
                                    api_routes.add(route_key)
                                    result.api_endpoints.append(req.url)
                                    for inp in path_inputs(req.url, "GET"):
                                        add_input(inp)
                        elif req.method in _BODY_METHODS and bodies_seen[0] < _MAX_BODIES:
                            bodies_seen[0] += 1
                            for inp in _request_body_inputs(req):
                                add_input(inp)
                        for inp in path_inputs(req.url, req.method):
                            add_input(inp)
                    if holding[0]:
                        holding[1] += 1
                        await route.abort()  # read, never sent (see ``holding``)
                    else:
                        await route.continue_()
                elif not holding[0] and library_cdns.library_request(
                        req.url, req.method, req.resource_type):
                    await route.continue_(
                        headers=library_cdns.library_headers(req.headers))
                else:
                    host = urlsplit(req.url).hostname or ""
                    if host and host not in blocked_hosts:
                        blocked_hosts.add(host)
                        result.skipped_out_of_scope += 1
                    if (
                        req.resource_type in {"xhr", "fetch"}
                        and len(blocked_origins) < _MAX_BLOCKED_ORIGINS
                        and fixable_by_adding_origin(self._scope, req.url)
                        and looks_like_app_api(req.url, seed_url, req.headers or {})
                    ):
                        blocked_origins[origin_of(req.url)] = None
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
                    template = template_url(canonical_endpoint(url))
                    templated = (self._config.collapse_templates
                                 and template != canonical_endpoint(url))
                    if templated and template_fetches.get(template, 0) >= _TEMPLATE_SAMPLES:
                        # Enough records of this route already rendered (/risks/101,
                        # /risks/102, …): keep its inputs, spend no page budget on it.
                        collapsed.add(template)
                        _capture_query_params(url, add_input)
                        for inp in path_inputs(url, "GET"):
                            add_input(inp)
                        continue
                    if templated:
                        template_fetches[template] = template_fetches.get(template, 0) + 1
                    refused_document[0] = False
                    visited_ok, headers = await self._visit(page, url)
                    if not visited_ok:
                        if not refused_document[0]:
                            result.pages_failed += 1  # counted: its links were never seen
                        # A fresh tab: Chromium commits a failed navigation's error
                        # page late, and that cancels whatever the tab loads next.
                        spent, page = page, await context.new_page()
                        page.on("websocket", _on_websocket)
                        await spent.close()
                        continue
                    if result.pages_crawled < 20:
                        try:
                            body = await page.content()
                        except Exception:  # noqa: BLE001
                            body = ""
                        stack.observe(headers, body)
                        storage |= bucket_refs(body)
                        if result.pages_crawled == 0:
                            # The browser shows a WAF's challenge page like any other,
                            # so the static crawler's check runs here too: it was never
                            # set in browser mode, and the scan reported findings about
                            # the interstitial (scan-reproducibility V11).
                            result.seed_status = self._last_status
                            result.challenge = detect_challenge(
                                self._last_status or 0, headers, body)

                    result.pages_crawled += 1
                    result.urls_visited.append(url)
                    if on_page is not None:
                        on_page(result.pages_crawled, self._config.max_pages)
                    _capture_query_params(page.url, add_input)
                    for inp in path_inputs(page.url, "GET"):
                        add_input(inp)
                    submissions = await self._extract_forms(page, add_input)
                    await self._enqueue_links(
                        page, visited, discovered, queue, depth, result, add_input
                    )
                    self._enqueue_urls(
                        [u for u in submissions if not self._excluded(u)],
                        visited, discovered, queue, depth, result, add_input,
                    )
                    if self._config.submit_get_forms:
                        searched_to = await self._search(page, searched)
                        if searched_to is not None and not self._excluded(searched_to):
                            self._enqueue_urls([searched_to], visited, discovered, queue,
                                               depth, result, add_input)
                    if self._config.submit_script_forms:
                        await self._submit_scripted_forms(page, holding, submitted_forms)
                    if not seeded:
                        # robots.txt and sitemap candidates follow the seed page's own
                        # links, as in the static crawler. The browser crawl never read
                        # them, so Juice Shop's /ftp (named in robots.txt) went unseen.
                        seeded = True
                        if self._config.seed_from_robots_and_sitemaps:
                            self._enqueue_urls(
                                await self._robots_and_sitemaps(context, seed_url),
                                visited, discovered, queue, 0, result, add_input,
                            )
                if result.pages_crawled >= self._config.max_pages:
                    result.pages_left_unvisited = len({
                        u for u, _ in queue if u not in visited and self._allowed(u)})
                result.templates_collapsed = len(collapsed)
                try:
                    jar = await context.cookies()
                    stack.observe_cookies(str(c.get("name") or "") for c in jar)
                    result.browser_cookies = [dict(c) for c in jar]
                except Exception:  # noqa: BLE001 — cookie names only refine the stack
                    pass
            finally:
                await browser.close()
        result.stack = [d.to_dict() for d in stack.detected()]
        result.storage_refs = sorted(storage)
        result.blocked_api_origins = list(blocked_origins)
        result.blocked_redirect_origins = list(blocked_redirects)
        result.library_cdns = sorted(guarded.library_hosts)

        if self._config.emit_header_and_cookie_inputs:
            # Same synthesized header inputs as the static crawler, so a dynamic scan
            # probes the proxy/trust headers too. Cookies are not synthesized here:
            # the browser jar mixes the session we seeded with what the target set.
            endpoints: list[str] = []
            for url in result.urls_visited:
                endpoint = canonical_endpoint(url)
                if endpoint not in endpoints:
                    endpoints.append(endpoint)
            probed = endpoints[: discovery.MAX_HEADER_ENDPOINTS]
            # One per API origin, so the pages cannot use up the whole allowance.
            first_on = {origin_of(u): canonical_endpoint(u) for u in reversed(result.api_endpoints)}
            probed += [e for e in first_on.values() if e not in probed]
            for endpoint in probed:
                for inp in discovery.header_inputs(endpoint, seed_url):
                    add_input(inp)
        return result

    async def _visit(self, page, url: str) -> tuple[bool, dict[str, str]]:  # type: ignore[no-untyped-def]
        """Load ``url``; returns whether it loaded and the document's response
        headers (for stack detection — empty when the browser gave none). The
        document's status is kept in ``self._last_status``."""
        self._last_status = None
        try:
            response = await page.goto(url, wait_until="domcontentloaded", timeout=15000)
        except Exception:  # noqa: BLE001 — a bad page must not kill the crawl
            return False, {}
        await _settle(page)
        try:
            headers = await response.all_headers() if response is not None else {}
            self._last_status = response.status if response is not None else None
        except Exception:  # noqa: BLE001
            headers = {}
        return True, dict(headers)

    async def _search(self, page, searched: set[str]) -> str | None:  # type: ignore[no-untyped-def]
        """Search with the page's search box; return where the app went when the
        term is in the URL (``/#/search?q=test``), else None.

        A search box the page's script handles is not a form the crawl submits, and
        its results page is linked from nowhere: Juice Shop's ``#/search?q=``, where
        its DOM XSS is, was never visited (proof run, 2026-11-16). The app's own
        search request is captured on the way, as for any page."""
        before = page.url
        try:
            sig = await page.evaluate(_SEARCH_JS, [_SEARCH_TERM, sorted(searched)])
        except Exception:  # noqa: BLE001 — the page navigated or has no DOM
            return None
        if not sig:
            return None
        searched.add(sig)
        await _settle(page, idle_ms=2_000, stable=False)
        after = page.url
        parts = urlsplit(after)
        if after == before or _SEARCH_TERM not in parts.query + parts.fragment:
            return None
        return after

    async def _submit_scripted_forms(  # type: ignore[no-untyped-def]
        self, page, holding: list, submitted: set[str]
    ) -> None:
        """Submit each form on the page that the page's script sends, and read the
        request it makes.

        A form with no address of its own (``<form id="login_form">``) is posted by
        a submit handler — ``$.ajax({url: "/handlers/auth.php", data: new
        FormData(this)})`` — to an endpoint that appears nowhere else. Read as HTML,
        it looked like a GET to the page itself, so its fields were tested where the
        page ignores them, and a blind SQL injection in the real login endpoint of a
        PHP app was never reached (client engagement, 2026-11-29). Every request the
        submission causes is captured and then aborted (``holding``), so nothing is
        sent: the active pass tests the endpoint under the scan's usual rules. Each
        form once per crawl, at most :data:`_MAX_SCRIPT_FORMS`. Runs after the page's
        links are read, because a submission may navigate."""
        for index, values, signature in self._scripted_forms:
            if signature in submitted or len(submitted) >= _MAX_SCRIPT_FORMS:
                continue
            submitted.add(signature)
            holding[0], before = True, holding[1]
            try:
                if await page.evaluate(_SCRIPT_SUBMIT_JS, [index, values]):
                    # The handler may validate or wait on a timer before it sends;
                    # wait until it does, up to the cap, then a moment for a second
                    # request (a token fetch, then the post).
                    waited = 0
                    while holding[1] == before and waited < _SCRIPT_SUBMIT_IDLE_MS:
                        await page.wait_for_timeout(100)
                        waited += 100
                    await page.wait_for_timeout(300)
            except Exception:  # noqa: BLE001 — the page navigated or has no DOM
                pass
            finally:
                holding[0] = False
        self._scripted_forms = []

    async def _extract_forms(self, page, add_input) -> list[str]:  # type: ignore[no-untyped-def]
        """Record each form's inputs; return the URLs its GET forms lead to (see
        scanner.formfill.get_submission_url) for the caller to queue."""
        try:
            forms = await page.evaluate(_FORM_EXTRACT_JS)
        except Exception:  # noqa: BLE001
            return []
        submissions: list[str] = []
        self._scripted_forms = []
        for index, form in enumerate(forms or []):
            action = form.get("action") or page.url
            # A sign-out form is never an input (see scanner.session_ending).
            if not self._allowed(action) or self._excluded(action):
                continue
            method = (form.get("method") or "GET").upper()
            location = InputLocation.BODY if method == "POST" else InputLocation.QUERY
            fields = [f for f in form.get("fields", []) if f.get("name")]
            # Realistic values so a probe passes the form's validation; checkboxes
            # keep their own value (a box is never ticked on our behalf).
            all_fields: dict[str, str] = {}
            for f in fields:
                kind = str(f.get("type") or "").lower()
                if kind == "file":
                    continue
                if kind == "radio":
                    if f["name"] not in all_fields:
                        group = [g for g in fields if g["name"] == f["name"]]
                        chosen = next((g for g in group if g.get("checked")), group[0])
                        all_fields[f["name"]] = formfill.value_for(chosen)
                elif kind == "checkbox":
                    all_fields[f["name"]] = f.get("value") or ""
                else:
                    all_fields[f["name"]] = formfill.value_for(f)
            if form.get("scripted"):
                # No action of its own: the page's script posts it (handled by
                # _submit_scripted_forms, which records where it really goes). Its
                # fields are NOT query parameters of this page — treating them as a GET
                # put a password form's fields in a fictional URL and reported
                # "credential in URL" (client engagement, 2026-11-30). Skip the GET
                # submission and the per-field emission below; the real request is
                # captured when the form is submitted.
                if any(f.get("injectable") and str(f.get("type") or "") != "hidden"
                       for f in fields):
                    signature = canonical_endpoint(page.url) + "|" + ",".join(
                        sorted(str(f["name"]) for f in fields))
                    self._scripted_forms.append((index, all_fields, signature))
                continue
            if self._config.submit_get_forms:
                target = formfill.get_submission_url(action, method, fields)
                if target is not None:
                    submissions.append(target)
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
                        example_value=all_fields.get(name, field.get("value") or ""),
                        siblings={k: v for k, v in all_fields.items() if k != name},
                    )
                )
        return submissions

    async def _robots_and_sitemaps(self, context, seed_url: str) -> list[str]:  # type: ignore[no-untyped-def]
        """Page URLs named by robots.txt and the sitemap(s), read with the static
        crawler's parsers and caps. The browser context's request client passes through
        neither the page route nor the URL gate (only the connection gate), so each URL
        is checked here, and redirects are followed by hand to check every hop."""
        parts = urlsplit(seed_url)
        origin = f"{parts.scheme}://{parts.netloc}"

        async def fetch(url: str) -> bytes:
            try:
                for _hop in range(_MAX_FETCH_HOPS):
                    if not self._allowed(url) or self._excluded(url):
                        return b""
                    resp = await context.request.get(url, timeout=15000, max_redirects=0)
                    location = resp.headers.get("location")
                    if resp.status in {301, 302, 303, 307, 308} and location:
                        url = urljoin(url, location)
                        continue
                    if resp.status != 200:
                        return b""
                    return (await resp.body())[: discovery.MAX_SCRIPT_BYTES]
                return b""
            except Exception:  # noqa: BLE001 — a missing robots.txt contributes nothing
                return b""

        robots = (await fetch(origin + "/robots.txt")).decode("utf-8", "replace")
        named_sitemaps, found = discovery.parse_robots(robots, origin)
        default = origin + "/sitemap.xml"
        pending = deque([s for s in named_sitemaps if s != default] + [default])
        fetched: set[str] = set()
        pages_seen = 0
        while pending and len(fetched) < discovery.MAX_SITEMAP_FILES:
            sitemap = pending.popleft()
            if sitemap in fetched:
                continue
            fetched.add(sitemap)
            children, pages = discovery.parse_sitemap(
                discovery.decode_sitemap_body(await fetch(sitemap)))
            pending.extend(children)
            take = pages[: max(0, discovery.MAX_SITEMAP_URLS - pages_seen)]
            pages_seen += len(take)
            found = [*found, *take]
        return found

    def _excluded(self, url: str) -> bool:
        low = url.lower()
        return any(pat in low for pat in self._config.exclude_patterns)

    async def _enqueue_links(  # type: ignore[no-untyped-def]
        self, page, visited, discovered, queue, depth, result, add_input
    ) -> None:
        try:
            hrefs = await page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
        except Exception:  # noqa: BLE001
            return
        self._enqueue_urls(hrefs or [], visited, discovered, queue, depth, result, add_input)

    def _enqueue_urls(  # type: ignore[no-untyped-def]
        self, hrefs, visited, discovered, queue, depth, result, add_input
    ) -> None:
        for href in hrefs:
            target = crawl_target(href)
            if urlsplit(target).scheme not in _FETCHABLE_SCHEMES:
                continue
            if target not in discovered:
                discovered.add(target)
                result.links_found += 1
            if not self._allowed(target):
                if target not in visited:
                    result.skipped_out_of_scope += 1
                    visited.add(target)
                    note_linked_origin(
                        self._scope, result.seed_url, target, result.linked_origins_skipped)
                continue
            # A logout-style link is never followed: it applied to form submissions
            # only, so a sign-out <a href> ended the session wherever it sat in the
            # crawl (scan-reproducibility V12). Nor are its parameters inputs, as the
            # static crawler already had it: probing /logout?next=… signs out too.
            if self._excluded(target):
                continue
            # In-scope link: its query params and identifier segments are injectable
            # even if the depth/page budget stops us navigating to it.
            _capture_query_params(target, add_input)
            for inp in path_inputs(target, "GET"):
                add_input(inp)
            if depth < self._config.max_depth and target not in visited:
                queue.append((target, depth + 1))


def _replayable(headers: dict[str, str]) -> dict[str, str]:
    from .browser_login import replayable_headers

    return replayable_headers(headers)


def _capture_query_params(url: str, add_input) -> None:  # type: ignore[no-untyped-def]
    for inp in discovery.query_inputs(url):
        add_input(inp)


def crawl_target(url: str) -> str:
    """The page a browser crawl visits for ``url``: the URL without its fragment, or
    with it when the fragment is a client-side route.

    A hash-routed app (Angular's ``useHash``, Vue's hash mode, React's HashRouter)
    serves every page at one URL and picks the page from ``#/route``. Stripping the
    fragment made the whole app one page: Juice Shop crawled 2 pages and tested two
    endpoints (proof run). An in-page anchor (``#top``) is not a page.
    """
    base, fragment = urldefrag(url)
    return f"{base}#{fragment}" if fragment.startswith(("/", "!/")) else base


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
