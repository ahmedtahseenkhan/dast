"""Static crawler/spider — Phase 2.

Given an in-scope, authorized seed URL, discover links and forms via httpx + a
BeautifulSoup parse, and extract the **injectable inputs** (query params + form
fields) that the detection layer will later probe. JS-rendered content is out of
scope here — that's the Playwright tier (Phase 7).

Beyond anchors and forms, the crawl pulls candidate URLs from four more sources,
every one of them behind the same scope/exclusion gates as a link:
  * ``/robots.txt`` (``Sitemap:`` and ``Disallow:`` lines) and ``/sitemap.xml``
    (with sitemap-index recursion), seeded once after the seed page;
  * same-origin ``<script src>`` bundles, regex-mined for API-looking paths;
  * JSON responses, walked for same-origin URLs / root-relative paths;
  * identifier-bearing paths (``/users/42``), which become PATH inputs and are
    collapsed to a template so the page budget is not spent on ``/users/43…``.

Two invariants:
  * **Scope is respected on every discovered URL.** A link is only fetched if the
    ScopeManager would allow AND the host is authorized. Out-of-scope links are
    counted as skipped, never requested. (The engine enforces this too; the crawler
    checks first so it doesn't generate refusals for links it already knows are out
    of bounds.)
  * **Bounded work.** ``max_depth`` and ``max_pages`` cap the crawl; the engine's
    per-host rate limit paces it. ``crawl()`` also takes a ``should_stop`` predicate
    so a wall-clock deadline or a user cancel can end it — the page budget alone is
    not a time bound, since a slow target can spend the per-request timeout on every
    one of them. ``should_stop`` is polled exactly once per queued page; the
    auxiliary fetches a page triggers (its scripts, the sitemaps) are bounded by
    fixed counts instead and stop with the page that triggered them.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from scanner import formfill
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import (
    InjectableInput,
    InputLocation,
    canonical_endpoint,
    path_inputs,
    template_url,
)
from scanner.session_ending import SESSION_ENDING_PATTERNS
from scanner.stack import StackObserver
from scanner.storage_refs import bucket_refs
from scanner.transport import RATE_LIMIT_STATUSES

from scanner.scope.blocked import note_linked_origin

from . import discovery
from .page_signals import detect_challenge, looks_like_spa

_FETCHABLE_SCHEMES = {"http", "https"}
_NON_INJECTABLE_INPUT_TYPES = {"submit", "button", "image", "reset"}
#: How many concrete URLs of one template are fetched before the rest are collapsed.
_TEMPLATE_SAMPLES = 2


@dataclass
class CrawlConfig:
    max_depth: int = 2
    max_pages: int = 50
    parser: str = "lxml"  # falls back to html.parser if lxml is unavailable
    # URL substrings (case-insensitive) never to fetch, nor to take inputs from.
    # Following a logout link mid-crawl destroys the authenticated session and silently
    # unauthenticates the rest of the scan — so avoid them by default (PLAN §6).
    exclude_patterns: tuple[str, ...] = SESSION_ENDING_PATTERNS
    # Auxiliary discovery sources. Each is bounded on its own (see discovery.py) and
    # can be switched off for a minimal crawl.
    seed_from_robots_and_sitemaps: bool = True
    mine_javascript: bool = True
    walk_json: bool = True
    collapse_templates: bool = True
    emit_header_and_cookie_inputs: bool = True
    # Submit GET forms (search, filters) with realistic values to reach the pages
    # they lead to. POST forms are never submitted — see scanner.formfill.
    submit_get_forms: bool = True
    # Browser crawl: submit forms the page's script sends (no action of their own)
    # to learn the endpoint they post to. The request is read and aborted, never
    # sent — see DynamicCrawler._submit_scripted_forms.
    submit_script_forms: bool = True


@dataclass
class CrawlResult:
    seed_url: str
    pages_crawled: int = 0
    urls_visited: list[str] = field(default_factory=list)
    inputs: list[InjectableInput] = field(default_factory=list)
    skipped_out_of_scope: int = 0
    # Browser crawl, for an app whose API is on another origin: the GET endpoints its
    # pages called there (in scope), and the API origins the scope gate refused.
    api_endpoints: list[str] = field(default_factory=list)
    blocked_api_origins: list[str] = field(default_factory=list)
    # Where the target's pages redirected and scope stopped the browser.
    blocked_redirect_origins: list[str] = field(default_factory=list)
    # Public library CDNs the browser loaded scripts/styles/fonts from (browser crawl
    # only; scanner.crawler.library_cdns).
    library_cdns: list[str] = field(default_factory=list)
    # Other origins of the same site the pages link to, skipped because they are not
    # this scan's (``note_linked_origin``): reported so the operator can add them.
    linked_origins_skipped: list[str] = field(default_factory=list)
    # WebSocket endpoints the page opened during a dynamic (browser) crawl. Empty for
    # the static crawler, which cannot observe client-side socket connections.
    websockets: list[str] = field(default_factory=list)
    # Coverage context read off the seed page, so a one-page crawl can be explained
    # instead of just reported: how many distinct links the crawl discovered (fetched
    # or not), whether the seed looks like a client-rendered SPA shell (a static crawl
    # then has nothing to follow), and which WAF's bot-challenge page — if any — was
    # served instead of the application.
    links_found: int = 0
    seed_status: int | None = None
    spa_suspected: bool = False
    challenge: str | None = None
    # In-scope endpoint URLs mined from JavaScript bundles (deduplicated, in discovery
    # order). They are also queued like links; this list is the audit trail.
    endpoints_from_js: list[str] = field(default_factory=list)
    # Fetches (pages, scripts, robots/sitemaps) the rate limiter still refused with
    # 429/503 after one retry. Their links were never seen, so the crawl is short by
    # an unknown amount; the report says so instead of reading as complete.
    pages_refused: int = 0
    # Pages whose fetch failed outright (timeout, connection reset, a browser
    # navigation error). Like a refused page, its links were never seen.
    pages_failed: int = 0
    # In-scope pages still queued when the page budget (``max_pages``) ran out: the
    # crawl stopped there by configuration, and nothing beyond it was tested.
    pages_left_unvisited: int = 0
    # Distinct URL templates (``/users/{id}``) that had at least one concrete instance
    # skipped because enough samples of the route had already been fetched.
    templates_collapsed: int = 0
    # The technology stack the crawled responses revealed (``DetectedTech.to_dict``
    # rows), so findings can carry fixes written for it. See ``scanner.stack``.
    stack: list[dict] = field(default_factory=list)
    # Cloud storage buckets the pages and scripts refer to (``provider:bucket``): the
    # ownership link the bucket check needs (scanner/storage_refs.py).
    storage_refs: list[str] = field(default_factory=list)
    # What a browser crawl's session ended as: the cookies the browser held at the
    # end (a session the app refreshed mid-crawl) and the auth-relevant headers the
    # app sent to its own API. A browser-session scan hands both to the active pass.
    browser_cookies: list[dict] = field(default_factory=list)
    app_headers: dict[str, str] = field(default_factory=dict)

    def input_count(self) -> int:
        return len(self.inputs)


@dataclass
class _CrawlState:
    """Everything one ``crawl()`` call accumulates. Kept off the Crawler instance so
    a crawler can be reused and a crawl never leaks into the next."""

    result: CrawlResult
    should_stop: Callable[[], bool] | None
    queue: deque[tuple[str, int]]
    seen_inputs: set[tuple[str, str, str, str]] = field(default_factory=set)
    visited: set[str] = field(default_factory=set)
    discovered: set[str] = field(default_factory=set)
    # template -> concrete URLs fetched; templates that hit the cap are recorded once.
    template_fetches: dict[str, int] = field(default_factory=dict)
    collapsed_templates: set[str] = field(default_factory=set)
    scripts_fetched: set[str] = field(default_factory=set)
    endpoints_from_js: set[str] = field(default_factory=set)
    cookies_set: dict[str, str] = field(default_factory=dict)
    fetched_endpoints: list[str] = field(default_factory=list)
    stack: StackObserver = field(default_factory=StackObserver)
    storage_refs: set[str] = field(default_factory=set)

    def add_input(self, inp: InjectableInput) -> None:
        if inp.key not in self.seen_inputs:
            self.seen_inputs.add(inp.key)
            self.result.inputs.append(inp)


class Crawler:
    def __init__(self, engine: GuardedHttpEngine, config: CrawlConfig | None = None) -> None:
        self._engine = engine
        self._scope = engine.scope
        self._config = config or CrawlConfig()

    def _allowed(self, url: str) -> bool:
        parts = urlsplit(url)
        if parts.scheme not in _FETCHABLE_SCHEMES:
            return False
        decision = self._scope.evaluate(url)
        return decision.allowed and self._scope.is_authorized(parts.hostname or "")

    def _excluded(self, url: str) -> bool:
        low = url.lower()
        return any(pat in low for pat in self._config.exclude_patterns)

    def _parse(self, html: str) -> BeautifulSoup:
        try:
            return BeautifulSoup(html, self._config.parser)
        except Exception:  # noqa: BLE001 — lxml not present → stdlib parser
            return BeautifulSoup(html, "html.parser")

    async def crawl(
        self,
        seed_url: str,
        *,
        on_page: Callable[[int, int], None] | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> CrawlResult:
        """Spider from ``seed_url`` and return what was discovered.

        ``on_page`` is called after each fetched page with ``(pages_crawled,
        page_budget)`` so a caller can report progress; the crawl is otherwise
        silent for its whole duration, which on a large target is most of the scan.
        ``should_stop`` is polled once per page — returning True ends the crawl
        early and returns what was found so far.
        """
        seed = urldefrag(seed_url).url
        state = _CrawlState(
            result=CrawlResult(seed_url=seed_url),
            should_stop=should_stop,
            queue=deque([(seed, 0)]),
        )
        result = state.result

        seeded = False
        while state.queue and result.pages_crawled < self._config.max_pages:
            if should_stop is not None and should_stop():
                break
            url, depth = state.queue.popleft()
            await self._process_url(url, depth, state, on_page)
            if not seeded:
                # The seed page is processed first, so its own links lead the queue;
                # robots/sitemap candidates follow at depth 1.
                seeded = True
                if self._config.seed_from_robots_and_sitemaps:
                    await self._seed_from_robots_and_sitemaps(seed, state)

        if result.pages_crawled >= self._config.max_pages:
            result.pages_left_unvisited = len({
                u for u, _ in state.queue if u not in state.visited and self._allowed(u)})
        if self._config.emit_header_and_cookie_inputs:
            self._emit_header_and_cookie_inputs(state)
        result.endpoints_from_js = sorted(state.endpoints_from_js)
        result.templates_collapsed = len(state.collapsed_templates)
        result.stack = [d.to_dict() for d in state.stack.detected()]
        result.storage_refs = sorted(state.storage_refs)
        return result

    # ------------------------------------------------------------ one page

    async def _process_url(
        self,
        url: str,
        depth: int,
        state: _CrawlState,
        on_page: Callable[[int, int], None] | None,
    ) -> None:
        result = state.result
        if url in state.visited:
            return
        state.visited.add(url)

        if not self._allowed(url):
            result.skipped_out_of_scope += 1
            note_linked_origin(self._scope, result.seed_url, url, result.linked_origins_skipped)
            return

        # The seed and sitemap/robots URLs reach here without passing _consider();
        # their query params and identifier segments are inputs regardless.
        self._capture_query_params(url, "GET", state.add_input)
        self._capture_path_inputs(url, state)

        endpoint = canonical_endpoint(url)
        template = template_url(endpoint)
        templated = self._config.collapse_templates and template != endpoint
        if templated and state.template_fetches.get(template, 0) >= _TEMPLATE_SAMPLES:
            # Enough samples of this route already fetched: skip the request (it
            # does not spend page budget) but keep the inputs captured above.
            state.collapsed_templates.add(template)
            return

        try:
            resp = await self._get(url, state)
        except Exception:  # noqa: BLE001 — a dead link must not kill the crawl
            result.pages_failed += 1  # counted: its links were never seen
            return

        if templated:
            state.template_fetches[template] = state.template_fetches.get(template, 0) + 1

        result.pages_crawled += 1
        result.urls_visited.append(url)
        if on_page is not None:
            on_page(result.pages_crawled, self._config.max_pages)
        self._record_cookies(resp, state)
        if endpoint not in state.fetched_endpoints:
            state.fetched_endpoints.append(endpoint)

        content_type = resp.headers.get("content-type", "").lower()
        is_html = "html" in content_type
        try:
            cookie_names = discovery.set_cookie_pairs(resp.headers.get_list("set-cookie"))
        except Exception:  # noqa: BLE001 — a malformed header must not cost the page
            cookie_names = {}
        state.stack.observe(resp.headers, resp.text if is_html else "", cookie_names)
        if is_html or "json" in content_type or "javascript" in content_type:
            state.storage_refs |= bucket_refs(resp.text)
        if result.pages_crawled == 1:
            # The seed decides whether the rest of the crawl can exist at all.
            result.seed_status = resp.status_code
            result.challenge = detect_challenge(resp.status_code, resp.headers, resp.text)
            result.spa_suspected = is_html and looks_like_spa(resp.text)

        # A redirect is a link to where the page is. The engine does not follow it (each
        # hop must pass the scope gate), and it carries no HTML, so its target was never
        # considered: a FastAPI app whose "/" answers 303 to /orders was crawled as one
        # page with no links and reported complete. The target goes through the same
        # gates as any link, at this page's depth — a hop is not a level.
        location = resp.headers.get("location") if 300 <= resp.status_code < 400 else None
        if location:
            self._consider(urljoin(url, location), depth - 1, state)
            return

        if "json" in content_type and self._config.walk_json:
            self._walk_json(url, resp, depth, state)
            return
        if not is_html:
            return

        soup = self._parse(resp.text)
        self._extract_forms(url, soup, state.add_input, depth=depth, state=state)
        self._process_links(url, soup, depth, state)
        if self._config.mine_javascript:
            await self._mine_scripts(url, soup, depth, state)

    # --------------------------------------------------------- candidates

    def _consider(self, target: str, depth: int, state: _CrawlState) -> bool:
        """Run one discovered URL through every gate. Counts it in ``links_found``
        (once), records out-of-scope/excluded ones as skipped, captures the query
        and path inputs of in-scope ones, and queues them at ``depth + 1`` when the
        depth budget allows. Returns True when the URL was in scope."""
        result = state.result
        target = urldefrag(target).url
        if urlsplit(target).scheme not in _FETCHABLE_SCHEMES:
            return False
        if target not in state.discovered:
            state.discovered.add(target)
            result.links_found += 1
        if self._excluded(target) or not self._allowed(target):
            # Discovered but deliberately not fetched: session-destroying (excluded
            # pattern) or out of bounds. Count it, never fetch it.
            if target not in state.visited:
                result.skipped_out_of_scope += 1
                state.visited.add(target)
                if not self._excluded(target):
                    note_linked_origin(
                        self._scope, result.seed_url, target, result.linked_origins_skipped)
            return False
        # Same-origin, in-scope: its query params and identifier segments are
        # injectable even if the depth/page budget stops us fetching the link itself.
        self._capture_query_params(target, "GET", state.add_input)
        self._capture_path_inputs(target, state)
        if depth < self._config.max_depth and target not in state.visited:
            state.queue.append((target, depth + 1))
        return True

    def _process_links(
        self, base_url: str, soup: BeautifulSoup, depth: int, state: _CrawlState
    ) -> None:
        for a in soup.find_all("a", href=True):
            self._consider(urljoin(base_url, a["href"]), depth, state)

    async def _mine_scripts(
        self, page_url: str, soup: BeautifulSoup, depth: int, state: _CrawlState
    ) -> None:
        page_origin = _origin(page_url)
        for script in soup.find_all("script", src=True):
            if len(state.scripts_fetched) >= discovery.MAX_SCRIPTS:
                return
            src = urldefrag(urljoin(page_url, script["src"])).url
            if src in state.scripts_fetched or _origin(src) != page_origin:
                continue
            if not self._allowed(src) or self._excluded(src):
                continue
            state.scripts_fetched.add(src)
            try:
                resp = await self._get(src, state)
            except Exception:  # noqa: BLE001
                continue
            if resp.status_code != 200:
                continue
            body = resp.content[: discovery.MAX_SCRIPT_BYTES].decode("utf-8", errors="replace")
            state.storage_refs |= bucket_refs(body)
            for endpoint in discovery.mine_js_endpoints(body, page_url):
                if self._consider(endpoint, depth, state):
                    state.endpoints_from_js.add(urldefrag(endpoint).url)

    def _walk_json(self, url: str, resp: httpx.Response, depth: int, state: _CrawlState) -> None:
        try:
            doc = resp.json()
        except Exception:  # noqa: BLE001 — mislabelled or truncated JSON
            return
        for candidate in discovery.walk_json_urls(doc, url):
            self._consider(candidate, depth, state)

    async def _seed_from_robots_and_sitemaps(self, seed: str, state: _CrawlState) -> None:
        """Queue in-scope URLs from robots.txt and the sitemap(s) at depth 1.
        Every fetch goes through the guarded engine; a 404, a soft-404 HTML page
        or a non-XML body simply contributes nothing."""
        origin = _origin(seed)
        sitemaps: list[str] = [urljoin(origin + "/", "sitemap.xml")]
        robots_url = urljoin(origin + "/", "robots.txt")
        if self._allowed(robots_url):
            text = await self._fetch_text(robots_url, state)
            robots_sitemaps, disallows = discovery.parse_robots(text, origin)
            sitemaps = [s for s in robots_sitemaps if s not in sitemaps] + sitemaps
            for url in disallows:
                self._consider(url, 0, state)

        urls_seen = 0
        files = 0
        pending = deque(sitemaps)
        fetched: set[str] = set()
        while pending and files < discovery.MAX_SITEMAP_FILES:
            sitemap = pending.popleft()
            if sitemap in fetched or not self._allowed(sitemap) or self._excluded(sitemap):
                continue
            fetched.add(sitemap)
            files += 1
            text = await self._fetch_text(sitemap, state, binary=True)
            children, pages = discovery.parse_sitemap(text)
            pending.extend(children)
            for url in pages:
                if urls_seen >= discovery.MAX_SITEMAP_URLS:
                    return
                urls_seen += 1
                self._consider(url, 0, state)

    async def _get(self, url: str, state: _CrawlState) -> httpx.Response:
        """GET ``url``, once more if the rate limiter refused it.

        The engine has already scheduled the wait the 429/503 asked for (Retry-After,
        or its backoff ladder), so the retry goes out after it. A page still refused is
        counted: a 429 page has no links, and reading it as an ordinary page silently
        cut the crawl short (a refused seed page made a one-page crawl).
        """
        resp = await self._engine.get(url)
        if resp.status_code in RATE_LIMIT_STATUSES:
            resp = await self._engine.get(url)
            if resp.status_code in RATE_LIMIT_STATUSES:
                state.result.pages_refused += 1
        return resp

    async def _fetch_text(self, url: str, state: _CrawlState, *, binary: bool = False) -> str:
        try:
            resp = await self._get(url, state)
        except Exception:  # noqa: BLE001
            return ""
        if resp.status_code != 200:
            return ""
        if binary:
            return discovery.decode_sitemap_body(resp.content[: discovery.MAX_SCRIPT_BYTES])
        return resp.text[: discovery.MAX_SCRIPT_BYTES]

    # -------------------------------------------------------------- inputs

    def _capture_query_params(
        self, url: str, method: str, add_input: Callable[[InjectableInput], None]
    ) -> None:
        for inp in discovery.query_inputs(url, method):
            add_input(inp)

    def _capture_path_inputs(self, url: str, state: _CrawlState) -> None:
        for inp in path_inputs(url, "GET"):
            state.add_input(inp)

    def _record_cookies(self, resp: httpx.Response, state: _CrawlState) -> None:
        try:
            headers = resp.headers.get_list("set-cookie")
        except Exception:  # noqa: BLE001
            return
        for name, value in discovery.set_cookie_pairs(headers).items():
            state.cookies_set.setdefault(name, value)

    def _emit_header_and_cookie_inputs(self, state: _CrawlState) -> None:
        """Header inputs for the first N fetched endpoints, cookie inputs for every
        cookie the target set. Emitted after the crawl so the cookie set is complete
        and the input list stays ordered: discovered inputs first, synthesized last."""
        seed = state.result.seed_url
        for endpoint in state.fetched_endpoints[: discovery.MAX_HEADER_ENDPOINTS]:
            for inp in discovery.header_inputs(endpoint, seed):
                state.add_input(inp)
            for inp in discovery.cookie_inputs(endpoint, state.cookies_set):
                state.add_input(inp)

    def _scripted_endpoint(
        self, form, scripts: list[str], base_url: str, scripted_forms: int  # type: ignore[no-untyped-def]
    ) -> str | None:
        """Where the page's script posts this action-less form, when it says so
        unambiguously and the address is in scope (see
        :func:`discovery.scripted_form_endpoint`)."""
        idents = [str(form.get(k)) for k in ("id", "name") if form.get(k)]
        target = discovery.scripted_form_endpoint(
            idents, scripts, base_url, scripted_forms=scripted_forms)
        if target is None or not self._allowed(target) or self._excluded(target):
            return None
        return target

    def _extract_forms(
        self,
        base_url: str,
        soup: BeautifulSoup,
        add_input: Callable[[InjectableInput], None],
        *,
        depth: int | None = None,
        state: _CrawlState | None = None,
    ) -> None:
        # Inline scripts, for the forms a script posts (see _scripted_endpoint).
        scripts = [t.get_text() for t in soup.find_all("script") if not t.get("src")]
        forms = soup.find_all("form")
        scripted = [f for f in forms if _has_no_action(f) and _may_be_posted_by_script(f)]
        for form in forms:
            method = (form.get("method") or "GET").upper()
            action = urljoin(base_url, form.get("action") or base_url)
            posted_to = (
                self._scripted_endpoint(form, scripts, base_url, len(scripted))
                if form in scripted else None
            )
            if posted_to is not None:
                action, method = posted_to, "POST"
            # A sign-out form is never an input: its fields carry the page's real
            # token, so the first baseline probe of it signs the scan out (Laravel's
            # POST /logout on a Laravel app).
            if not self._allowed(action) or self._excluded(action):
                continue
            location = InputLocation.BODY if method == "POST" else InputLocation.QUERY

            # All named non-file fields (incl. submit buttons, hidden fields) with a
            # value each would accept — the "form context" sent alongside whichever
            # field we inject. Many apps only run a handler when its submit button /
            # hidden fields are present, and reject an empty required field before
            # the handler runs; see scanner.formfill. File fields are tracked
            # separately (multipart).
            infos = [
                _field_info(el, soup)
                for el in form.find_all(["input", "textarea", "select"])
                if el.get("name")
            ]
            all_fields: dict[str, str] = {}
            injectable: list[str] = []
            file_fields: list[str] = []
            for info in infos:
                name, field_type = info["name"], info["type"]
                if field_type == "file":
                    file_fields.append(name)
                    continue
                if field_type == "radio":
                    if name not in all_fields:
                        group = [i for i in infos if i["name"] == name]
                        chosen = next((i for i in group if i["checked"]), group[0])
                        all_fields[name] = formfill.value_for(chosen)
                elif field_type == "checkbox":
                    all_fields[name] = info["value"]  # as before: never tick a box
                else:
                    all_fields[name] = formfill.value_for(info)
                if field_type not in _NON_INJECTABLE_INPUT_TYPES and name not in injectable:
                    injectable.append(name)

            for name in injectable:
                add_input(
                    InjectableInput(
                        url=canonical_endpoint(action),
                        method=method,
                        location=location,
                        name=name,
                        example_value=all_fields.get(name, ""),
                        siblings={k: v for k, v in all_fields.items() if k != name},
                    )
                )

            # A file input always uploads via multipart POST regardless of the
            # form's declared method; the rest of the form rides along as context.
            for name in file_fields:
                add_input(
                    InjectableInput(
                        url=canonical_endpoint(action),
                        method="POST",
                        location=InputLocation.FILE,
                        name=name,
                        siblings=dict(all_fields),
                    )
                )

            # Search and filter forms lead to result pages no link points at.
            if (
                state is not None and depth is not None and self._config.submit_get_forms
            ):
                target = formfill.get_submission_url(action, method, infos)
                if target is not None and not self._excluded(target):
                    self._consider(target, depth, state)


def _has_no_action(form) -> bool:  # type: ignore[no-untyped-def]
    """A form with no address of its own: ``action`` absent, blank, ``#`` or a
    ``javascript:`` URL. The browser would send it to the page itself."""
    action = (form.get("action") or "").strip().lower()
    return action in {"", "#"} or action.startswith("javascript:")


def _may_be_posted_by_script(form) -> bool:  # type: ignore[no-untyped-def]
    """An explicit ``method="get"`` is a form meant to go to the page as a query
    (a search box); anything else with no action may be one the page's script sends."""
    return (form.get("method") or "").strip().lower() != "get"


def _field_info(el, soup: BeautifulSoup) -> dict:  # type: ignore[no-untyped-def]
    """What the HTML says about one form field, for :func:`scanner.formfill.value_for`."""
    tag = el.name
    if tag == "textarea":
        kind, value = "textarea", el.get_text() or ""
    elif tag == "select":
        kind, value = "select", ""
    else:
        kind, value = (el.get("type") or "text").lower(), el.get("value") or ""
    info = {
        "name": el.get("name"), "type": kind, "value": value,
        "checked": el.has_attr("checked"),
        **{k: el.get(k) for k in ("id", "placeholder", "autocomplete", "pattern", "min",
                                  "max", "step", "minlength", "maxlength")},
    }
    if tag == "select":
        options = el.find_all("option")
        info["options"] = [(o.get("value") if o.has_attr("value") else o.get_text()).strip()
                           for o in options]
        chosen = next((o for o in options if o.has_attr("selected")), None)
        if chosen is not None:
            info["selected"] = (
                chosen.get("value") if chosen.has_attr("value") else chosen.get_text()
            ).strip()
    label = None
    if el.get("id"):
        label = soup.find("label", attrs={"for": el.get("id")})
    if label is None:
        label = el.find_parent("label")
    if label is not None:
        info["label"] = " ".join(label.get_text(" ").split())[:80]
    return info


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"
