"""Static crawler/spider — Phase 2.

Given an in-scope, authorized seed URL, discover links and forms via httpx + a
BeautifulSoup parse, and extract the **injectable inputs** (query params + form
fields) that the detection layer will later probe. JS-rendered content is out of
scope here — that's the Playwright tier (Phase 7).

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
    one of them.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit

from bs4 import BeautifulSoup

from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint

_FETCHABLE_SCHEMES = {"http", "https"}
_NON_INJECTABLE_INPUT_TYPES = {"submit", "button", "image", "reset"}


@dataclass
class CrawlConfig:
    max_depth: int = 2
    max_pages: int = 50
    parser: str = "lxml"  # falls back to html.parser if lxml is unavailable
    # URL substrings (case-insensitive) never to fetch. Following a logout link
    # mid-crawl destroys the authenticated session and silently unauthenticates the
    # rest of the scan — so avoid them by default (PLAN §6).
    exclude_patterns: tuple[str, ...] = (
        "logout",
        "signout",
        "sign-out",
        "log-off",
        "logoff",
    )


@dataclass
class CrawlResult:
    seed_url: str
    pages_crawled: int = 0
    urls_visited: list[str] = field(default_factory=list)
    inputs: list[InjectableInput] = field(default_factory=list)
    skipped_out_of_scope: int = 0
    # WebSocket endpoints the page opened during a dynamic (browser) crawl. Empty for
    # the static crawler, which cannot observe client-side socket connections.
    websockets: list[str] = field(default_factory=list)

    def input_count(self) -> int:
        return len(self.inputs)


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
        result = CrawlResult(seed_url=seed_url)
        seen_inputs: set[tuple[str, str, str, str]] = set()
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(urldefrag(seed_url).url, 0)])

        def add_input(inp: InjectableInput) -> None:
            if inp.key not in seen_inputs:
                seen_inputs.add(inp.key)
                result.inputs.append(inp)

        while queue and result.pages_crawled < self._config.max_pages:
            if should_stop is not None and should_stop():
                break
            url, depth = queue.popleft()
            if url in visited:
                continue
            visited.add(url)

            if not self._allowed(url):
                result.skipped_out_of_scope += 1
                continue

            try:
                resp = await self._engine.get(url)
            except Exception:  # noqa: BLE001 — a dead link must not kill the crawl
                continue

            result.pages_crawled += 1
            result.urls_visited.append(url)
            if on_page is not None:
                on_page(result.pages_crawled, self._config.max_pages)
            self._capture_query_params(url, "GET", add_input)

            if "html" not in resp.headers.get("content-type", "").lower():
                continue

            soup = self._parse(resp.text)
            self._extract_forms(url, soup, add_input)
            self._process_links(url, soup, depth, visited, queue, result, add_input)

        return result

    def _capture_query_params(
        self, url: str, method: str, add_input: Callable[[InjectableInput], None]
    ) -> None:
        for name, value in parse_qsl(urlsplit(url).query):
            add_input(
                InjectableInput(
                    url=canonical_endpoint(url),
                    method=method,
                    location=InputLocation.QUERY,
                    name=name,
                    example_value=value,
                )
            )

    def _process_links(
        self,
        base_url: str,
        soup: BeautifulSoup,
        depth: int,
        visited: set[str],
        queue: deque[tuple[str, int]],
        result: CrawlResult,
        add_input: Callable[[InjectableInput], None],
    ) -> None:
        for a in soup.find_all("a", href=True):
            target = urldefrag(urljoin(base_url, a["href"])).url
            if urlsplit(target).scheme not in _FETCHABLE_SCHEMES:
                continue
            if self._excluded(target):
                # Discovered but deliberately not fetched (session-destroying link).
                if target not in visited:
                    result.skipped_out_of_scope += 1
                    visited.add(target)
                continue
            if not self._allowed(target):
                # Discovered but out of bounds — count it, never fetch it.
                if target not in visited:
                    result.skipped_out_of_scope += 1
                    visited.add(target)
                continue
            # Same-origin, in-scope: its query params are injectable even if the
            # depth/page budget stops us fetching the link itself.
            self._capture_query_params(target, "GET", add_input)
            if depth < self._config.max_depth and target not in visited:
                queue.append((target, depth + 1))

    def _extract_forms(
        self, base_url: str, soup: BeautifulSoup, add_input: Callable[[InjectableInput], None]
    ) -> None:
        for form in soup.find_all("form"):
            method = (form.get("method") or "GET").upper()
            action = urljoin(base_url, form.get("action") or base_url)
            if not self._allowed(action):
                continue
            location = InputLocation.BODY if method == "POST" else InputLocation.QUERY

            # All named non-file fields (incl. submit buttons, hidden fields) with
            # their defaults — the "form context" sent alongside whichever field we
            # inject. File fields are tracked separately (they ride as multipart).
            all_fields: dict[str, str] = {}
            injectable: list[str] = []
            file_fields: list[str] = []
            for field_el in form.find_all(["input", "textarea", "select"]):
                name = field_el.get("name")
                if not name:
                    continue
                field_type = (field_el.get("type") or "").lower()
                if field_type == "file":
                    file_fields.append(name)
                    continue
                all_fields[name] = field_el.get("value") or ""
                if field_type not in _NON_INJECTABLE_INPUT_TYPES:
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
