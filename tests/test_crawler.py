"""The crawler must discover injectable inputs while never leaving scope."""

from __future__ import annotations

import httpx
import respx

from scanner.crawler import CrawlConfig, Crawler
from scanner.http_engine import GuardedHttpEngine
from scanner.scope import ScopeConfig, ScopeManager, ScopeRule

HTML = {
    "/": """
        <html><body>
          <a href="/search?q=test">search</a>
          <a href="/search?q=other">search again</a>  <!-- dedup: same q param -->
          <a href="/about">about</a>
          <a href="/upload">upload</a>
          <a href="/account/sign-out">exit</a>    <!-- excluded by pattern, in scope -->
          <a href="/login">login</a>
          <a href="/logout">logout</a>              <!-- excluded by scope -->
          <a href="https://evil.com/">external</a>   <!-- out of scope -->
          <a href="mailto:x@example.com">mail</a>     <!-- non-fetchable -->
        </body></html>
    """,
    "/search": "<html><body><p>results</p></body></html>",
    "/about": "<html><body><p>about us, no inputs</p></body></html>",
    "/upload": """
        <html><body>
          <form method="post" action="/upload" enctype="multipart/form-data">
            <input type="hidden" name="MAX_FILE_SIZE" value="100000">
            <input type="file" name="uploaded">
            <input type="submit" name="Upload" value="Upload">
          </form>
        </body></html>
    """,
    "/login": """
        <html><body>
          <form method="post" action="/login">
            <input type="text" name="username">
            <input type="password" name="password">
            <input type="hidden" name="csrf" value="tok">
            <input type="submit" name="go" value="Log in">
          </form>
        </body></html>
    """,
}


def _html(body: str) -> httpx.Response:
    return httpx.Response(200, text=body, headers={"content-type": "text/html; charset=utf-8"})


def _mock_site() -> None:
    for path, body in HTML.items():
        respx.get(host="app.example.com", path=path).mock(return_value=_html(body))


def _authorized_manager(manager: ScopeManager) -> ScopeManager:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    return manager


@respx.mock
async def test_crawler_discovers_query_and_form_inputs(manager: ScopeManager) -> None:
    _mock_site()
    _authorized_manager(manager)
    external = respx.get(host="evil.com").mock(return_value=httpx.Response(200))

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=2, max_pages=50)).crawl(
            "https://app.example.com/"
        )

    names = {(i.name, i.method, str(i.location)) for i in result.inputs}
    assert ("q", "GET", "query") in names
    assert ("username", "POST", "body") in names
    assert ("password", "POST", "body") in names
    assert ("csrf", "POST", "body") in names  # hidden fields are injectable too
    # Submit buttons are not injectable inputs.
    assert not any(i.name == "go" for i in result.inputs)
    # Dedup: two links to /search with a `q` param yield exactly one input.
    assert sum(1 for i in result.inputs if i.name == "q") == 1
    # A file upload field is discovered as a FILE input (multipart POST), not body.
    assert ("uploaded", "POST", "file") in names
    # External host was never fetched.
    assert external.called is False


@respx.mock
async def test_crawler_never_fetches_logout_style_links(manager: ScopeManager) -> None:
    """A session-destroying link (sign-out) that is IN scope must still not be fetched."""
    _mock_site()
    _authorized_manager(manager)
    signout = respx.get(host="app.example.com", path="/account/sign-out").mock(
        return_value=httpx.Response(200)
    )

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=2, max_pages=50)).crawl(
            "https://app.example.com/"
        )

    assert signout.called is False
    assert all("sign-out" not in u for u in result.urls_visited)


@respx.mock
async def test_crawler_respects_scope_exclusions_and_counts_skips(manager: ScopeManager) -> None:
    _mock_site()
    _authorized_manager(manager)
    logout = respx.get(host="app.example.com", path="/logout").mock(
        return_value=httpx.Response(200)
    )

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine).crawl("https://app.example.com/")

    # /logout is excluded by scope and evil.com is out of scope: both skipped, unfetched.
    assert result.skipped_out_of_scope >= 2
    assert logout.called is False
    assert all("evil.com" not in u for u in result.urls_visited)
    assert all("/logout" not in u for u in result.urls_visited)


@respx.mock
async def test_depth_zero_fetches_only_seed_but_still_captures_link_params(
    manager: ScopeManager,
) -> None:
    _mock_site()
    _authorized_manager(manager)

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=0)).crawl(
            "https://app.example.com/"
        )

    assert result.pages_crawled == 1  # only the seed
    # The `q` param on the discovered (but unfetched) /search link is still captured.
    assert any(i.name == "q" for i in result.inputs)
    # The login form (only reachable by fetching /login) is NOT captured at depth 0.
    assert not any(i.name == "password" for i in result.inputs)


@respx.mock
async def test_max_pages_caps_the_crawl(manager: ScopeManager) -> None:
    _mock_site()
    _authorized_manager(manager)

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=3, max_pages=2)).crawl(
            "https://app.example.com/"
        )

    assert result.pages_crawled == 2


@respx.mock
async def test_crawler_will_not_fetch_unauthorized_in_scope_host(manager: ScopeManager) -> None:
    # api.example.com is in scope (wildcard) but NOT authorized → must not be fetched.
    _mock_site()
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/").mock(
        return_value=_html('<a href="https://api.example.com/data?id=1">api</a>')
    )
    api_route = respx.get(host="api.example.com").mock(return_value=httpx.Response(200))

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine).crawl("https://app.example.com/")

    assert api_route.called is False
    assert result.skipped_out_of_scope >= 1


@respx.mock
async def test_seed_signals_explain_a_one_page_crawl(manager: ScopeManager) -> None:
    """An SPA shell fetched without a browser yields one page — and says why."""
    _authorized_manager(manager)
    shell = """<html><head><script src="/static/js/main.abc123.js"></script></head>
               <body><div id="root"></div></body></html>"""
    respx.get(host="app.example.com", path="/").mock(return_value=_html(shell))

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=2, max_pages=50)).crawl(
            "https://app.example.com/"
        )

    assert result.pages_crawled == 1
    assert result.links_found == 0
    assert result.spa_suspected is True
    assert result.challenge is None
    assert result.seed_status == 200


@respx.mock
async def test_seed_signals_flag_a_waf_challenge_page(manager: ScopeManager) -> None:
    _authorized_manager(manager)
    respx.get(host="app.example.com", path="/").mock(
        return_value=httpx.Response(
            403,
            text="<title>Just a moment...</title>",
            headers={"content-type": "text/html", "cf-mitigated": "challenge"},
        )
    )
    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig()).crawl("https://app.example.com/")
    assert result.challenge == "Cloudflare"
    assert result.spa_suspected is False


@respx.mock
async def test_links_found_counts_every_distinct_link(manager: ScopeManager) -> None:
    _mock_site()
    _authorized_manager(manager)
    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=2, max_pages=50)).crawl(
            "https://app.example.com/"
        )
    # The seed lists 8 http(s) links (mailto excluded); fetched or not, all count.
    assert result.links_found == 8
    assert not result.spa_suspected


# ------------------------------------------------- a rate limiter during the crawl
async def _no_wait(_seconds: float) -> None:
    return None


@respx.mock
async def test_a_refused_page_is_fetched_again_and_its_links_followed(
    manager: ScopeManager,
) -> None:
    """A 429 page has no links. Read as an ordinary page it silently ended the crawl
    there; a refused seed made a one-page crawl."""
    _authorized_manager(manager)
    respx.get(host="app.example.com", path="/robots.txt").mock(return_value=httpx.Response(404))
    respx.get(host="app.example.com", path="/sitemap.xml").mock(return_value=httpx.Response(404))
    seed = respx.get(host="app.example.com", path="/").mock(side_effect=[
        httpx.Response(429, headers={"retry-after": "1"}, text="Too Many Requests"),
        _html('<a href="/about">about</a>'),
    ])
    respx.get(host="app.example.com", path="/about").mock(return_value=_html("<p>about</p>"))
    async with GuardedHttpEngine(manager) as engine:
        engine._sleep = _no_wait
        result = await Crawler(engine, CrawlConfig(max_depth=2, max_pages=50)).crawl(
            "https://app.example.com/"
        )
    assert seed.call_count == 2
    assert any(u.endswith("/about") for u in result.urls_visited)
    assert result.pages_refused == 0


@respx.mock
async def test_a_page_refused_twice_is_counted(manager: ScopeManager) -> None:
    _authorized_manager(manager)
    respx.get(host="app.example.com", path="/robots.txt").mock(return_value=httpx.Response(404))
    respx.get(host="app.example.com", path="/sitemap.xml").mock(return_value=httpx.Response(404))
    respx.get(host="app.example.com", path="/").mock(
        return_value=httpx.Response(503, text="503 Service Temporarily Unavailable")
    )
    async with GuardedHttpEngine(manager) as engine:
        engine._sleep = _no_wait
        result = await Crawler(engine, CrawlConfig(max_depth=2, max_pages=50)).crawl(
            "https://app.example.com/"
        )
    assert result.pages_refused == 1


@respx.mock
async def test_a_redirecting_page_is_followed_through_the_gates() -> None:
    """A redirect carries no HTML, and the engine does not follow it (each hop must pass
    the scope gate), so its target was never considered: an app whose "/" answers 303 to
    /orders was crawled as one page with no links, and the scan reported complete
    (precision suite, FastAPI, 2026-11-22). The target is a link like any other — in
    scope, not a sign-out — and a hop does not spend a level of depth."""
    manager = ScopeManager(ScopeConfig(rules=(
        ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(host="app.example.com", path="/").mock(
        return_value=httpx.Response(303, headers={"location": "/orders"}))
    respx.get(host="app.example.com", path="/orders").mock(return_value=_html(
        '<a href="/orders/1">one</a><a href="/old">old</a>'))
    respx.get(host="app.example.com", path="/orders/1").mock(return_value=_html(
        '<form method="get" action="/orders/1"><input name="tab"></form>'))
    respx.get(host="app.example.com", path="/old").mock(
        return_value=httpx.Response(302, headers={"location": "https://evil.com/"}))
    evil = respx.get(host="evil.com").mock(return_value=httpx.Response(200))

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=1, max_pages=10)).crawl(
            "https://app.example.com/")

    assert "https://app.example.com/orders/1" in result.urls_visited  # depth 1 past the hop
    assert any(i.name == "tab" for i in result.inputs)
    assert evil.called is False  # a redirect out of scope is still out of scope
