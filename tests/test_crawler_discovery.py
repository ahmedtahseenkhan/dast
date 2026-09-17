"""Deeper discovery: sitemaps/robots, JavaScript bundles, JSON responses, URL
templating and the synthesized path/header/cookie inputs.

Every new URL source must sit behind the same gates as an anchor: scope,
authorization, the exclude patterns, the page budget and ``should_stop``. The
crawl-level tests below pin that as much as the discovery itself.
"""

from __future__ import annotations

import gzip
import json

import httpx
import respx

from scanner.crawler import CrawlConfig, Crawler
from scanner.crawler.discovery import (
    MAX_SCRIPTS,
    MAX_SITEMAP_FILES,
    body_inputs,
    mine_js_endpoints,
    parse_robots,
    parse_sitemap,
    set_cookie_pairs,
    walk_json_urls,
)
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InputLocation, path_inputs, template_url
from scanner.scope import ScopeManager
from scanner.transport import mutate

BASE = "https://app.example.com"


def _html(body: str, **headers: str) -> httpx.Response:
    return httpx.Response(200, text=body, headers={"content-type": "text/html", **headers})


def _text(body: str, ctype: str = "text/plain", status: int = 200) -> httpx.Response:
    return httpx.Response(status, text=body, headers={"content-type": ctype})


def _json(doc: object) -> httpx.Response:
    return httpx.Response(
        200, text=json.dumps(doc), headers={"content-type": "application/json"}
    )


def _auth(manager: ScopeManager) -> ScopeManager:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    return manager


async def _crawl(manager: ScopeManager, config: CrawlConfig | None = None, **kwargs):  # type: ignore[no-untyped-def]
    async with GuardedHttpEngine(manager) as engine:
        return await Crawler(engine, config or CrawlConfig(max_depth=2, max_pages=50)).crawl(
            BASE + "/", **kwargs
        )


def _by_location(result, location: InputLocation):  # type: ignore[no-untyped-def]
    return [i for i in result.inputs if i.location == location]


# ------------------------------------------------------------ template_url


def test_template_url_replaces_identifier_segments() -> None:
    assert template_url(BASE + "/users/42/posts/9") == BASE + "/users/{id}/posts/{id}"
    assert template_url(BASE + "/u/550e8400-e29b-41d4-a716-446655440000/edit") == (
        BASE + "/u/{uuid}/edit"
    )
    assert template_url(BASE + "/f/deadbeefcafef00d1234/x") == BASE + "/f/{hash}/x"
    assert template_url(BASE + "/t/dGVzdC10b2tlbi1oZXJlLXh5eg==") == BASE + "/t/{token}"
    assert template_url(BASE + "/item/123.html") == BASE + "/item/{id}.html"


def test_template_url_leaves_route_words_and_query_alone() -> None:
    # Long plain words are routes, not tokens; short hex words are routes, not hashes.
    assert template_url(BASE + "/internationalization/deadbeef") == (
        BASE + "/internationalization/deadbeef"
    )
    assert template_url(BASE + "/api/v1/users?id=5") == BASE + "/api/v1/users?id=5"
    assert template_url(BASE + "/release/1.5/notes") == BASE + "/release/1.5/notes"


def test_path_inputs_follow_the_openapi_importer_convention() -> None:
    """One PATH input per identifier; its URL keeps only its own ``{name}`` so
    ``mutate`` substitutes exactly that segment, like a spec-imported input."""
    inputs = path_inputs(BASE + "/users/42/posts/9?x=1")
    assert [(i.name, i.url, i.example_value) for i in inputs] == [
        ("id", BASE + "/users/{id}/posts/9", "42"),
        ("id2", BASE + "/users/42/posts/{id2}", "9"),
    ]
    assert all(i.location == InputLocation.PATH and i.method == "GET" for i in inputs)
    probe = mutate(inputs[1], "9 OR 1=1")
    assert probe.url == BASE + "/users/42/posts/9%20OR%201%3D1"
    assert path_inputs(BASE + "/about") == []


# ------------------------------------------------------------- pure parsers


def test_parse_robots_extracts_sitemaps_and_disallow_candidates() -> None:
    robots = """# comment
User-agent: *
Disallow: /admin/*
Disallow: /private$
Disallow: /
Disallow:
Allow: /public
Sitemap: https://app.example.com/sitemap-a.xml
sitemap: /sitemap-b.xml
"""
    sitemaps, disallows = parse_robots(robots, BASE)
    assert sitemaps == [BASE + "/sitemap-a.xml", BASE + "/sitemap-b.xml"]
    assert disallows == [BASE + "/admin/", BASE + "/private"]


def test_parse_robots_ignores_a_soft_404_html_page() -> None:
    assert parse_robots("<!doctype html><html>Disallow: /x</html>", BASE) == ([], [])
    assert parse_robots("", BASE) == ([], [])


def test_parse_sitemap_handles_urlset_index_entities_and_junk() -> None:
    urlset = """<?xml version="1.0"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <url><loc>https://app.example.com/a?x=1&amp;y=2</loc><lastmod>2024</lastmod></url>
      <url><loc><![CDATA[https://app.example.com/b]]></loc></url>
      <url><loc>https://app.example.com/a?x=1&amp;y=2</loc></url>
    </urlset>"""
    assert parse_sitemap(urlset) == ([], [BASE + "/a?x=1&y=2", BASE + "/b"])
    index = """<sitemapindex><sitemap><loc>https://app.example.com/s1.xml</loc></sitemap>
    <sitemap><loc>https://app.example.com/s2.xml</loc></sitemap></sitemapindex>"""
    assert parse_sitemap(index) == ([BASE + "/s1.xml", BASE + "/s2.xml"], [])
    assert parse_sitemap("<html><loc>https://x/</loc></html>") == ([], [])
    assert parse_sitemap("not xml at all") == ([], [])


def test_mine_js_endpoints_finds_api_paths_and_skips_assets() -> None:
    bundle = """
    const a = fetch("/api/users?page=1");
    axios.post('/api/v2/orders/create');
    const cdn = "https://cdn.example.net/api/x";
    const same = "https://app.example.com/graphql/query";
    const img = "/static/img/logo.png"; const css = '/static/app.css';
    const one = "/health";              // single segment: not an API path
    const tpl = `/api/users/${id}`;     // interpolation: skipped
    const re = /^\\/api\\/x$/;
    const mime = "application/json";
    """
    found = mine_js_endpoints(bundle, BASE + "/index.html")
    assert found == [
        BASE + "/api/users?page=1",
        BASE + "/api/v2/orders/create",
        BASE + "/graphql/query",
    ]
    assert mine_js_endpoints("", BASE) == []


def test_walk_json_urls_collects_same_origin_urls_only() -> None:
    doc = {
        "self": "/api/items?page=2",
        "next": "https://app.example.com/api/items?page=3",
        "other": "https://other.example.net/api/items",
        "nested": [{"href": "/api/items/7"}, {"text": "hello world"}, 5, None],
        "proto": "//app.example.com/x",
    }
    assert walk_json_urls(doc, BASE + "/api/items") == [
        BASE + "/api/items?page=2",
        BASE + "/api/items?page=3",
        BASE + "/api/items/7",
    ]


def test_body_inputs_json_and_form_bodies() -> None:
    json_inputs = body_inputs(
        BASE + "/api/users", "POST", "application/json; charset=utf-8",
        '{"name": "alice", "age": 30, "admin": false, "tags": ["a"]}',
    )
    by_name = {i.name: i for i in json_inputs}
    assert set(by_name) == {"name", "age", "admin", "tags"}
    assert all(i.location == InputLocation.JSON_POINTER for i in json_inputs)
    assert by_name["age"].example_value == "30"
    assert by_name["admin"].example_value == "false"
    assert by_name["tags"].example_value == '["a"]'  # nested: stringified like the importers
    assert by_name["name"].siblings == {"age": "30", "admin": "false", "tags": '["a"]'}
    probe = mutate(by_name["name"], "x")
    assert json.loads(probe.content or "") == {
        "age": "30", "admin": "false", "tags": '["a"]', "name": "x",
    }

    form = body_inputs(BASE + "/login", "PUT", "application/x-www-form-urlencoded", "u=a&p=b")
    assert {(i.name, str(i.location), i.method) for i in form} == {
        ("u", "body", "PUT"), ("p", "body", "PUT"),
    }


def test_body_inputs_never_raise_on_junk() -> None:
    assert body_inputs(BASE + "/x", "POST", "application/json", "{not json") == []
    assert body_inputs(BASE + "/x", "POST", "application/json", "[1, 2]") == []
    assert body_inputs(BASE + "/x", "GET", "application/json", '{"a": 1}') == []
    assert body_inputs(BASE + "/x", "POST", "text/plain", "a=1") == []
    assert body_inputs(BASE + "/x", "POST", "application/json", None) == []
    assert body_inputs(BASE + "/x", "POST", "application/json", "x" * (1024 * 1024 + 1)) == []


def test_set_cookie_pairs_drops_attributes() -> None:
    pairs = set_cookie_pairs(["sid=abc123; Path=/; HttpOnly", "theme=dark", "broken"])
    assert pairs == {"sid": "abc123", "theme": "dark"}


# ------------------------------------------------ robots / sitemap seeding


@respx.mock
async def test_robots_and_sitemap_seed_the_queue_at_depth_one(manager: ScopeManager) -> None:
    _auth(manager)
    respx.get(host="app.example.com", path="/").mock(return_value=_html("<p>no links</p>"))
    respx.get(host="app.example.com", path="/robots.txt").mock(
        return_value=_text("Disallow: /hidden/\nSitemap: https://app.example.com/extra.xml\n")
    )
    respx.get(host="app.example.com", path="/sitemap.xml").mock(
        return_value=_text(
            "<urlset><url><loc>https://app.example.com/from-sitemap?p=1</loc></url></urlset>",
            "application/xml",
        )
    )
    respx.get(host="app.example.com", path="/extra.xml").mock(
        return_value=_text("<urlset><url><loc>https://app.example.com/extra</loc></url></urlset>")
    )
    hidden = respx.get(host="app.example.com", path="/hidden/").mock(return_value=_html("h"))
    from_sitemap = respx.get(host="app.example.com", path="/from-sitemap").mock(
        return_value=_html("s")
    )
    extra = respx.get(host="app.example.com", path="/extra").mock(return_value=_html("e"))

    result = await _crawl(manager)

    assert hidden.called and from_sitemap.called and extra.called
    assert result.pages_crawled == 4
    assert result.urls_visited[0] == BASE + "/"  # the seed is still fetched first
    assert result.links_found == 3
    assert any(i.name == "p" and i.location == InputLocation.QUERY for i in result.inputs)


@respx.mock
async def test_seeded_urls_respect_scope_exclusions_patterns_and_depth(
    manager: ScopeManager,
) -> None:
    """A Disallow the operator's scope excludes (/logout) or the exclude patterns
    reject (sign-out) is never fetched; at max_depth=0 nothing seeded is fetched."""
    _auth(manager)
    respx.get(host="app.example.com", path="/").mock(return_value=_html("<p>x</p>"))
    respx.get(host="app.example.com", path="/robots.txt").mock(
        return_value=_text("Disallow: /logout\nDisallow: /account/sign-out\nDisallow: /ok?a=1\n")
    )
    respx.get(host="app.example.com", path="/sitemap.xml").mock(
        return_value=_text("<urlset><url><loc>https://evil.com/</loc></url></urlset>")
    )
    logout = respx.get(host="app.example.com", path="/logout").mock(return_value=_html("l"))
    signout = respx.get(host="app.example.com", path="/account/sign-out").mock(
        return_value=_html("s")
    )
    evil = respx.get(host="evil.com").mock(return_value=_html("e"))
    ok = respx.get(host="app.example.com", path="/ok").mock(return_value=_html("ok"))

    result = await _crawl(manager)
    assert not logout.called and not signout.called and not evil.called
    assert ok.called
    assert result.skipped_out_of_scope >= 3

    result = await _crawl(manager, CrawlConfig(max_depth=0))
    assert result.pages_crawled == 1
    # Even unfetched, the in-scope seeded URL's query param is an input.
    assert any(i.name == "a" for i in result.inputs)


@respx.mock
async def test_sitemap_index_recursion_is_bounded(manager: ScopeManager) -> None:
    _auth(manager)
    respx.get(host="app.example.com", path="/").mock(return_value=_html("<p>x</p>"))
    respx.get(host="app.example.com", path="/robots.txt").mock(return_value=_text("", status=404))
    children = "".join(
        f"<sitemap><loc>https://app.example.com/s{i}.xml</loc></sitemap>" for i in range(6)
    )
    respx.get(host="app.example.com", path="/sitemap.xml").mock(
        return_value=_text(f"<sitemapindex>{children}</sitemapindex>")
    )
    child_routes = [
        respx.get(host="app.example.com", path=f"/s{i}.xml").mock(
            return_value=httpx.Response(
                200,
                content=gzip.compress(
                    f"<urlset><url><loc>https://app.example.com/p{i}</loc></url></urlset>".encode()
                ),
                headers={"content-type": "application/gzip"},
            )
        )
        for i in range(6)
    ]
    pages = [
        respx.get(host="app.example.com", path=f"/p{i}").mock(return_value=_html("p"))
        for i in range(6)
    ]

    result = await _crawl(manager)

    fetched_children = sum(1 for r in child_routes if r.called)
    assert fetched_children == MAX_SITEMAP_FILES - 1  # the index itself counts as one
    assert [r.called for r in pages] == [True, True, False, False, False, False]
    assert result.links_found == 2


@respx.mock
async def test_missing_or_broken_robots_and_sitemap_never_hurt(manager: ScopeManager) -> None:
    _auth(manager)
    respx.get(host="app.example.com", path="/").mock(
        return_value=_html('<a href="/a">a</a>')
    )
    respx.get(host="app.example.com", path="/a").mock(return_value=_html("a"))
    respx.get(host="app.example.com", path="/robots.txt").mock(
        return_value=_html("<html>404</html>")  # soft-404: the site's HTML shell
    )
    respx.get(host="app.example.com", path="/sitemap.xml").mock(
        return_value=httpx.Response(500, content=b"\x1f\x8b\x00broken gzip")
    )
    result = await _crawl(manager)
    assert result.pages_crawled == 2
    assert result.links_found == 1


# ------------------------------------------------------- JavaScript mining


@respx.mock
async def test_script_bundles_are_mined_for_endpoints(manager: ScopeManager) -> None:
    _auth(manager)
    respx.get(host="app.example.com", path="/").mock(
        return_value=_html(
            '<script src="/static/app.js"></script>'
            '<script src="https://cdn.example.net/vendor.js"></script>'
            '<script src="https://api.example.com/other.js"></script>'
        )
    )
    respx.get(host="app.example.com", path="/static/app.js").mock(
        return_value=_text(
            'fetch("/api/users?page=1"); post("/api/orders/create"); x("/img/a.png");'
            'y("/account/sign-out"); z("https://app.example.com/graphql/q");',
            "application/javascript",
        )
    )
    cdn = respx.get(host="cdn.example.net").mock(return_value=_text("x"))
    other = respx.get(host="api.example.com").mock(return_value=_text("x"))
    users = respx.get(host="app.example.com", path="/api/users").mock(return_value=_json({}))
    orders = respx.get(host="app.example.com", path="/api/orders/create").mock(
        return_value=_text("nope", status=405)
    )
    signout = respx.get(host="app.example.com", path="/account/sign-out").mock(
        return_value=_html("bye")
    )

    result = await _crawl(manager)

    assert not cdn.called and not other.called  # cross-origin bundles never fetched
    assert users.called and orders.called and not signout.called
    assert result.endpoints_from_js == [
        BASE + "/api/orders/create",
        BASE + "/api/users?page=1",
        BASE + "/graphql/q",
    ]
    assert result.links_found == 4  # three endpoints + the excluded sign-out
    assert any(i.name == "page" and i.url == BASE + "/api/users" for i in result.inputs)


@respx.mock
async def test_script_fetches_are_bounded(manager: ScopeManager) -> None:
    _auth(manager)
    tags = "".join(f'<script src="/s{i}.js"></script>' for i in range(MAX_SCRIPTS + 5))
    respx.get(host="app.example.com", path="/").mock(return_value=_html(tags))
    routes = [
        respx.get(host="app.example.com", path=f"/s{i}.js").mock(
            return_value=_text(f'"/api/ep{i}/list"', "text/javascript")
        )
        for i in range(MAX_SCRIPTS + 5)
    ]
    respx.get(host="app.example.com", path__startswith="/api/").mock(return_value=_json({}))

    result = await _crawl(manager)
    assert sum(1 for r in routes if r.called) == MAX_SCRIPTS
    assert len(result.endpoints_from_js) == MAX_SCRIPTS


# ------------------------------------------------------------ JSON walking


@respx.mock
async def test_json_responses_are_walked_for_links(manager: ScopeManager) -> None:
    _auth(manager)
    respx.get(host="app.example.com", path="/").mock(
        return_value=_html('<a href="/api/items">items</a>')
    )
    respx.get(host="app.example.com", path="/api/items").mock(
        return_value=_json({
            "items": [{"href": "/api/items/7"}],
            "next": "https://app.example.com/api/items?page=2&sort=asc",
            "docs": "https://docs.example.net/api",
        })
    )
    item = respx.get(host="app.example.com", path="/api/items/7").mock(return_value=_json({}))
    docs = respx.get(host="docs.example.net").mock(return_value=_json({}))

    result = await _crawl(manager)

    assert item.called and not docs.called
    assert BASE + "/api/items" in result.urls_visited  # JSON pages count as pages
    names = {(i.name, str(i.location)) for i in result.inputs}
    assert ("page", "query") in names and ("sort", "query") in names
    assert ("id", "path") in names  # /api/items/{id}
    assert result.pages_crawled == 4  # seed, items, items?page=2, items/7


@respx.mock
async def test_malformed_json_does_not_stop_the_crawl(manager: ScopeManager) -> None:
    _auth(manager)
    respx.get(host="app.example.com", path="/").mock(
        return_value=_html('<a href="/api/bad">bad</a><a href="/after">after</a>')
    )
    respx.get(host="app.example.com", path="/api/bad").mock(
        return_value=httpx.Response(
            200, text="{oops", headers={"content-type": "application/json"}
        )
    )
    after = respx.get(host="app.example.com", path="/after").mock(return_value=_html("ok"))
    result = await _crawl(manager)
    assert after.called
    assert result.pages_crawled == 3


# --------------------------------------------------------- template collapse


@respx.mock
async def test_repeated_route_instances_collapse_after_two_samples(
    manager: ScopeManager,
) -> None:
    _auth(manager)
    links = "".join(f'<a href="/users/{i}?tab=t{i}">u{i}</a>' for i in range(1, 6))
    links += '<a href="/users/5/orders/77">order</a>'
    respx.get(host="app.example.com", path="/").mock(return_value=_html(links))
    users = [
        respx.get(host="app.example.com", path=f"/users/{i}").mock(return_value=_html("u"))
        for i in range(1, 6)
    ]
    order = respx.get(host="app.example.com", path="/users/5/orders/77").mock(
        return_value=_html("o")
    )

    result = await _crawl(manager)

    assert [r.called for r in users] == [True, True, False, False, False]
    assert order.called  # a different template gets its own samples
    assert result.pages_crawled == 4
    assert result.templates_collapsed == 1
    # Query params of the collapsed (unfetched) instances are still captured.
    tabs = [i for i in result.inputs if i.name == "tab"]
    assert {i.url for i in tabs} == {BASE + f"/users/{i}" for i in range(1, 6)}
    paths = _by_location(result, InputLocation.PATH)
    assert {(i.url, i.name, i.example_value) for i in paths} >= {
        (BASE + "/users/{id}", "id", "1"),
        (BASE + "/users/{id}/orders/77", "id", "5"),
        (BASE + "/users/5/orders/{id2}", "id2", "77"),
    }


@respx.mock
async def test_template_collapse_can_be_disabled(manager: ScopeManager) -> None:
    _auth(manager)
    links = "".join(f'<a href="/users/{i}">u{i}</a>' for i in range(1, 5))
    respx.get(host="app.example.com", path="/").mock(return_value=_html(links))
    users = [
        respx.get(host="app.example.com", path=f"/users/{i}").mock(return_value=_html("u"))
        for i in range(1, 5)
    ]
    result = await _crawl(manager, CrawlConfig(collapse_templates=False))
    assert all(r.called for r in users)
    assert result.templates_collapsed == 0


# ------------------------------------------------- header and cookie inputs


@respx.mock
async def test_header_and_cookie_inputs_are_synthesized_per_endpoint(
    manager: ScopeManager,
) -> None:
    _auth(manager)
    respx.get(host="app.example.com", path="/").mock(
        return_value=httpx.Response(
            200,
            text='<a href="/a?q=1">a</a>',
            headers=[
                ("content-type", "text/html"),
                ("set-cookie", "sid=abc123; Path=/; HttpOnly"),
                ("set-cookie", "theme=dark"),
            ],
        )
    )
    respx.get(host="app.example.com", path="/a").mock(
        return_value=_html("a", **{"set-cookie": "sid=changed"})
    )

    result = await _crawl(manager)

    headers = _by_location(result, InputLocation.HEADER)
    assert {(i.url, i.name) for i in headers} == {
        (url, name)
        for url in (BASE + "/", BASE + "/a")
        for name in ("User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host")
    }
    assert all(i.example_value for i in headers)
    cookies = _by_location(result, InputLocation.COOKIE)
    assert {(i.url, i.name, i.example_value) for i in cookies} == {
        (BASE + "/", "sid", "abc123"), (BASE + "/", "theme", "dark"),
        (BASE + "/a", "sid", "abc123"), (BASE + "/a", "theme", "dark"),
    }
    # Synthesized inputs follow the discovered ones (stable report ordering), and
    # the transport builds a header probe from each of them.
    assert result.inputs[0].name == "q"
    assert mutate(headers[0], "x").headers == {headers[0].name: "x"}


@respx.mock
async def test_header_inputs_are_bounded_and_optional(manager: ScopeManager) -> None:
    _auth(manager)
    links = "".join(f'<a href="/p{i}">p</a>' for i in range(60))
    respx.get(host="app.example.com", path="/").mock(return_value=_html(links))
    respx.get(host="app.example.com", path__startswith="/p").mock(return_value=_html("p"))

    result = await _crawl(manager, CrawlConfig(max_depth=1, max_pages=100))
    assert result.pages_crawled == 61
    assert len(_by_location(result, InputLocation.HEADER)) == 50 * 4

    result = await _crawl(
        manager, CrawlConfig(max_depth=1, max_pages=100, emit_header_and_cookie_inputs=False)
    )
    assert _by_location(result, InputLocation.HEADER) == []


# ---------------------------------------------------------- budget and stop


@respx.mock
async def test_new_sources_respect_max_pages_and_should_stop(manager: ScopeManager) -> None:
    _auth(manager)
    respx.get(host="app.example.com", path="/").mock(
        return_value=_html('<script src="/app.js"></script>')
    )
    respx.get(host="app.example.com", path="/app.js").mock(
        return_value=_text('"/api/a/1"; "/api/b/2";', "text/javascript")
    )
    respx.get(host="app.example.com", path="/sitemap.xml").mock(
        return_value=_text("<urlset><url><loc>https://app.example.com/s</loc></url></urlset>")
    )
    api = respx.get(host="app.example.com", path__startswith="/api/").mock(
        return_value=_json({})
    )
    s = respx.get(host="app.example.com", path="/s").mock(return_value=_html("s"))

    result = await _crawl(manager, CrawlConfig(max_depth=2, max_pages=1))
    assert result.pages_crawled == 1
    assert not api.called and not s.called
    assert result.links_found == 3  # discovered and counted, never fetched

    polls = {"n": 0}

    def stop_after_one() -> bool:
        polls["n"] += 1
        return polls["n"] > 1

    result = await _crawl(
        manager, CrawlConfig(max_depth=2, max_pages=50), should_stop=stop_after_one
    )
    assert result.pages_crawled == 1
    assert polls["n"] == 2  # polled once per page, never by the auxiliary fetches
