"""A form the page's script posts is tested where it really goes — without a browser.

CI, the CLI and saved targets crawl statically by default. A login form with no
``action`` whose jQuery handler posts ``new FormData(this)`` to its own endpoint was
read as a GET to the page: its fields were tested where nothing reads them, its
password was reported as a credential in the URL, and the endpoint where a SQL
injection lived was never reached (client engagement, 2026-11-30).
"""

from __future__ import annotations

import httpx
import respx

from detection.checks.transport_security import SecretInLinkCheck
from scanner.crawler import CrawlConfig, Crawler
from scanner.crawler.discovery import script_write_endpoints, scripted_form_endpoint
from scanner.http_engine import GuardedHttpEngine
from scanner.scope import ScopeManager

PAGE_URL = "https://app.example.com/login.php"

# The shape of the real page: an older handler commented out above the live one, at a
# different (relative) URL, with the live handler's options spanning several lines.
_SCRIPT = """
$(document).ready(function () {
  $('#login_form').submit(function(e){
    e.preventDefault();
    // $.ajax({
    //     url: "old/auth.php",
    //     type: "POST",
    // });
    /* $.post("/legacy/login.php", {}); */
    $.ajax({
        url: "/handlers/auth.php",
        type: "POST",
        data: new FormData(this),
        contentType: false,
    }).done(function (data) {});
  });
});
"""

_LOGIN_PAGE = f"""<html><body>
<form id="login_form">
  <input type="text" id="username" name="username" required>
  <input type="password" id="password" name="password" required>
  <input type="hidden" name="login" value="1">
  <button type="submit">Login</button>
</form>
<script>{_SCRIPT}</script>
</body></html>"""


def test_the_live_endpoint_is_read_and_the_commented_out_ones_are_not() -> None:
    assert script_write_endpoints([_SCRIPT], PAGE_URL) == [
        "https://app.example.com/handlers/auth.php"]


def test_the_other_ways_a_script_sends_a_write() -> None:
    scripts = [
        "$.post('/a/one', data);",
        "axios.post(\"/a/two\", body);",
        "fetch('/a/three', { method: 'POST', body: f });",
        "const x = new XMLHttpRequest(); x.open('PUT', '/a/four');",
        "fetch('/a/read-only');",                       # no write method: not a write
        "$.ajax({url: '/a/get-only', type: 'GET'});",   # a GET is not a form post
        "$.post('https://elsewhere.example/x', d);",    # another origin: out
    ]
    assert script_write_endpoints(scripts, PAGE_URL) == [
        "https://app.example.com/a/one", "https://app.example.com/a/two",
        "https://app.example.com/a/three", "https://app.example.com/a/four"]


def test_two_candidate_endpoints_are_ambiguous_so_nothing_is_guessed() -> None:
    scripts = ["$.post('/a/one', d); $.post('/a/two', d);"]
    assert scripted_form_endpoint(["login_form"], scripts, PAGE_URL, scripted_forms=1) is None


def test_the_form_must_be_the_one_the_script_means() -> None:
    scripts = ["$('#newsletter').submit(function(){ $.post('/a/subscribe', d); });"]
    # Two script-handled forms, and only one is named: the other must not borrow it.
    assert scripted_form_endpoint(["login_form"], scripts, PAGE_URL, scripted_forms=2) is None
    assert scripted_form_endpoint(["newsletter"], scripts, PAGE_URL, scripted_forms=2) == (
        "https://app.example.com/a/subscribe")
    # The page's only script-handled form needs no name.
    assert scripted_form_endpoint([], scripts, PAGE_URL, scripted_forms=1) == (
        "https://app.example.com/a/subscribe")


async def _crawl(manager: ScopeManager, page: str):  # type: ignore[no-untyped-def]
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.get(PAGE_URL).mock(return_value=httpx.Response(
        200, headers={"content-type": "text/html"}, text=page))
    respx.route(host="app.example.com").mock(return_value=httpx.Response(404))
    async with GuardedHttpEngine(manager) as engine:
        return await Crawler(engine, CrawlConfig(max_depth=0, max_pages=1)).crawl(PAGE_URL)


@respx.mock
async def test_the_form_is_tested_at_the_endpoint_its_script_posts_to(manager) -> None:  # type: ignore[no-untyped-def]
    result = await _crawl(manager, _LOGIN_PAGE)
    mine = [(i.method, i.url.rsplit("/", 1)[-1], str(i.location), i.name)
            for i in result.inputs if i.name in {"username", "password"}]
    assert ("POST", "auth.php", "body", "username") in mine
    assert ("POST", "auth.php", "body", "password") in mine
    # Not also a GET to the page, which nothing reads.
    assert not any(i.url.endswith("/login.php") and i.name in {"username", "password"}
                   for i in result.inputs)
    # The hidden field rides along as the form's own context, as for any form.
    posted = next(i for i in result.inputs if i.name == "username")
    assert posted.siblings.get("login") == "1"


@respx.mock
async def test_that_form_is_not_a_credential_in_the_url(manager) -> None:  # type: ignore[no-untyped-def]
    result = await _crawl(manager, _LOGIN_PAGE)
    assert await SecretInLinkCheck().run(result.inputs, [], prober=None) == []  # type: ignore[arg-type]


@respx.mock
async def test_a_form_with_its_own_action_is_left_alone(manager) -> None:  # type: ignore[no-untyped-def]
    page = _LOGIN_PAGE.replace('<form id="login_form">',
                               '<form id="login_form" action="/real/login" method="post">')
    result = await _crawl(manager, page)
    urls = {i.url for i in result.inputs if i.name == "username"}
    assert urls == {"https://app.example.com/real/login"}


@respx.mock
async def test_an_explicit_get_form_is_not_borrowed_by_a_post_script(manager) -> None:  # type: ignore[no-untyped-def]
    page = _LOGIN_PAGE.replace('<form id="login_form">', '<form id="login_form" method="get">')
    result = await _crawl(manager, page)
    got = [i for i in result.inputs if i.name == "username"]
    assert got and all(i.method == "GET" and i.url.endswith("/login.php") for i in got)


@respx.mock
async def test_a_form_without_a_script_still_submits_to_its_own_page(manager) -> None:  # type: ignore[no-untyped-def]
    page = '<html><body><form method="post"><input name="q"></form></body></html>'
    result = await _crawl(manager, page)
    got = [i for i in result.inputs if i.name == "q"]
    assert got and got[0].method == "POST" and got[0].url.endswith("/login.php")
