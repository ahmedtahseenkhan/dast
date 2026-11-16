"""Realistic form values: probes carry siblings the form will accept, and the crawler
follows GET forms to the pages they lead to — never submitting a POST form."""

from __future__ import annotations

import httpx
import pytest
import respx

from scanner.crawler import CrawlConfig, Crawler
from scanner.formfill import fill, generate_for_pattern, get_submission_url, value_for
from scanner.http_engine import GuardedHttpEngine
from scanner.scope import ScopeManager


# --------------------------------------------------------------- value choice
@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ({"name": "contact", "type": "email"}, "scanner@example.com"),
        ({"name": "user_phone"}, "+15555550123"),
        ({"name": "x", "autocomplete": "shipping given-name"}, "Alex"),
        ({"name": "x", "label": "Company name"}, "Example Ltd"),
        ({"name": "zip", "pattern": r"\d{5}"}, "12345"),
        ({"name": "ref", "pattern": "[A-Z]{2}[0-9]{4}"}, "AA0000"),
        ({"name": "qty", "type": "number", "min": "5", "max": "10"}, "5"),
        ({"name": "n", "type": "number", "min": "10", "max": "20", "step": "5"}, "10"),
        ({"name": "title", "maxlength": "5"}, "Secur"),
        ({"name": "nickname", "minlength": "15"}, "scanner_useraaa"),
        ({"name": "x", "label": "Street name"}, "1 Example Street"),
        ({"name": "x", "label": "Your name"}, "Alex Taylor"),
        ({"name": "when", "type": "date"}, "2026-01-15"),
        ({"name": "pw", "type": "password"}, "Sc4nner!Passw0rd"),
        ({"name": "about", "type": "textarea"}, "Hello from the security scan."),
        ({"name": "plan", "type": "select", "options": ["", "basic", "pro"]}, "basic"),
        ({"name": "plan", "type": "select", "options": ["basic", "pro"], "selected": "pro"},
         "pro"),
    ],
)
def test_value_for(field: dict, expected: str) -> None:
    assert value_for(field) == expected


@pytest.mark.parametrize("name", ["card_number", "cvv", "otp", "captcha_answer", "iban"])
def test_secrets_and_payment_fields_are_never_invented(name: str) -> None:
    assert value_for({"name": name}) == ""


def test_page_defaults_are_kept() -> None:
    assert value_for({"name": "csrf", "type": "hidden", "value": "tok"}) == "tok"
    assert value_for({"name": "email", "value": "preset@corp.test"}) == "preset@corp.test"


def test_pattern_generation() -> None:
    assert generate_for_pattern(r"\d{3}-\d{4}") == "000-0000"
    assert generate_for_pattern("[a-z]+") == "a"
    assert generate_for_pattern("(foo|bar)") is None  # never guessed at


def test_fill_behaves_like_a_browser() -> None:
    values = fill([
        {"name": "q"},
        {"name": "size", "type": "radio", "value": "s"},
        {"name": "size", "type": "radio", "value": "m", "checked": True},
        {"name": "news", "type": "checkbox", "value": "yes"},           # unchecked: omitted
        {"name": "go", "type": "submit", "value": "Search"},
        {"name": "lucky", "type": "submit", "value": "Lucky"},          # not the clicked one
    ])
    assert values == {"q": "test", "size": "m", "go": "Search"}


def test_only_safe_get_forms_are_submitted() -> None:
    fields = [{"name": "q"}]
    assert get_submission_url("https://a.test/search", "GET", fields) == \
        "https://a.test/search?q=test"
    assert get_submission_url("https://a.test/search", "POST", fields) is None
    assert get_submission_url("https://a.test/items/delete", "GET", fields) is None
    assert get_submission_url("https://a.test/search", "GET", []) is None


def test_a_get_form_with_a_password_is_never_submitted() -> None:
    # DVWA's change-password form is GET; submitting it with the fill value in both
    # boxes changed the account's password and the scan's re-login failed.
    change = [{"name": "password_new", "type": "password"},
              {"name": "password_conf", "type": "password"},
              {"name": "Change", "type": "submit", "value": "Change"}]
    assert get_submission_url("https://a.test/vulnerabilities/csrf/", "GET", change) is None
    login = [{"name": "username"}, {"name": "password", "type": "password"}]
    assert get_submission_url("https://a.test/brute/", "GET", login) is None


# ------------------------------------------------------------------ crawler
SITE = {
    "/": """<html><body>
      <form method="post" action="/contact">
        <label for="em">Your email</label><input id="em" name="from" type="text">
        <input name="postcode" pattern="\\d{5}">
        <textarea name="message"></textarea>
        <select name="topic"><option value="">Pick one</option>
          <option value="sales">Sales</option></select>
        <input type="checkbox" name="subscribe" value="1">
        <input type="hidden" name="csrf" value="tok">
        <input type="submit" name="send" value="Send">
      </form>
      <form method="get" action="/search"><input name="q"><input type="submit" value="Go"></form>
      <form method="get" action="/account/delete"><input name="id" value="7"></form>
      <form method="get" action="/sign-out"><input name="now" value="1"></form>
    </body></html>""",
    "/search": "<html><body><a href='/article/42'>result</a></body></html>",
    "/article/42": "<html><body>an article</body></html>",
}


def _html(body: str) -> httpx.Response:
    return httpx.Response(200, text=body, headers={"content-type": "text/html; charset=utf-8"})


@respx.mock
async def test_crawler_fills_siblings_and_follows_get_forms(manager: ScopeManager) -> None:
    for path, body in SITE.items():
        respx.get(host="app.example.com", path=path).mock(return_value=_html(body))
    contact = respx.post(host="app.example.com", path="/contact").mock(return_value=_html(""))
    delete = respx.get(host="app.example.com", path="/account/delete").mock(
        return_value=_html(""))
    signout = respx.get(host="app.example.com", path="/sign-out").mock(return_value=_html(""))
    manager.authorize("app.example.com", authorized_by="tester@corp")

    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=3, max_pages=20)).crawl(
            "https://app.example.com/"
        )

    by_name = {i.name: i for i in result.inputs if i.url.endswith("/contact")}
    sib = by_name["message"].siblings
    assert sib["from"] == "scanner@example.com"      # from its label, not its name
    assert sib["postcode"] == "12345"
    assert sib["topic"] == "sales"                   # first real option, not the placeholder
    assert sib["subscribe"] == "1"                   # checkbox: its own value, as before
    assert sib["csrf"] == "tok"                      # the page's token, untouched
    assert by_name["from"].siblings["message"] == "Hello from the security scan."
    assert by_name["message"].example_value == "Hello from the security scan."

    # The search form was submitted, and the page only it leads to was crawled.
    assert any(u.startswith("https://app.example.com/search?q=test") for u in result.urls_visited)
    assert "https://app.example.com/article/42" in result.urls_visited
    # Never: a POST form, a destructive GET form, or a sign-out form.
    assert not contact.called and not delete.called and not signout.called


@respx.mock
async def test_get_form_submission_can_be_switched_off(manager: ScopeManager) -> None:
    for path, body in SITE.items():
        respx.get(host="app.example.com", path=path).mock(return_value=_html(body))
    manager.authorize("app.example.com", authorized_by="tester@corp")
    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(
            engine, CrawlConfig(max_depth=3, max_pages=20, submit_get_forms=False)
        ).crawl("https://app.example.com/")
    assert not any("/search" in u for u in result.urls_visited)
