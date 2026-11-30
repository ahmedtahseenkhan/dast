"""Forms the page's script sends are found where they really post.

A PHP app's login form had no action; a jQuery submit handler posted
``new FormData(this)`` to ``/handlers/auth.php``. Read as HTML it was a GET to the page
itself, so its fields were tested where the page ignores them, and a blind SQL
injection in the real login endpoint was never reached (client engagement,
2026-11-29). The browser crawl now submits such a form, reads the request, and aborts
it, so the endpoint is tested and the crawl itself sends nothing.
"""

from __future__ import annotations

import http.server
import threading

import pytest

from scanner.crawler import CrawlConfig
from scanner.crawler.discovery import body_inputs, multipart_fields
from scanner.inputs import InputLocation
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule

_BOUNDARY = "----WebKitFormBoundaryAbC123"
_MULTIPART = (
    f"--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\n"
    "reader@newsroom.example\r\n"
    f"--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n"
    "Secret-1\r\n"
    f"--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\r\n"
    "Content-Type: image/png\r\n\r\n\x89PNG\r\n"
    f"--{_BOUNDARY}\r\nContent-Disposition: form-data; name=\"login\"\r\n\r\n1\r\n"
    f"--{_BOUNDARY}--\r\n"
)
_CTYPE = f"multipart/form-data; boundary={_BOUNDARY}"


def test_multipart_text_fields_are_read_and_file_parts_left_out() -> None:
    assert multipart_fields(_CTYPE, _MULTIPART) == {
        "username": "reader@newsroom.example", "password": "Secret-1", "login": "1"}


def test_a_multipart_body_becomes_body_inputs() -> None:
    inputs = body_inputs("https://app.example.com/handlers/auth.php", "POST", _CTYPE, _MULTIPART)
    assert [(i.name, i.location) for i in inputs] == [
        ("username", InputLocation.BODY), ("password", InputLocation.BODY),
        ("login", InputLocation.BODY)]
    assert inputs[0].siblings == {"password": "Secret-1", "login": "1"}


def test_a_multipart_body_without_a_boundary_is_ignored() -> None:
    assert body_inputs("https://app.example.com/x", "POST", "multipart/form-data",
                       _MULTIPART) == []


_LOGIN_PAGE = b"""<!doctype html><html><body>
<form id="login_form">
  <input type="text" id="username" name="username" placeholder="Email ID" required>
  <input type="password" id="password" name="password" placeholder="Password" required>
  <input type="hidden" name="login" value="1">
  <button type="submit">Login</button>
</form>
<form action="/search" method="get"><input name="q"></form>
<script>
document.getElementById('login_form').addEventListener('submit', function (e) {
  e.preventDefault();
  fetch('/handlers/auth.php', {method: 'POST', body: new FormData(this)});
});
</script>
</body></html>"""


@pytest.fixture
def scripted_login_site():  # type: ignore[no-untyped-def]
    received: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: ANN002
            pass

        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.end_headers()
            self.wfile.write(_LOGIN_PAGE)

        def do_POST(self) -> None:  # noqa: N802
            received.append(self.path)
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"msg_code": 1}')

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1], received
    finally:
        httpd.shutdown()


def _manager(port: int) -> ScopeManager:
    rule = ScopeRule(host="localhost", schemes=frozenset({"http"}), ports=frozenset({port}))
    mgr = ScopeManager(ScopeConfig(rules=(rule,)), audit=AuditLog())
    mgr.authorize("localhost", authorized_by="tester@corp")
    return mgr


async def test_the_endpoint_a_script_posts_a_form_to_is_found_and_nothing_is_sent(
        scripted_login_site) -> None:  # type: ignore[no-untyped-def]
    pytest.importorskip("playwright")
    from scanner.crawler import DynamicCrawler

    port, received = scripted_login_site
    base = f"http://localhost:{port}/login.php"
    result = await DynamicCrawler(_manager(port), CrawlConfig(max_depth=0, max_pages=1)).crawl(base)

    posted = {(i.url.rsplit("/", 1)[-1], i.method, i.name, str(i.location))
              for i in result.inputs if i.url.endswith("/handlers/auth.php")}
    assert ("auth.php", "POST", "username", "body") in posted
    assert ("auth.php", "POST", "password", "body") in posted
    assert received == []  # the crawl read the login request; it never sent it


async def test_script_forms_are_not_submitted_when_switched_off(scripted_login_site) -> None:  # type: ignore[no-untyped-def]
    pytest.importorskip("playwright")
    from scanner.crawler import DynamicCrawler

    port, _received = scripted_login_site
    config = CrawlConfig(max_depth=0, max_pages=1, submit_script_forms=False)
    result = await DynamicCrawler(_manager(port), config).crawl(f"http://localhost:{port}/login.php")
    assert not any(i.url.endswith("/handlers/auth.php") for i in result.inputs)


async def test_a_script_posted_form_is_not_reported_as_a_credential_in_the_url(
        scripted_login_site) -> None:  # type: ignore[no-untyped-def]
    """The form has no action; its script posts it. Its fields are not query parameters
    of the page, so the password must not become a "credential in a GET URL" finding
    (a client login page, 2026-11-30)."""
    pytest.importorskip("playwright")
    from detection.checks.transport_security import SecretInLinkCheck
    from scanner.crawler import DynamicCrawler

    port, _received = scripted_login_site
    base = f"http://localhost:{port}/login.php"
    result = await DynamicCrawler(_manager(port), CrawlConfig(max_depth=0, max_pages=1)).crawl(base)

    on_page = [(i.name, str(i.location)) for i in result.inputs
               if i.url.endswith("/login.php") and str(i.location) == "query"]
    assert ("password", "query") not in on_page and ("username", "query") not in on_page
    assert await SecretInLinkCheck().run(result.inputs, [], prober=None) == []  # type: ignore[arg-type]
    # The real endpoint is still found and tested.
    assert any(i.url.endswith("/handlers/auth.php") and i.name == "password"
               for i in result.inputs)
