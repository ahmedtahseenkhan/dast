"""A whole scan of the login shape a client engagement went wrong on, read as a client
would read the report (2026-11-30).

A login form with no ``action`` whose submit handler posts ``new FormData(this)`` to its
own endpoint, which has a blind, time-based SQL injection in the username and answers
with the same JSON whatever it is sent. The first scan found the injection at all only
by accident of a payload; its report then rated it Medium, showed a ``curl`` with no
body, and reported the password as a credential in a URL. Every piece had its own unit
test, none of which looked at the finished report. This one does, on the default
(static, no browser) crawl that CI and the CLI use.
"""

from __future__ import annotations

import http.server
import re
import threading
from urllib.parse import parse_qsl

import pytest

import api.main as apimain
from api.state import AppState
from reports import render_html
from reports.reproduction import curl_command
from scanner.scope import ScopeConfig, ScopeRule

_PAGE = b"""<!doctype html><html><body>
<form id="login_form">
  <input type="text" id="username" name="username" placeholder="Email ID" required>
  <input type="password" id="password" name="password" placeholder="Password" required>
  <input type="hidden" name="login" value="1">
  <button type="submit">Login</button>
</form>
<script>
$(document).ready(function () {
  $('#login_form').submit(function(e){
    e.preventDefault();
    // $.ajax({ url: "old/auth.php", type: "POST", data: new FormData(this) });
    $.ajax({
        url: "/handlers/auth.php",
        type: "POST",
        data: new FormData(this),
        contentType: false,
        processData: false,
    });
  });
});
</script>
</body></html>"""

_SLEEP_IN_SUBQUERY = re.compile(r"(?is)select[^)]*sleep\(\s*(\d+)")


@pytest.fixture
def login_site():  # type: ignore[no-untyped-def]
    posts: list[dict[str, str]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # type: ignore[no-untyped-def]
            pass

        def do_GET(self) -> None:  # noqa: N802
            if self.path.split("?")[0] == "/login.php":
                self.send_response(200)
                self.send_header("content-type", "text/html")
                self.end_headers()
                self.wfile.write(_PAGE)
            else:
                self.send_error(404)

        def do_POST(self) -> None:  # noqa: N802
            body = self.rfile.read(int(self.headers.get("content-length") or 0))
            fields = dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
            posts.append(fields)
            # Blind: the username is spliced into a query; a SLEEP in a derived table
            # runs whatever matches, and the answer is the same page either way.
            m = _SLEEP_IN_SUBQUERY.search(fields.get("username", ""))
            if m:
                import time

                time.sleep(min(int(m.group(1)), 5))
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"msg":"Username Or Password incorrect","msg_code":1}')

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1], posts
    finally:
        httpd.shutdown()
        httpd.server_close()


async def test_the_report_of_a_scripted_login_with_blind_sqli_is_right(login_site) -> None:  # type: ignore[no-untyped-def]
    port, _posts = login_site
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host="127.0.0.1", schemes=frozenset({"http"}), ports=frozenset({port})),)))
    state.authorize("127.0.0.1", authorized_by="tester@corp")
    record = state.create_scan(
        f"http://127.0.0.1:{port}/login.php", max_depth=0, max_pages=1, active=True,
        dynamic=False)  # the default crawl of CI, the CLI and saved targets
    await state.run_scan(record)
    assert record.status == "completed", record.error
    report = apimain._build_report(record, st=state)

    # 1. The injection is found, at the endpoint the script posts to.
    (sqli,) = [f for f in report.findings if f.check_id == "sql-injection"]
    assert (sqli.method, sqli.param) == ("POST", "username")
    assert sqli.target_url.endswith("/handlers/auth.php")

    # 2. It is rated for what it demonstrated, not held at Medium: the delay followed
    #    the requested sleep, which is the target running the injected SQL.
    assert str(sqli.severity).lower() in {"high", "critical"}
    assert "severity_before_gate" not in sqli.evidence
    assert sqli.evidence.get("timing_confirmed") is True
    assert sqli.provenance == "confirmed"

    # 3. A reader can reproduce it: the command carries the form body, and the report's
    #    request box shows what was sent.
    command = curl_command(sqli)
    assert "-X POST" in command and "--data-raw" in command and "SLEEP" in command
    html = render_html(report)
    assert "username=" in html and "Reproduce it yourself" in html

    # 4. The password field is not "a credential in a URL": the form is posted, not got.
    assert not [f for f in report.findings if f.check_id == "secret-in-url"]
