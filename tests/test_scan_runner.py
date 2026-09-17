"""End-to-end scan runner: authorize → crawl → injectable inputs, deterministically."""

from __future__ import annotations

import httpx
import respx

from api.state import AppState
from scanner.http_engine import FormLoginConfig
from scanner.scope import ScopeConfig, ScopeRule

SITE = {
    "/": """<html><body>
        <a href="/search?q=x">s</a>
        <form method="post" action="/login">
          <input name="username"><input type="password" name="password">
        </form>
      </body></html>""",
    "/search": "<html><body>ok</body></html>",
    "/login": "<html><body>login</body></html>",
}


def _html(body: str) -> httpx.Response:
    return httpx.Response(200, text=body, headers={"content-type": "text/html"})


def _state() -> AppState:
    state = AppState(audit_path=None)
    state.scope.set_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    state.scope.authorize("app.example.com", authorized_by="tester@corp")
    return state


@respx.mock
async def test_scan_crawls_and_produces_inputs() -> None:
    for path, body in SITE.items():
        respx.get(host="app.example.com", path=path).mock(return_value=_html(body))
    state = _state()

    record = state.create_scan("https://app.example.com/", max_depth=2, max_pages=50)
    await state.run_scan(record)

    assert record.status == "completed"
    assert record.result is not None
    assert record.result["injectable_inputs"] >= 3  # q, username, password
    # OOB readiness is reported next to the coverage warnings: a remote target cannot
    # call back to the default localhost collaborator.
    assert record.result["oast"] == {
        "configured": True, "reachable_by_target": False, "base_url_host": "localhost",
    }
    names = {i.name for i in record.inputs}
    assert {"q", "username", "password"} <= names
    assert state.audit.find("scan.started")
    assert state.audit.find("scan.finished")


@respx.mock
async def test_authenticated_scan_reports_login_result() -> None:
    for path, body in SITE.items():
        respx.get(host="app.example.com", path=path).mock(return_value=_html(body))
    respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(
            200, text="Welcome", headers={"content-type": "text/html", "set-cookie": "s=1"}
        )
    )
    state = _state()

    record = state.create_scan(
        "https://app.example.com/",
        login=FormLoginConfig(
            login_url="https://app.example.com/login",
            username_field="username",
            password_field="password",
            username="a",
            password="b",
            success_contains="Welcome",
        ),
    )
    await state.run_scan(record)

    assert record.status == "completed"
    assert record.result is not None
    assert record.result["authenticated"] is True


@respx.mock
async def test_scan_failed_login_is_surfaced() -> None:
    respx.get(host="app.example.com", path="/login").mock(return_value=_html("login"))
    respx.post(host="app.example.com", path="/login").mock(
        return_value=httpx.Response(200, text="Bad", headers={"content-type": "text/html"})
    )
    state = _state()

    record = state.create_scan(
        "https://app.example.com/login",
        login=FormLoginConfig(
            login_url="https://app.example.com/login",
            username_field="u",
            password_field="p",
            username="a",
            password="b",
            success_contains="Welcome",  # never present → login fails
        ),
    )
    await state.run_scan(record)

    assert record.status == "failed"
    assert record.error is not None and "authentication_failed" in record.error
