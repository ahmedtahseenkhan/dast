"""The scan's browser may load a page's libraries from public CDNs, and nothing else
from them (scanner/crawler/library_cdns.py).

A login form's submit handler was jQuery from Google's library CDN. The browser,
held to scope, refused the script, the handler never ran, and the endpoint the form
posts to was never found or tested (client engagement, 2026-11-29).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
import scanner.crawler.guarded_browser as gb
from api.state import AppState
from reports.html_report import render_html
from reports.model import ScanReport
from scanner.crawler import library_cdns as lc
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule

JQ = "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js"


@pytest.fixture(autouse=True)
def _default(monkeypatch):  # type: ignore[no-untyped-def]
    monkeypatch.delenv(lc.ENV, raising=False)
    lc.set_enabled(None)
    yield
    lc.set_enabled(None)


@pytest.mark.parametrize(("url", "method", "kind"), [
    (JQ, "GET", "script"),
    ("https://cdn.jsdelivr.net/npm/sweetalert2@11", "GET", "Script"),  # CDP's casing
    ("https://fonts.googleapis.com/css2?family=Inter", "GET", "stylesheet"),
    ("https://fonts.gstatic.com/s/inter/v1/a.woff2", "GET", "font"),
])
def test_a_library_download_is_allowed(url: str, method: str, kind: str) -> None:
    assert lc.library_request(url, method, kind)


@pytest.mark.parametrize(("url", "method", "kind"), [
    (JQ, "POST", "script"),                                     # not a download
    (JQ, "GET", "xhr"),                                         # the page's own call
    (JQ, "GET", "fetch"),
    (JQ, "GET", "document"),                                    # a navigation
    (JQ.replace("https://", "http://"), "GET", "script"),       # cleartext
    ("https://ajax.googleapis.com:8443/x.js", "GET", "script"),  # another port
    ("https://evil-ajax.googleapis.com/x.js", "GET", "script"),  # not the exact host
    ("https://cdn.example.net/jquery.js", "GET", "script"),     # not on the list
])
def test_anything_else_is_refused(url: str, method: str, kind: str) -> None:
    assert not lc.library_request(url, method, kind)


def test_switched_off_nothing_is_allowed(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv(lc.ENV, "0")
    assert not lc.library_request(JQ, "GET", "script")
    assert not lc.library_host("ajax.googleapis.com", 443)
    monkeypatch.delenv(lc.ENV)
    lc.set_enabled(False)  # a scan's setting wins over the environment
    assert not lc.library_request(JQ, "GET", "script")


def test_the_targets_credentials_are_not_sent() -> None:
    kept = lc.library_headers({
        "Cookie": "session=abc", "Authorization": "Bearer t", "X-Api-Key": "k",
        "Referer": "https://app.example.com/account?id=7",
        "Accept": "*/*", "User-Agent": "Chrome",
    })
    assert kept == {"Accept": "*/*", "User-Agent": "Chrome"}


def _proxy(monkeypatch) -> gb._ScopeProxy:  # type: ignore[no-untyped-def]
    async def public(host: str):  # type: ignore[no-untyped-def]
        return None

    async def pinned(host: str):  # type: ignore[no-untyped-def]
        return None

    monkeypatch.setattr(gb, "egress_refusal_resolved", public)
    monkeypatch.setattr(gb, "pinned_address", pinned)
    rule = ScopeRule(host="app.example.com", schemes=frozenset({"https"}))
    mgr = ScopeManager(ScopeConfig(rules=(rule,)), audit=AuditLog())
    mgr.authorize("app.example.com", authorized_by="tester@corp")
    return gb._ScopeProxy(mgr)


def test_the_connection_gate_opens_a_library_cdn_on_443_only(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    proxy = _proxy(monkeypatch)
    address = lambda h, p: asyncio.run(proxy._address(h, p))  # noqa: E731
    assert address("ajax.googleapis.com", 443) == "ajax.googleapis.com"
    assert address("ajax.googleapis.com", 80) is None
    assert address("tracker.example.org", 443) is None
    assert address("app.example.com", 443) == "app.example.com"
    lc.set_enabled(False)
    assert address("ajax.googleapis.com", 443) is None


def test_a_private_address_behind_a_cdn_name_is_still_refused(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    proxy = _proxy(monkeypatch)

    async def private(host: str):  # type: ignore[no-untyped-def]
        return "resolves to a private address"

    monkeypatch.setattr(gb, "egress_refusal_resolved", private)
    assert asyncio.run(proxy._address("ajax.googleapis.com", 443)) is None


# ------------------------------------------------------------------- the setting
@pytest.fixture
def client():  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None, auth_enabled=True)
    _, admin, _ = apimain.state.create_token("admin", role="admin")
    _, op, _ = apimain.state.create_token("op", role="operator")
    c = TestClient(apimain.app)
    c.admin = {"Authorization": f"Bearer {admin}"}  # type: ignore[attr-defined]
    c.op = {"Authorization": f"Bearer {op}"}  # type: ignore[attr-defined]
    return c


def test_on_by_default_and_lists_its_hosts(client) -> None:  # type: ignore[no-untyped-def]
    body = client.get("/settings/browser-library-cdns", headers=client.op).json()
    assert body["enabled"] is True and body["source"] == "default"
    assert "ajax.googleapis.com" in body["hosts"]


def test_an_admin_switches_it_off_and_an_operator_cannot(client) -> None:  # type: ignore[no-untyped-def]
    r = client.put("/settings/browser-library-cdns", json={"enabled": False}, headers=client.op)
    assert r.status_code == 403
    r = client.put("/settings/browser-library-cdns", json={"enabled": False},
                   headers=client.admin)
    assert r.status_code == 200 and r.json()["enabled"] is False
    assert r.json()["source"] == "settings"


def test_the_report_names_the_cdns_used() -> None:
    now = datetime.now(UTC)
    html = render_html(ScanReport(
        scan_id="s1", target="app.example.com", seed_url="https://app.example.com/",
        status="completed", started_at=now, finished_at=now, generated_at=now,
        findings=[], stats={"library_cdns": ["ajax.googleapis.com", "cdn.jsdelivr.net"]}))
    assert "Page libraries loaded from (not tested)" in html
    assert "ajax.googleapis.com, cdn.jsdelivr.net" in html
