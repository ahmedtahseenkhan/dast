"""A target that redirects to its own www. twin is followed (api/state.py
_follow_own_redirect); any other redirect still needs its own authorization.

A client site switched its bare domain to a 301 onto www. overnight, and every
rescan crawled 0 pages and asked the operator to add the address by hand."""

from __future__ import annotations

import httpx
import respx

from api.state import AppState
from scanner.scope import ScopeConfig, ScopeRule

_PAGE = ("<html><body><h1>News</h1><a href='/world'>World</a>"
         "<form action='/search'><input name='q'></form></body></html>")


def _state(host: str, scheme: str = "https") -> AppState:
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host=host, schemes=frozenset({scheme})),)))
    state.authorize(host, authorized_by="ops@client.example")
    return state


def _site(from_host: str, to_url: str, served_host: str) -> respx.Route:
    """The redirecting host, and the host it points at; returns the latter's route so a
    test can tell whether the scan ever reached it."""
    respx.route(host=from_host).mock(return_value=httpx.Response(
        301, headers={"location": to_url}))
    return respx.route(host=served_host).mock(return_value=httpx.Response(
        200, text=_PAGE, headers={"content-type": "text/html"}))


@respx.mock
async def test_bare_domain_moved_to_www_is_followed() -> None:
    www = _site("newsroom.example", "https://www.newsroom.example/", "www.newsroom.example")
    state = _state("newsroom.example")
    record = state.create_scan("https://newsroom.example/", max_depth=1, active=False)
    await state.run_scan(record)
    assert www.called  # the site's pages were reached and tested
    assert "https://www.newsroom.example" in (record.additional_origins or [])
    grant = next(a for a in state.scope.authorizations()
                 if a.target == "www.newsroom.example")
    assert grant.method == "www-alias" and grant.authorized_by == "ops@client.example"
    # The scan's attestation names the twin it reached.
    assert "https://www.newsroom.example" in record.attestation["scan_origins"]


@respx.mock
async def test_www_moved_to_the_bare_domain_is_followed() -> None:
    bare = _site("www.newsroom.example", "https://newsroom.example/", "newsroom.example")
    state = _state("www.newsroom.example")
    record = state.create_scan("https://www.newsroom.example/", max_depth=1, active=False)
    await state.run_scan(record)
    assert bare.called
    assert "https://newsroom.example" in (record.additional_origins or [])


@respx.mock
async def test_a_redirect_to_another_subdomain_is_not_followed() -> None:
    login = _site("newsroom.example", "https://login.newsroom.example/",
                  "login.newsroom.example")
    state = _state("newsroom.example")
    record = state.create_scan("https://newsroom.example/", max_depth=1, active=False)
    await state.run_scan(record)
    assert not login.called
    assert not record.additional_origins
    assert not state.scope.is_authorized("login.newsroom.example")


@respx.mock
async def test_not_followed_when_ownership_verification_is_required(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_TARGET_VERIFICATION", "1")
    www = _site("newsroom.example", "https://www.newsroom.example/", "www.newsroom.example")
    state = _state("newsroom.example")
    record = state.create_scan("https://newsroom.example/", max_depth=1, active=False)
    await state.run_scan(record)
    assert not www.called and not record.additional_origins
    assert not state.scope.is_authorized("www.newsroom.example")


@respx.mock
async def test_http_upgraded_to_https_on_the_same_host_is_followed() -> None:
    # A subdomain scanned from http:// whose first answer is its own upgrade.
    respx.route(scheme="http", host="cms.newsroom.example").mock(
        return_value=httpx.Response(301, headers={"location": "https://cms.newsroom.example/"}))
    secure = respx.route(scheme="https", host="cms.newsroom.example").mock(
        return_value=httpx.Response(200, text=_PAGE, headers={"content-type": "text/html"}))
    state = _state("cms.newsroom.example", scheme="http")
    record = state.create_scan("http://cms.newsroom.example/", max_depth=1, active=False)
    await state.run_scan(record)
    assert "https://cms.newsroom.example" in (record.additional_origins or [])
    assert "https://cms.newsroom.example" in record.attestation["scan_origins"]
    assert secure.called  # the site's pages were reached and tested


@respx.mock
async def test_upgrade_then_www_two_hops_are_followed() -> None:
    respx.route(scheme="http", host="newsroom.example").mock(
        return_value=httpx.Response(301, headers={"location": "https://newsroom.example/"}))
    respx.route(scheme="https", host="newsroom.example").mock(
        return_value=httpx.Response(301, headers={"location": "https://www.newsroom.example/"}))
    www = respx.route(host="www.newsroom.example").mock(return_value=httpx.Response(
        200, text=_PAGE, headers={"content-type": "text/html"}))
    state = _state("newsroom.example", scheme="http")
    record = state.create_scan("http://newsroom.example/", max_depth=1, active=False)
    await state.run_scan(record)
    assert www.called
    assert {"https://newsroom.example", "https://www.newsroom.example"} <= set(
        record.additional_origins or [])


@respx.mock
async def test_a_downgrade_to_http_is_not_followed() -> None:
    respx.route(scheme="https", host="newsroom.example").mock(
        return_value=httpx.Response(301, headers={"location": "http://newsroom.example/"}))
    plain = respx.route(scheme="http", host="newsroom.example").mock(
        return_value=httpx.Response(200, text=_PAGE, headers={"content-type": "text/html"}))
    state = _state("newsroom.example")
    record = state.create_scan("https://newsroom.example/", max_depth=1, active=False)
    await state.run_scan(record)
    assert not plain.called and not record.additional_origins
