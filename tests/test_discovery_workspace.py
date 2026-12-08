"""The discovery workspace: hosts found under the organisation's domains, kept and ranked.

A run records what certificate logs and DNS find under each root, skipping exclusions
and dead names. Each host gets an exposure score with its reasons, from DNS and what
earlier scans know. A host already authorized for scanning also gets one GET of its home
page per run (switchable); a host nobody authorized is never sent anything.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api import discovery
from api.state import AppState
from detection import Finding, Severity
from recon.discovery import DiscoveredHost, DiscoveryResult
from reports.exposure import read_answer, score_host
from scanner.scope import ScopeConfig, ScopeRule

NOW = datetime(2026, 12, 5, tzinfo=UTC)


# ------------------------------------------------------------------ the score
def test_the_score_says_why_and_is_the_same_every_time() -> None:
    plain = score_host("www.example.com", addresses=["93.184.216.34"],
                       last_scanned=NOW - timedelta(days=3), now=NOW)
    assert plain.band == "low" and plain.score == 10
    risky = score_host("jenkins-old.example.com", addresses=["93.184.216.35"], now=NOW)
    assert any("build or operations tool" in r for r in risky.reasons)
    assert any("legacy or backup" in r for r in risky.reasons)
    assert any("never been scanned" in r for r in risky.reasons)
    assert risky.score == 10 + 20 + 15 + 25 and risky.band == "high"
    assert score_host("jenkins-old.example.com", addresses=["93.184.216.35"], now=NOW) == risky
    # "badminton" is not "admin".
    assert not any("administration" in r for r in score_host(
        "badminton.example.com", addresses=["1.1.1.1"], now=NOW).reasons)


def test_a_dangling_cname_and_a_private_address_are_named() -> None:
    gone = score_host("docs.example.com", cname_chain=["acme.github.io"], now=NOW)
    assert any("GitHub Pages" in r and "takeover" in r for r in gone.reasons)
    inside = score_host("intranet.example.com", addresses=["10.0.4.2"], now=NOW,
                        last_scanned=NOW)
    assert any("private address (10.0.4.2)" in r for r in inside.reasons)


def test_open_issues_and_a_stale_scan_raise_it() -> None:
    known = score_host("shop.example.com", addresses=["1.2.3.4"],
                       last_scanned=NOW - timedelta(days=200),
                       open_issues={"high": 2, "low": 5}, now=NOW)
    assert any("200 days ago" in r for r in known.reasons)
    assert any("2 open high issues" in r for r in known.reasons)


def test_what_a_home_page_showed_is_scored_with_its_reasons() -> None:
    answer = {**read_answer(
        url="http://old.example.com/", status=200,
        headers={"Server": "Apache/2.4.29 (Ubuntu)"},
        body="<title>Apache2 Ubuntu Default Page: It works</title>", https_failed=True),
        "answered": True}
    assert answer["default_page"] and answer["plain_http_only"] and not answer["sign_in_form"]
    base = score_host("old.example.com", addresses=["1.2.3.4"], last_scanned=NOW, now=NOW)
    seen = score_host("old.example.com", addresses=["1.2.3.4"], last_scanned=NOW,
                      answer=answer, now=NOW)
    assert seen.score == base.score + 10 + 5 + 10
    assert any("default page" in r for r in seen.reasons)
    assert any("Apache/2.4.29" in r for r in seen.reasons)
    assert any("only over plain HTTP" in r for r in seen.reasons)
    # Redirected on to HTTPS: not "plain HTTP only".
    assert not read_answer(url="http://a.example.com/", status=301,
                           headers={"Location": "https://a.example.com/"}, body="",
                           https_failed=True)["plain_http_only"]
    login = read_answer(url="https://a.example.com/", status=200, headers={},
                        body='<form><input name=u><input type="password" name=p></form>',
                        https_failed=False)
    assert login["sign_in_form"]
    silent = score_host("old.example.com", addresses=["1.2.3.4"], last_scanned=NOW,
                        answer={"answered": False}, now=NOW)
    assert silent.score == base.score and any("did not answer" in r for r in silent.reasons)


# -------------------------------------------------------------------- a run
def _fake_discover(found: dict[str, list[tuple[str, tuple[str, ...]]]], calls: list):  # type: ignore[no-untyped-def]
    async def discover(root, *, resolve, max_hosts, include_ct):  # type: ignore[no-untyped-def]
        calls.append((root, include_ct))
        return DiscoveryResult(root=root, hosts=[
            DiscoveredHost(host=h, source="certificate-transparency (crt.sh)", addresses=a)
            for h, a in found.get(root, [])])
    return discover


async def _cname(host: str) -> list[str]:
    return ["acme.github.io"] if host.startswith("docs.") else []


async def test_a_run_records_hosts_skipping_exclusions_and_dead_names() -> None:
    state = AppState(audit_path=None)
    discovery.save_settings(state, seeds=["Example.com"], exclusions=["*.dev.example.com"],
                            include_targets=False, actor="t")
    calls: list = []
    found = {"example.com": [("www.example.com", ("1.2.3.4",)),
                             ("api.dev.example.com", ("1.2.3.5",)),
                             ("docs.example.com", ()),     # dangling CNAME: kept
                             ("gone.example.com", ())]}    # dead name: dropped
    status = await discovery.run(state, discover=_fake_discover(found, calls),
                                 resolve_cname=_cname, actor="t")
    assert status["state"] == "done" and status["hosts"] == 2 and status["new_hosts"] == 2
    assert calls == [("example.com", False)]  # certificate logs off in tests
    hosts = {h["host"]: h for h in state.repo.list_discovered()}
    assert set(hosts) == {"www.example.com", "docs.example.com"}
    assert hosts["docs.example.com"]["cname"] == ["acme.github.io"]
    again = await discovery.run(state, discover=_fake_discover(found, calls),
                                resolve_cname=_cname)
    assert again["new_hosts"] == 0


# --------------------------------------------------------------------- API
@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def test_the_workspace_ranks_ignores_and_exports(client: TestClient) -> None:
    st = apimain.state
    st.repo.upsert_discovered("www.example.com", root="example.com", source="dns-wordlist",
                              addresses=["1.2.3.4"], cname=[])
    st.repo.upsert_discovered("admin.example.com", root="example.com", source="dns-wordlist",
                              addresses=["1.2.3.5"], cname=[])
    st.repo.create_scan({"id": "s1", "seed_url": "https://www.example.com/",
                         "target": "www.example.com", "status": "completed",
                         "created_at": datetime.now(UTC), "finished_at": datetime.now(UTC),
                         "result": {}})
    st.repo.save_findings("s1", [Finding(
        check_id="sql-injection", title="x", severity=Severity.HIGH, confidence=0.9,
        cwe="CWE-89", target_url="https://www.example.com/a", param="q", location="query")])
    body = client.get("/discovery").json()
    ranked = [h["host"] for h in body["hosts"]]
    assert ranked[0] == "admin.example.com"  # never scanned, an admin interface
    www = next(h for h in body["hosts"] if h["host"] == "www.example.com")
    assert any("open high issue" in r for r in www["reasons"])

    ignored = client.post("/discovery/hosts/admin.example.com/status",
                          json={"status": "ignored", "note": "decommissioned"})
    assert ignored.status_code == 200 and ignored.json()["status"] == "ignored"
    assert client.post("/discovery/hosts/nope.example.com/status",
                       json={"status": "ignored"}).status_code == 404
    csv = client.get("/discovery.csv")
    assert csv.status_code == 200 and csv.text.splitlines()[0].startswith("host,score,band")
    assert "admin.example.com" in csv.text


def test_settings_are_saved_and_a_run_needs_something_to_look_up(client: TestClient) -> None:
    assert client.post("/discovery/run").status_code == 422
    saved = client.put("/discovery/settings", json={
        "seeds": ["Example.COM", " "], "exclusions": ["*.test.example.com"],
        "include_targets": False})
    assert saved.status_code == 200 and saved.json()["seeds"] == ["example.com"]
    assert client.get("/discovery").json()["roots"] == ["example.com"]


# ------------------------------------------- home pages of authorized hosts only
def _two_host_state() -> AppState:
    state = AppState(audit_path=None)
    discovery.save_settings(state, seeds=["example.com"], exclusions=[],
                            include_targets=False, actor="t")
    # app.example.com is in scope and authorized; other.example.com is neither.
    state.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="t")
    return state


_FOUND = {"example.com": [("app.example.com", ("93.184.216.34",)),
                          ("other.example.com", ("93.184.216.35",))]}


async def _no_cname(host: str) -> list[str]:
    return []


@respx.mock(assert_all_called=False)
async def test_a_run_fetches_only_authorized_home_pages(respx_mock) -> None:  # type: ignore[no-untyped-def]
    state = _two_host_state()
    app = respx_mock.get("https://app.example.com/").mock(return_value=httpx.Response(
        200, headers={"Server": "nginx/1.18.0"},
        text='<title>Sign in</title><input type="password" name="p">'))
    other = respx_mock.route(host="other.example.com").mock(
        return_value=httpx.Response(200))
    status = await discovery.run(state, discover=_fake_discover(_FOUND, []),
                                 resolve_cname=_no_cname)
    assert status["checked"] == 1
    assert app.call_count == 1 and not other.called
    hosts = {h["host"]: h for h in discovery.ranked(state, [], now=NOW)}
    assert hosts["app.example.com"]["answer"]["sign_in_form"] is True
    assert any("asks for a password" in r for r in hosts["app.example.com"]["reasons"])
    assert any("nginx/1.18.0" in r for r in hosts["app.example.com"]["reasons"])
    assert hosts["other.example.com"]["answer"] is None


@respx.mock(assert_all_called=False)
async def test_with_the_switch_off_no_host_is_sent_anything(respx_mock) -> None:  # type: ignore[no-untyped-def]
    state = _two_host_state()
    discovery.save_settings(state, seeds=["example.com"], exclusions=[],
                            include_targets=False, check_authorized=False, actor="t")
    anything = respx_mock.route().mock(return_value=httpx.Response(200))
    status = await discovery.run(state, discover=_fake_discover(_FOUND, []),
                                 resolve_cname=_no_cname)
    assert status["checked"] == 0 and not anything.called


@respx.mock(assert_all_called=False)
async def test_no_https_answer_falls_back_to_plain_http_when_scope_allows(respx_mock) -> None:  # type: ignore[no-untyped-def]
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(rules=(ScopeRule(
        host="old.example.com", schemes=frozenset({"https", "http"})),)))
    state.authorize("old.example.com", authorized_by="t")
    respx_mock.get("https://old.example.com/").mock(side_effect=httpx.ConnectError("refused"))
    respx_mock.get("http://old.example.com/").mock(return_value=httpx.Response(
        200, text="<title>Index of /</title>"))
    answer = await state.fetch_discovered_home("old.example.com")
    assert answer is not None and answer["answered"] and answer["listing"]
    assert answer["plain_http_only"] and answer["url"] == "http://old.example.com/"
    assert await state.fetch_discovered_home("unknown.example.com") is None


# --------------------------------------------- authorizing hosts from the list
def _listed(st, *hosts: str) -> None:  # type: ignore[no-untyped-def]
    for host in hosts:
        st.repo.upsert_discovered(host, root="example.com", source="dns-wordlist",
                                  addresses=["93.184.216.34"], cname=[])
    # Keep the tests offline: no home-page fetch after authorizing.
    discovery.save_settings(st, seeds=["example.com"], exclusions=[], include_targets=False,
                            check_authorized=False, actor="t")


def test_hosts_on_the_list_are_authorized_with_an_attestation(client: TestClient) -> None:
    st = apimain.state
    _listed(st, "app.example.com", "old.example.com")
    unattested = client.post("/discovery/authorize", json={"hosts": ["app.example.com"]})
    assert unattested.status_code == 400 and not st.scope.is_authorized("app.example.com")
    resp = client.post("/discovery/authorize", json={
        "hosts": ["app.example.com", "OLD.example.com", "elsewhere.test"],
        "authorized_by": "t", "confirm": True})
    assert resp.status_code == 200, resp.text
    outcome = {r["host"]: r for r in resp.json()["results"]}
    assert outcome["app.example.com"]["authorized"] and outcome["old.example.com"]["authorized"]
    assert not outcome["elsewhere.test"]["authorized"]  # only hosts on the list
    assert "discovery list" in outcome["elsewhere.test"]["reason"]
    assert st.scope.is_authorized("app.example.com")
    assert not st.scope.is_authorized("elsewhere.test")
    assert st.scope.evaluate("https://app.example.com/a").allowed
    assert not st.scope.evaluate("http://app.example.com/a").allowed  # the scheme chosen
    listed = {h["host"]: h for h in client.get("/discovery").json()["hosts"]}
    assert listed["app.example.com"]["authorized"]


def test_ownership_verification_still_applies_host_by_host(client: TestClient,
                                                            monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_TARGET_VERIFICATION", "1")
    st = apimain.state
    _listed(st, "app.example.com")
    resp = client.post("/discovery/authorize", json={
        "hosts": ["app.example.com"], "authorized_by": "t", "confirm": True})
    result = resp.json()["results"][0]
    assert result["authorized"] is False and "verif" in result["reason"]
    assert not st.scope.is_authorized("app.example.com")


async def test_home_page_fetches_carry_on_after_the_answer(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Review of PR #4: past the wait the remaining fetches were cancelled, though the
    answer said they were still going, and the UI showed nothing."""
    import asyncio

    from api import routes_discovery

    apimain.state = st = AppState(audit_path=None)
    st.repo.upsert_discovered("app.example.com", root="example.com", source="dns-wordlist",
                              addresses=["93.184.216.34"], cname=[])
    discovery.save_settings(st, seeds=["example.com"], exclusions=[], include_targets=False,
                            check_authorized=True, actor="t")

    async def slow_home(host: str) -> dict:
        await asyncio.sleep(0.3)
        return {"answered": True, "status": 200, "title": "Home"}

    monkeypatch.setattr(st, "fetch_discovered_home", slow_home)
    monkeypatch.setattr(routes_discovery, "_CHECK_WAIT_S", 0.05)
    transport = httpx.ASGITransport(app=apimain.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as ac:
        resp = await ac.post("/discovery/authorize", json={
            "hosts": ["app.example.com"], "authorized_by": "t", "confirm": True})
    assert resp.status_code == 200 and resp.json()["checked"] == -1
    await asyncio.wait_for(asyncio.gather(*routes_discovery._CHECKS_RUNNING), timeout=5)
    host = next(h for h in st.repo.list_discovered() if h["host"] == "app.example.com")
    assert (host.get("answer") or {}).get("title") == "Home"


# ----------------------------------------- organisation certificates and reverse DNS
async def test_organisation_certificates_and_reverse_dns_add_hosts(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    state = AppState(audit_path=None)
    discovery.save_settings(state, seeds=["example.com"], exclusions=["*.skip.example.org"],
                            include_targets=False, check_authorized=False,
                            organisations=["  Example   Ltd "], actor="t")
    assert discovery.settings(state)["organisations"] == ["Example Ltd"]
    monkeypatch.setattr(discovery.related_hosts, "lookup_setting",
                        lambda st: {"enabled": True})  # certificate logs on
    asked: list[str] = []

    async def orgs(name: str) -> list[str]:
        asked.append(name)
        return ["shop.example.org", "a.skip.example.org"]

    async def ptr(address: str) -> list[str]:
        return {"93.184.216.34": ["mail.example.com", "edge.cdn-provider.net"]}.get(address, [])

    async def addresses(host: str) -> tuple[str, ...]:
        return ("93.184.216.99",)

    found = {"example.com": [("www.example.com", ("93.184.216.34",))]}
    status = await discovery.run(state, discover=_fake_discover(found, []),
                                 resolve_cname=_no_cname, org_lookup=orgs,
                                 reverse_lookup=ptr, resolve_addresses=addresses)
    hosts = {h["host"]: h for h in state.repo.list_discovered()}
    assert asked == ["Example Ltd"]
    assert hosts["shop.example.org"]["root"] == "example.org"  # another domain it owns
    assert "a.skip.example.org" not in hosts  # exclusions still apply
    assert "certificate organisation (Example Ltd)" in hosts["shop.example.org"]["sources"]
    assert "reverse DNS" in hosts["mail.example.com"]["sources"]  # under a known domain
    assert "edge.cdn-provider.net" not in hosts  # a stranger's name is not kept
    assert status["hosts"] == 3


async def test_without_certificate_logs_no_organisation_is_sent(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    state = AppState(audit_path=None)
    discovery.save_settings(state, seeds=["example.com"], exclusions=[], include_targets=False,
                            check_authorized=False, organisations=["Example Ltd"], actor="t")
    asked: list[str] = []

    async def orgs(name: str) -> list[str]:
        asked.append(name)
        return []

    await discovery.run(state, discover=_fake_discover({}, []), resolve_cname=_no_cname,
                        org_lookup=orgs)
    assert asked == []  # the switch is off in tests: the name never leaves
