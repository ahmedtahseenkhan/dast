"""Related hosts seen but not tested (api/related_hosts.py): which targets are looked
up, what is listed, the admin setting, and the report panel.

A client engagement (2026-11-28): another vendor's critical SQL injection was on a
subdomain the public site never links to and our report never named.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api import related_hosts as rh
from api.state import AppState
from recon.discovery import DiscoveredHost, DiscoveryResult
from reports.html_report import render_html
from reports.model import ScanReport


def _fake_discover(hosts: list[DiscoveredHost], errors: list[str] | None = None):  # type: ignore[no-untyped-def]
    calls: list[str] = []

    async def discover(root: str, **_kw):  # type: ignore[no-untyped-def]
        calls.append(root)
        return DiscoveryResult(root=root, hosts=hosts, errors=errors or [])

    return discover, calls


_NEWSROOM = [
    DiscoveredHost("newsroom.example", "seed", ("198.51.100.1",), True),
    DiscoveredHost("studio.newsroom.example", "certificate-transparency (crt.sh)", ("203.0.113.6",),
                   True),
    DiscoveredHost("old.newsroom.example", "certificate-transparency (crt.sh)", (), False),
    DiscoveredHost("mail.newsroom.example", "dns-wordlist", ("198.51.100.9",), True),
]


# ------------------------------------------------------------------ what is looked up
@pytest.mark.parametrize("seed, root", [
    ("https://newsroom.example/", "newsroom.example"),
    ("https://www.shop.example.co.uk/", "example.co.uk"),
    ("http://18.142.229.98:3000/", ""),  # an IP address
    ("http://[::1]:8080/", ""),
    ("http://localhost:27313/", ""),
    ("http://app.localhost/", ""),
    ("http://intranet/", ""),  # a single label has no registrable domain
])
def test_lookup_root(seed: str, root: str) -> None:
    assert rh.lookup_root(seed) == root


def test_ip_target_is_never_looked_up() -> None:
    discover, calls = _fake_discover(_NEWSROOM)
    out = asyncio.run(rh.lookup("http://18.142.229.98:3000/", enabled=True, discover=discover))
    assert out["status"] == "not applicable" and calls == []


def test_switched_off_sends_nothing() -> None:
    discover, calls = _fake_discover(_NEWSROOM)
    out = asyncio.run(rh.lookup("https://newsroom.example/", enabled=False, discover=discover))
    assert out["status"] == "off" and calls == []


# ------------------------------------------------------------------- what is listed
def test_lists_studio_and_drops_dead_and_scanned_hosts() -> None:
    discover, calls = _fake_discover(_NEWSROOM)
    looked_up = asyncio.run(rh.lookup("https://newsroom.example/", enabled=True, discover=discover))
    listed = rh.assemble(["newsroom.example"], [], looked_up)
    assert calls == ["newsroom.example"]
    hosts = [h["host"] for h in listed["hosts"]]
    assert hosts == ["mail.newsroom.example", "studio.newsroom.example"]  # the scanned one and the
    assert listed["lookup"] == "done"                          # dead one are left out
    studio = listed["hosts"][1]
    assert studio["sources"] == [rh.SOURCE_CT] and studio["addresses"] == ["203.0.113.6"]


def test_linked_hosts_come_first_and_merge_sources() -> None:
    discover, _ = _fake_discover(_NEWSROOM)
    looked_up = asyncio.run(rh.lookup("https://newsroom.example/", enabled=True, discover=discover))
    listed = rh.assemble(["newsroom.example"], ["https://studio.newsroom.example"], looked_up)
    assert listed["hosts"][0]["host"] == "studio.newsroom.example"
    assert listed["hosts"][0]["sources"] == [rh.SOURCE_LINKED, rh.SOURCE_CT]


def test_hosts_in_the_scan_are_not_listed() -> None:
    discover, _ = _fake_discover(_NEWSROOM)
    looked_up = asyncio.run(rh.lookup("https://newsroom.example/", enabled=True, discover=discover))
    listed = rh.assemble(["newsroom.example", "studio.newsroom.example"], [], looked_up)
    assert [h["host"] for h in listed["hosts"]] == ["mail.newsroom.example"]


def test_a_failing_lookup_never_raises_and_keeps_linked_hosts() -> None:
    async def broken(root: str, **_kw):  # type: ignore[no-untyped-def]
        raise OSError("egress refused")

    looked_up = asyncio.run(rh.lookup("https://newsroom.example/", enabled=True, discover=broken))
    assert looked_up["status"] == "failed: OSError"
    listed = rh.assemble(["newsroom.example"], ["https://api.newsroom.example"], looked_up)
    assert [h["host"] for h in listed["hosts"]] == ["api.newsroom.example"]


def test_a_slow_lookup_times_out() -> None:
    async def slow(root: str, **_kw):  # type: ignore[no-untyped-def]
        await asyncio.sleep(5)

    out = asyncio.run(rh.lookup("https://newsroom.example/", enabled=True, discover=slow,
                                timeout=0.05))
    assert out["status"].startswith("failed: no answer")


def test_a_ct_source_failing_is_partial() -> None:
    discover, _ = _fake_discover(_NEWSROOM, ["certificate-transparency (crt.sh) failed: "
                                           "ReadTimeout"])
    out = asyncio.run(rh.lookup("https://newsroom.example/", enabled=True, discover=discover))
    assert out["status"].startswith("partial: ")


def test_listing_is_capped() -> None:
    many = [DiscoveredHost(f"h{i:03d}.example.com", "dns-wordlist", ("10.0.0.1",), True)
            for i in range(rh.MAX_LISTED + 7)]
    discover, _ = _fake_discover(many)
    looked_up = asyncio.run(rh.lookup("https://example.com/", enabled=True, discover=discover))
    listed = rh.assemble(["example.com"], [], looked_up)
    assert len(listed["hosts"]) == rh.MAX_LISTED and listed["more"] == 7


# ------------------------------------------------------------------- the setting
@pytest.fixture
def client(monkeypatch):  # type: ignore[no-untyped-def]
    monkeypatch.delenv(rh.ENV, raising=False)
    apimain.state = AppState(audit_path=None, auth_enabled=True)
    _, admin, _ = apimain.state.create_token("admin", role="admin")
    _, op, _ = apimain.state.create_token("op", role="operator")
    c = TestClient(apimain.app)
    c.admin = {"Authorization": f"Bearer {admin}"}  # type: ignore[attr-defined]
    c.op = {"Authorization": f"Bearer {op}"}  # type: ignore[attr-defined]
    return c


def test_on_by_default(client) -> None:  # type: ignore[no-untyped-def]
    r = client.get("/settings/related-hosts", headers=client.op)
    assert r.json() == {"lookup_enabled": True, "source": "default"}


def test_env_switch_then_setting_wins(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv(rh.ENV, "0")
    assert client.get("/settings/related-hosts", headers=client.op).json() == {
        "lookup_enabled": False, "source": "env"}
    r = client.put("/settings/related-hosts", json={"lookup_enabled": True},
                   headers=client.admin)
    assert r.status_code == 200 and r.json() == {"lookup_enabled": True, "source": "settings"}


def test_only_an_admin_changes_it(client) -> None:  # type: ignore[no-untyped-def]
    r = client.put("/settings/related-hosts", json={"lookup_enabled": False},
                   headers=client.op)
    assert r.status_code == 403


# ------------------------------------------------------------------- the report
def _report(related: dict) -> str:
    now = datetime.now(UTC)
    return render_html(ScanReport(
        scan_id="s1", target="newsroom.example", seed_url="https://newsroom.example/",
        status="completed", started_at=now, finished_at=now, generated_at=now,
        findings=[], stats={"related_hosts": related}))


def test_report_says_studio_was_not_tested() -> None:
    html = _report({"root": "newsroom.example", "lookup": "done", "more": 0, "hosts": [
        {"host": "studio.newsroom.example", "sources": [rh.SOURCE_CT],
         "addresses": ["203.0.113.6"]}]})
    assert "Other hosts of newsroom.example — not tested" in html
    assert "studio.newsroom.example" in html
    assert "nothing on them was tested" in html


def test_report_says_when_the_lookup_was_off() -> None:
    html = _report({"root": "newsroom.example", "lookup": "off", "more": 0, "hosts": []})
    assert "switched off for this deployment" in html


def test_report_is_silent_for_an_ip_target_with_nothing_linked() -> None:
    html = _report({"root": "", "lookup": "not applicable", "more": 0, "hosts": []})
    assert "Other hosts of" not in html


# ------------------------------------------------------------------- in a real scan
def _scan_state():  # type: ignore[no-untyped-def]
    from scanner.scope import ScopeConfig, ScopeRule

    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host="newsroom.example", schemes=frozenset({"https"})),)))
    state.authorize("newsroom.example", authorized_by="tester@corp")
    respx.route(host="newsroom.example").mock(return_value=httpx.Response(
        200, text="<html><body><a href='https://studio.newsroom.example/login.php'>Studio</a>"
                  "</body></html>", headers={"content-type": "text/html"}))
    return state


@respx.mock
async def test_a_scan_result_lists_the_hosts_it_did_not_test(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    discover, calls = _fake_discover(_NEWSROOM)
    monkeypatch.setattr("recon.discover", discover)
    monkeypatch.setenv(rh.ENV, "1")
    state = _scan_state()
    record = state.create_scan("https://newsroom.example/", max_depth=1, active=False)
    await state.run_scan(record)
    related = record.result["related_hosts"]
    assert calls == ["newsroom.example"]
    studio = next(h for h in related["hosts"] if h["host"] == "studio.newsroom.example")
    # Linked from the page AND in the certificate logs; listed first.
    assert related["hosts"][0] is studio
    assert studio["sources"] == [rh.SOURCE_LINKED, rh.SOURCE_CT]
    assert "newsroom.example" not in [h["host"] for h in related["hosts"]]


@respx.mock
async def test_a_lookup_that_never_answers_does_not_hold_the_scan(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    async def hangs(root: str, **_kw):  # type: ignore[no-untyped-def]
        await asyncio.sleep(3600)

    monkeypatch.setattr("recon.discover", hangs)
    monkeypatch.setattr(rh, "LOOKUP_TIMEOUT_SECONDS", 0.1)
    monkeypatch.setenv(rh.ENV, "1")
    state = _scan_state()
    record = state.create_scan("https://newsroom.example/", max_depth=0, active=False)
    await asyncio.wait_for(state.run_scan(record), timeout=60)
    assert record.status == "completed"
    assert record.result["related_hosts"]["lookup"].startswith("failed: no answer")
