"""The discovery workspace: hosts found under the organisation's domains, kept and ranked.

A run records what certificate logs and DNS find under each root, skipping exclusions
and dead names. Each host gets an exposure score with its reasons, from DNS and what
earlier scans know; nothing is ever sent to a discovered host to rank it.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api import discovery
from api.state import AppState
from detection import Finding, Severity
from recon.discovery import DiscoveredHost, DiscoveryResult
from reports.exposure import score_host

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
