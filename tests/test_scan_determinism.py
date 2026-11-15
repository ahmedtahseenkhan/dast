"""Scan-to-scan stability outside the browser (scan-reproducibility V20-V22, V24).

* V20 — a callback that arrived after its check stopped polling (about half a second)
  was never attributed.
* V21 — the seed's spelling (``https://host`` vs ``https://host/``) gave the same
  finding two fingerprints, so triage did not carry over.
* V22 — pacing was per scan; parallel scans of one host in a worker added up.
* V24 — the DNS cache never expired; a worker kept the address a host had at start.
"""

from __future__ import annotations

import asyncio
import socket

import httpx
import pytest
import respx

import scanner.inputs as inputs_mod
from api.state import AppState
from detection.checks.ssrf import SsrfCheck
from detection.orchestrator import LocalDetectionEngine
from oast.collaborator import InMemoryCollaborator
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule
from scanner.scope import egress as egress_mod
from scanner.transport import ProbeRequest


class _Silent:
    """The target accepts every probe and calls back nobody (yet)."""

    def __init__(self) -> None:
        self.sent: list[str] = []

    async def send(self, probe: ProbeRequest):  # type: ignore[no-untyped-def]
        self.sent.append(probe.url)

        class _R:
            ok, transaction = False, None

        return _R()


# --------------------------------------------------------------------- V20
async def test_a_late_callback_is_attributed_at_the_end_of_the_scan(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_OAST_SWEEP_WAIT_SECONDS", "0.2")
    oast = InMemoryCollaborator("https://oast.example.test/oast")
    check = SsrfCheck(oast, poll_attempts=1, poll_delay=0)
    issued: list[str] = []
    original = oast.new_probe

    def remember() -> tuple[str, str]:
        token, url = original()
        issued.append(token)
        return token, url

    oast.new_probe = remember  # type: ignore[method-assign]
    engine = LocalDetectionEngine(active_checks=[check], passive_checks=[])
    inp = InjectableInput(url="https://app.example.com/fetch", method="GET",
                          location=InputLocation.QUERY, name="url", example_value="x")

    async def callback_arrives_late() -> None:
        await asyncio.sleep(0.05)  # after the check gave up, before the sweep
        oast.record(issued[0], method="GET", path="/", remote_addr="203.0.113.9")

    late = asyncio.create_task(callback_arrives_late())
    findings = await engine.run(_Silent(), [inp], [])
    await late
    (finding,) = findings
    assert finding.check_id == "ssrf" and finding.param == "url"
    assert finding.evidence["late_callback"] is True
    assert engine.coverage_report()["late_callbacks"] == 1


async def test_no_callback_still_means_no_finding(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_OAST_SWEEP_WAIT_SECONDS", "0")
    oast = InMemoryCollaborator("https://oast.example.test/oast")
    engine = LocalDetectionEngine(active_checks=[SsrfCheck(oast, 1, 0)], passive_checks=[])
    inp = InjectableInput(url="https://app.example.com/fetch", method="GET",
                          location=InputLocation.QUERY, name="url")
    assert await engine.run(_Silent(), [inp], []) == []


# --------------------------------------------------------------------- V21
def test_the_seed_has_one_spelling() -> None:
    assert inputs_mod.canonical_url("HTTPS://App.Example.com:443") == "https://app.example.com/"
    assert inputs_mod.canonical_url("https://app.example.com/a?b=1#frag") == "https://app.example.com/a?b=1"
    assert inputs_mod.canonical_url("http://app.example.com:8080") == "http://app.example.com:8080/"
    st = AppState(audit_path=None)
    st.set_scope_config(ScopeConfig(
        rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    st.authorize("app.example.com", authorized_by="tester@corp")
    assert st.create_scan("https://APP.example.com").seed_url == "https://app.example.com/"


# --------------------------------------------------------------------- V22
def _manager(host: str) -> ScopeManager:
    m = ScopeManager(ScopeConfig(rules=(ScopeRule(host=host, schemes=frozenset({"https"})),)),
                     audit=AuditLog())
    m.authorize(host, authorized_by="tester@corp")
    return m


@respx.mock
async def test_two_scans_of_one_host_share_its_pace() -> None:
    respx.get(host="paced.example.com").mock(return_value=httpx.Response(200))
    waits: list[float] = []

    async def record(seconds: float) -> None:
        waits.append(seconds)

    mgr = _manager("paced.example.com")
    async with GuardedHttpEngine(mgr, per_host_interval_seconds=5.0) as first, \
            GuardedHttpEngine(mgr, per_host_interval_seconds=5.0) as second:
        first._sleep = second._sleep = record  # type: ignore[method-assign]
        await first.get("https://paced.example.com/a")
        await second.get("https://paced.example.com/b")
    # The second scan's first request waits for the first scan's last one.
    assert len(waits) == 1 and waits[0] == pytest.approx(5.0, abs=0.5)


# --------------------------------------------------------------------- V24
async def test_the_dns_cache_expires(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    egress_mod.clear_resolution_cache()
    answers = {"addr": "93.184.216.34"}
    loop = asyncio.get_running_loop()

    async def getaddrinfo(host, port, *, type=0):  # type: ignore[no-untyped-def]  # noqa: A002
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (answers["addr"], 0))]

    monkeypatch.setattr(loop, "getaddrinfo", getaddrinfo)
    monkeypatch.setenv("DAST_DNS_CACHE_SECONDS", "300")
    assert await egress_mod._resolve("moving.example") == ("93.184.216.34",)
    answers["addr"] = "93.184.216.35"
    assert await egress_mod._resolve("moving.example") == ("93.184.216.34",)  # cached
    monkeypatch.setenv("DAST_DNS_CACHE_SECONDS", "0")
    assert await egress_mod._resolve("moving.example") == ("93.184.216.35",)  # expired
    egress_mod.clear_resolution_cache()


@respx.mock
async def test_the_scan_records_which_address_it_reached(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_EGRESS_RESOLVE", "1")

    async def fake(host: str) -> tuple[str, ...]:
        return ("93.184.216.34",) if host == "pinned.example.com" else ()

    monkeypatch.setattr(egress_mod, "_resolve", fake)
    respx.get(host="93.184.216.34").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(_manager("pinned.example.com")) as engine:
        await engine.get("https://pinned.example.com/")
        assert engine.pinned_addresses == {"pinned.example.com": "93.184.216.34"}
