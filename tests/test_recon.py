"""Reconnaissance: the authorization gate, discovery normalisation, and nmap parsing.

The gate tests matter most — port scanning reaches hosts and ports the web scope never
names, so a leak here means probing something nobody authorized.
"""

from __future__ import annotations

import pytest

from recon import (
    HostScan,
    OpenPort,
    ReconGuard,
    exposure_findings,
    normalise_hosts,
    parse_nmap_xml,
)
from scanner.scope import ScopeConfig, ScopeManager, ScopeRule
from scanner.scope.errors import OutOfScopeError, UnauthorizedTargetError


def _guard(*, authorize: list[str] | None = None) -> ReconGuard:
    manager = ScopeManager(
        ScopeConfig(rules=(ScopeRule(host="*.acme.example", schemes=frozenset({"https"})),))
    )
    for host in authorize or []:
        manager.authorize(host, authorized_by="tester")
    return ReconGuard(manager)


# ------------------------------------------------------------------ the gate
def test_authorized_in_scope_host_is_allowed() -> None:
    guard = _guard(authorize=["app.acme.example"])
    assert guard.check_active("app.acme.example") == "app.acme.example"


def test_in_scope_but_unauthorized_host_is_refused() -> None:
    guard = _guard()  # matches the wildcard rule, but nobody attested it
    with pytest.raises(UnauthorizedTargetError):
        guard.check_active("app.acme.example")


def test_out_of_scope_host_is_refused_even_when_authorized() -> None:
    guard = _guard(authorize=["evil.example"])
    with pytest.raises(OutOfScopeError):
        guard.check_active("evil.example")


def test_host_matching_is_normalised() -> None:
    guard = _guard(authorize=["app.acme.example"])
    # trailing dot, case, and whitespace must not bypass the gate
    assert guard.check_active("  APP.Acme.Example.  ") == "app.acme.example"


def test_apex_is_not_matched_by_a_wildcard_rule() -> None:
    """'*.acme.example' covers subdomains, not the apex — matching the scope model."""
    guard = _guard(authorize=["acme.example"])
    with pytest.raises(OutOfScopeError):
        guard.check_active("acme.example")


def test_filter_authorized_drops_rather_than_raises() -> None:
    guard = _guard(authorize=["app.acme.example"])
    assert guard.filter_authorized(
        ["app.acme.example", "other.acme.example", "evil.example"]
    ) == ["app.acme.example"]


def test_refusals_are_audited() -> None:
    manager = ScopeManager(
        ScopeConfig(rules=(ScopeRule(host="*.acme.example", schemes=frozenset({"https"})),))
    )
    guard = ReconGuard(manager)
    with pytest.raises(UnauthorizedTargetError):
        guard.check_active("app.acme.example")
    events = [e.event for e in manager.audit.events()]
    assert "recon.refused" in events


# ------------------------------------------------------------------ discovery
def test_normalise_hosts_strips_wildcards_and_foreign_domains() -> None:
    raw = [
        "*.acme.example",
        "app.acme.example\nmail.acme.example",
        "attacker.com",            # unrelated SAN entry — must be dropped
        "acme.example.evil.com",   # suffix trick — must be dropped
        "  API.ACME.EXAMPLE.  ",
    ]
    assert normalise_hosts(raw, "acme.example") == [
        "acme.example", "api.acme.example", "app.acme.example", "mail.acme.example",
    ]


def test_normalise_hosts_rejects_malformed_entries() -> None:
    assert normalise_hosts(["", "  ", "!!!", "a b.acme.example"], "acme.example") == []


async def test_discovery_survives_a_failing_source(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """crt.sh is frequently overloaded. One source failing must degrade the result and
    say so — never abort discovery or silently return a short list."""
    from recon import discovery

    async def _boom(root: str, **kw):  # type: ignore[no-untyped-def]
        raise TimeoutError("crt.sh timed out")

    async def _ok(root: str, **kw):  # type: ignore[no-untyped-def]
        return ["app.acme.example", "*.acme.example"]

    async def _no_wordlist(root: str, **kw):  # type: ignore[no-untyped-def]
        return []

    async def _resolves(host: str, **kw):  # type: ignore[no-untyped-def]
        return ("192.0.2.1",)

    monkeypatch.setattr(discovery, "fetch_crtsh", _boom)
    monkeypatch.setattr(discovery, "fetch_certspotter", _ok)
    monkeypatch.setattr(discovery, "probe_common_subdomains", _no_wordlist)
    monkeypatch.setattr(discovery, "resolve_host", _resolves)

    result = await discovery.discover("acme.example")
    hosts = {h.host for h in result.hosts}
    assert "app.acme.example" in hosts  # the surviving source still contributed
    assert any("crt.sh" in e for e in result.errors)  # the failure is visible
    assert any("certspotter" in s for s in result.sources_used)


async def test_discovery_reports_truncation_rather_than_silently_capping(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from recon import discovery

    async def _many(root: str, **kw):  # type: ignore[no-untyped-def]
        return [f"h{i}.acme.example" for i in range(50)]

    async def _none(root: str, **kw):  # type: ignore[no-untyped-def]
        return []

    monkeypatch.setattr(discovery, "fetch_crtsh", _many)
    monkeypatch.setattr(discovery, "fetch_certspotter", _none)
    monkeypatch.setattr(discovery, "probe_common_subdomains", _none)

    result = await discovery.discover("acme.example", resolve=False, max_hosts=10)
    assert len(result.hosts) == 10
    assert any("truncated" in e for e in result.errors)


# --------------------------------------------------------------- nmap parsing
_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="localhost" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.20.0"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="open"/><service name="mysql"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="closed"/><service name="http-proxy"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_parse_nmap_xml_indexes_by_address_and_hostname() -> None:
    """nmap answers a 127.0.0.1 scan under the PTR name; keying on one identifier
    silently loses every result."""
    parsed = parse_nmap_xml(_NMAP_XML)
    assert "127.0.0.1" in parsed and "localhost" in parsed
    assert parsed["127.0.0.1"] == parsed["localhost"]


def test_parse_nmap_xml_keeps_only_open_ports_with_versions() -> None:
    ports = parse_nmap_xml(_NMAP_XML)["127.0.0.1"]
    assert [p.port for p in ports] == [443, 3306]  # 8080 was closed
    https = ports[0]
    assert https.product == "nginx" and https.version == "1.20.0"
    assert https.software == "nginx 1.20.0"


def test_parse_nmap_xml_survives_malformed_input() -> None:
    assert parse_nmap_xml("not xml at all") == {}


# ------------------------------------------------------------------ findings
def test_exposed_database_becomes_a_high_finding() -> None:
    scan = HostScan(host="db.acme.example", backend="nmap",
                    open_ports=[OpenPort(port=3306, service="mysql")])
    findings = exposure_findings(scan)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.check_id == "exposed-service"
    assert str(finding.severity) == "high"
    assert finding.target_url == "tcp://db.acme.example:3306"


def test_ordinary_web_ports_are_not_findings() -> None:
    scan = HostScan(host="app.acme.example", backend="nmap",
                    open_ports=[OpenPort(port=443, service="https"),
                                OpenPort(port=80, service="http")])
    assert exposure_findings(scan) == []


def test_exposed_docker_api_is_critical() -> None:
    scan = HostScan(host="app.acme.example", backend="nmap",
                    open_ports=[OpenPort(port=2375, service="docker")])
    assert str(exposure_findings(scan)[0].severity) == "critical"
