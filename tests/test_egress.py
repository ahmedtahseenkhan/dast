"""Egress policy: the scanner must never become an SSRF pivot into its own host.

Link-local and cloud-metadata addresses are refused by default, private networks
only in strict mode, and a hostname is judged by what it resolves to as well as by
what it says.
"""

from __future__ import annotations

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from scanner.http_engine import GuardedHttpEngine
from scanner.scope import (
    AuditLog,
    BlockedEgressError,
    ScopeConfig,
    ScopeManager,
    ScopeRule,
    egress_refusal,
    egress_refusal_resolved,
)
from scanner.scope import egress as egress_mod


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("DAST_ALLOW_PRIVATE_TARGETS", "DAST_BLOCK_PRIVATE_TARGETS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DAST_EGRESS_RESOLVE", "1")
    egress_mod.clear_resolution_cache()


@pytest.mark.parametrize(
    "host",
    ["169.254.169.254", "[fd00:ec2::254]", "168.63.129.16", "100.100.100.200",
     "169.254.170.2", "metadata.google.internal", "METADATA", "::ffff:169.254.169.254"],
)
def test_metadata_and_link_local_always_refused(host: str) -> None:
    assert egress_refusal(host) is not None


@pytest.mark.parametrize(
    "host", ["10.0.0.5", "127.0.0.1", "192.168.1.10", "localhost", "app.example.com"]
)
def test_private_and_public_hosts_allowed_by_default(host: str) -> None:
    # Self-hosted DASTs scan internal apps; only strict mode refuses these.
    assert egress_refusal(host) is None


def test_strict_mode_refuses_private_ranges(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAST_BLOCK_PRIVATE_TARGETS", "1")
    assert egress_refusal("10.0.0.5") == "private_address"
    assert egress_refusal("127.0.0.1") == "private_address"
    assert egress_refusal("[::1]") == "private_address"
    assert egress_refusal("100.64.0.1") == "private_address"
    assert egress_refusal("8.8.8.8") is None
    assert egress_refusal("169.254.169.254") == "cloud_metadata_endpoint"


def test_override_lifts_every_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAST_ALLOW_PRIVATE_TARGETS", "1")
    monkeypatch.setenv("DAST_BLOCK_PRIVATE_TARGETS", "1")
    assert egress_refusal("169.254.169.254") is None
    assert egress_refusal("metadata.google.internal") is None


async def test_resolved_hostname_is_judged_by_its_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_resolve(host: str) -> tuple[str, ...]:
        return ("169.254.169.254",) if host == "evil.example" else ("93.184.216.34",)

    monkeypatch.setattr(egress_mod, "_resolve", fake_resolve)
    reason = await egress_refusal_resolved("evil.example")
    assert reason is not None and "169.254.169.254" in reason
    assert await egress_refusal_resolved("good.example") is None


async def test_resolution_failure_is_not_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    async def failing(host: str) -> tuple[str, ...]:
        return ()

    monkeypatch.setattr(egress_mod, "_resolve", failing)
    assert await egress_refusal_resolved("nxdomain.example") is None


def _manager_for(host: str) -> ScopeManager:
    m = ScopeManager(
        ScopeConfig(rules=(ScopeRule(host=host, schemes=frozenset({"http"})),)),
        audit=AuditLog(),
    )
    m.authorize(host, authorized_by="tester@corp")
    return m


@respx.mock
async def test_engine_never_sends_to_metadata_even_when_authorized() -> None:
    manager = _manager_for("169.254.169.254")
    route = respx.get("http://169.254.169.254/latest/meta-data/").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(manager) as engine:
        with pytest.raises(BlockedEgressError):
            await engine.get("http://169.254.169.254/latest/meta-data/")
    assert route.called is False
    blocked = [e for e in manager.audit.events() if e.event == "request.blocked"]
    assert any(e.detail.get("reason") == "cloud_metadata_endpoint" for e in blocked)


@respx.mock
async def test_engine_refuses_a_public_name_resolving_to_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_resolve(host: str) -> tuple[str, ...]:
        return ("169.254.169.254",)

    monkeypatch.setattr(egress_mod, "_resolve", fake_resolve)
    manager = _manager_for("rebind.example")
    route = respx.get("http://rebind.example/").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(manager) as engine:
        with pytest.raises(BlockedEgressError):
            await engine.get("http://rebind.example/")
    assert route.called is False


def test_quickscan_refuses_metadata_target_up_front() -> None:
    apimain.state = AppState(audit_path=None)
    client = TestClient(apimain.app)
    resp = client.post(
        "/quickscan",
        json={"target_url": "http://169.254.169.254/latest/meta-data/",
              "authorized_by": "tester@corp", "confirm": True},
    )
    assert resp.status_code == 422
    assert "egress policy" in resp.json()["detail"]
    # Nothing was authorized or added to scope for it.
    assert not apimain.state.scope.is_authorized("169.254.169.254")


def test_auth_disabled_flag_requires_a_truthy_value(monkeypatch: pytest.MonkeyPatch) -> None:
    # compose passes DAST_AUTH_DISABLED through from .env; unset or empty keeps auth ON.
    monkeypatch.setenv("DAST_AUTH_DISABLED", "")
    assert AppState(audit_path=None).auth_enabled is True
    monkeypatch.setenv("DAST_AUTH_DISABLED", "0")
    assert AppState(audit_path=None).auth_enabled is True
    monkeypatch.setenv("DAST_AUTH_DISABLED", "1")
    assert AppState(audit_path=None).auth_enabled is False
