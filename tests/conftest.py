"""Shared fixtures and test-wide configuration."""

from __future__ import annotations

import os

# Keep the module-level API app (imported by some tests) on an in-memory DB and a
# no-op audit sink so importing it never writes ./data during the test run.
os.environ.setdefault("DAST_DATABASE_URL", "sqlite://")
os.environ.setdefault("DAST_AUDIT_LOG", "")
# Control-plane auth is on by default; disable it for the general suite (a dedicated
# test enables it explicitly). Set before importing the API app.
os.environ.setdefault("DAST_AUTH_DISABLED", "1")
# The suite's targets are fictional hosts behind mocked transports; skip the DNS
# resolution step of the egress policy so no real lookups happen. tests/test_egress.py
# exercises the resolved path with a stubbed resolver.
os.environ.setdefault("DAST_EGRESS_RESOLVE", "0")

import pytest  # noqa: E402

from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule  # noqa: E402


@pytest.fixture
def scope_config() -> ScopeConfig:
    """A representative scope: https on app.example.com and its subdomains,
    plus http on localhost:3000 (the test target), excluding /logout everywhere."""
    return ScopeConfig(
        rules=(
            ScopeRule(
                host="app.example.com",
                schemes=frozenset({"https"}),
                exclude_paths=(r"/logout",),
            ),
            ScopeRule(
                host="*.example.com",
                schemes=frozenset({"https"}),
            ),
            ScopeRule(
                host="localhost",
                schemes=frozenset({"http"}),
                ports=frozenset({3000}),
            ),
        )
    )


@pytest.fixture
def manager(scope_config: ScopeConfig) -> ScopeManager:
    return ScopeManager(scope_config, audit=AuditLog())


@pytest.fixture(autouse=True)
def _no_oast_sweep_wait(monkeypatch):  # type: ignore[no-untyped-def]
    """The end-of-scan OAST sweep waits a few seconds for late callbacks; in tests the
    collaborator is in-process, so a callback is either there or it never comes.
    tests/test_late_callbacks.py sets its own wait."""
    monkeypatch.setenv("DAST_OAST_SWEEP_WAIT_SECONDS", "0")


@pytest.fixture(autouse=True)
def _no_live_dns(request, monkeypatch):  # type: ignore[no-untyped-def]
    """Whole scans look up the target's SPF/DMARC over real DNS, so a test that ran
    one depended on the network: with DNS up, example.com's strong records gave no
    finding, and with DNS down (or a slow resolver) the result changed. That made
    test_api_siem flaky. Every test now sees what example.com really publishes, an
    enforcing SPF and a p=reject DMARC, and no CNAME, without a lookup. Tests of the resolver
    itself opt out with ``@pytest.mark.live_dns_stub_off``."""
    if request.node.get_closest_marker("live_dns_stub_off"):
        return

    async def _strong(name: str, *, timeout: float) -> list[str]:
        del timeout
        return ["v=DMARC1; p=reject"] if name.startswith("_dmarc.") else ["v=spf1 -all"]

    async def _no_cname(host: str, *, timeout: float = 5.0) -> list[str]:
        del host, timeout
        return []  # the suite's hosts resolve directly; no third-party CNAME

    monkeypatch.setattr("recon.email_security._resolve_txt", _strong)
    monkeypatch.setattr("api.state.resolve_cname_chain", _no_cname)
