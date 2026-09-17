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
