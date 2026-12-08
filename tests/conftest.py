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
# The checks that drive a real browser would open the fictional hosts for real;
# tests that want them set DAST_BROWSER_CHECKS=1 against a local server.
os.environ.setdefault("DAST_BROWSER_CHECKS", "0")
# A scan of a domain name looks up its sibling hosts in public certificate logs
# (api/related_hosts.py); the fictional hosts must never reach crt.sh. The module's own
# tests inject a fake discover().
os.environ.setdefault("DAST_RELATED_HOST_LOOKUP", "0")
# The dependency check sends package names to OSV.dev (detection/intel/advisories.py);
# tests match against the bundled feed or inject a fake lookup.
os.environ.setdefault("DAST_ADVISORY_LOOKUP", "0")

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

    async def _no_ptr(address: str, *, timeout: float = 5.0) -> list[str]:
        del address, timeout
        return []  # discovery's reverse DNS: no names behind the suite's addresses

    monkeypatch.setattr("recon.email_security._resolve_txt", _strong)
    monkeypatch.setattr("api.state.resolve_cname_chain", _no_cname)
    monkeypatch.setattr("recon.discovery.reverse_names", _no_ptr)


@pytest.fixture(autouse=True)
def _scores_agree_with_severity(monkeypatch):  # type: ignore[no-untyped-def]
    """Every finding the scanner produces during a test has a CVSS score in its own
    severity's band (detection/scoring.py). A check that reports a branch at a new
    severity without a vector for it fails here, in whichever test reaches that
    branch. Findings a test builds itself are its own business and are not checked."""
    import sys

    from detection import engine
    from detection.scoring import agrees

    original = engine.Finding.__post_init__
    misses: list[str] = []

    def guarded(self):  # type: ignore[no-untyped-def]
        original(self)
        if agrees(self.check_id, str(self.severity), self.cvss):
            return
        frame = sys._getframe(1)
        while frame is not None and frame.f_code.co_filename.endswith(
                ("dataclasses.py", "detection/engine.py", "<string>")):
            frame = frame.f_back
        where = frame.f_code.co_filename if frame is not None else ""
        if "/tests/" in where:
            return
        misses.append(f"{self.check_id} at {self.severity} carries CVSS {self.cvss.score} "
                      f"({self.cvss.rating}), from {where.rsplit('/', 2)[-2:]}:"
                      f"{frame.f_lineno if frame else 0}")

    monkeypatch.setattr(engine.Finding, "__post_init__", guarded)
    yield
    assert not misses, ("findings whose CVSS contradicts their severity; give the branch a "
                        "vector in detection/scoring.py:\n  " + "\n  ".join(sorted(set(misses))))


@pytest.fixture(autouse=True)
def _no_live_host_discovery(monkeypatch):  # type: ignore[no-untyped-def]
    """The related-hosts lookup (api/related_hosts.py) queries crt.sh, Cert Spotter and
    DNS. DAST_RELATED_HOST_LOOKUP=0 is not enough on its own: a stored setting wins
    over the environment, so a test that switches it on must not send a later test's
    fictional hosts to the internet. Every test gets a discover() that fails at once;
    tests of the lookup install their own fake over it."""

    async def _offline(root: str, **_kw):  # type: ignore[no-untyped-def]
        raise RuntimeError("network discovery is disabled in tests")

    # Only the package-level name the lookup imports: tests of recon.discovery itself
    # call the module's own discover() with stubbed sources.
    monkeypatch.setattr("recon.discover", _offline)
