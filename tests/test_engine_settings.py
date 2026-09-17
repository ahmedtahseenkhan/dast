"""Per-scan rate setting and verified TLS for operator-credential hosts."""

from __future__ import annotations

import math

import httpx
import pytest
import respx

from scanner.http_engine import GuardedHttpEngine, interval_for_rps
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule

TARGET = "app.example.com"
IDP = "idp.example.com"


@pytest.fixture(autouse=True)
def _no_default_rps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DAST_DEFAULT_RPS", raising=False)


def _manager() -> ScopeManager:
    m = ScopeManager(
        ScopeConfig(
            rules=(
                ScopeRule(host=TARGET, schemes=frozenset({"https"})),
                ScopeRule(host=IDP, schemes=frozenset({"https"})),
            )
        ),
        audit=AuditLog(),
    )
    m.authorize(TARGET, authorized_by="tester@corp")
    m.authorize(IDP, authorized_by="tester@corp")
    return m


# ------------------------------------------------------------------ rate
def test_requests_per_second_sets_the_per_host_interval(manager: ScopeManager) -> None:
    eng = GuardedHttpEngine(manager, requests_per_second=4)
    assert eng.per_host_interval == 0.25 and eng.requests_per_second == 4.0
    # rps wins over an explicit interval when both are given.
    eng = GuardedHttpEngine(manager, requests_per_second=2, per_host_interval_seconds=0.01)
    assert eng.per_host_interval == 0.5
    eng = GuardedHttpEngine(manager, per_host_interval_seconds=0.0)
    assert eng.per_host_interval == 0.0 and eng.requests_per_second is None


@pytest.mark.parametrize("bad", [0, -1, 100.01, 1000, math.nan, "fast"])
def test_requests_per_second_must_be_in_range(manager: ScopeManager, bad: object) -> None:
    with pytest.raises(ValueError):
        GuardedHttpEngine(manager, requests_per_second=bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        interval_for_rps(bad)  # type: ignore[arg-type]
    assert interval_for_rps(100) == 0.01


def test_default_interval_comes_from_env(
    manager: ScopeManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert GuardedHttpEngine(manager).per_host_interval == 0.1
    monkeypatch.setenv("DAST_DEFAULT_RPS", "20")
    assert GuardedHttpEngine(manager).per_host_interval == 0.05
    monkeypatch.setenv("DAST_DEFAULT_RPS", "0")  # invalid → built-in default
    assert GuardedHttpEngine(manager).per_host_interval == 0.1
    monkeypatch.setenv("DAST_DEFAULT_RPS", "nope")
    assert GuardedHttpEngine(manager).per_host_interval == 0.1
    # An explicit per-scan value still wins over the env default.
    monkeypatch.setenv("DAST_DEFAULT_RPS", "20")
    assert GuardedHttpEngine(manager, requests_per_second=1).per_host_interval == 1.0


def test_from_settings(manager: ScopeManager) -> None:
    eng = GuardedHttpEngine.from_settings(manager)
    assert eng.per_host_interval == 0.1 and eng.max_concurrency == 5
    assert eng.verify_hosts == frozenset()
    eng = GuardedHttpEngine.from_settings(
        manager, rate_limit_rps=2.5, max_concurrency=2,
        verify_hosts=["IDP.example.com", f"https://{IDP}:8443/token"],
        headers={"X-Scan": "1"},
    )
    assert eng.per_host_interval == 0.4 and eng.max_concurrency == 2
    assert eng.verify_hosts == frozenset({IDP, f"{IDP}:8443"})
    assert eng._client.headers["x-scan"] == "1"
    with pytest.raises(ValueError):
        GuardedHttpEngine.from_settings(manager, rate_limit_rps=0)


# ------------------------------------------------------------ verify_hosts
def _verify_mode(client: httpx.AsyncClient) -> str:
    return client._transport._pool._ssl_context.verify_mode.name  # type: ignore[attr-defined]


def test_verify_hosts_creates_a_verifying_client_only_when_needed() -> None:
    plain = GuardedHttpEngine(_manager())
    assert plain._verified_client is None
    eng = GuardedHttpEngine(_manager(), verify_hosts={IDP})
    assert eng._verified_client is not None
    assert _verify_mode(eng._client) == "CERT_NONE"  # the target stays unverified
    assert _verify_mode(eng._verified_client) == "CERT_REQUIRED"
    # Already verifying everything: no second client.
    strict = GuardedHttpEngine(_manager(), verify_hosts={IDP}, verify_tls=True)
    assert strict._verified_client is None
    assert _verify_mode(strict._client) == "CERT_REQUIRED"


def test_requires_verified_tls_matches_host_and_host_port() -> None:
    eng = GuardedHttpEngine(_manager(), verify_hosts={IDP, "login.example.com:8443"})
    assert eng.requires_verified_tls(f"https://{IDP}/token")
    assert eng.requires_verified_tls(f"https://{IDP.upper()}:443/token")
    assert eng.requires_verified_tls("https://login.example.com:8443/")
    assert not eng.requires_verified_tls("https://login.example.com/")
    assert not eng.requires_verified_tls(f"https://{TARGET}/")
    assert not GuardedHttpEngine(_manager()).requires_verified_tls(f"https://{IDP}/")


@respx.mock
async def test_credential_host_goes_through_the_verifying_client() -> None:
    token = respx.post(f"https://{IDP}/token").mock(
        return_value=httpx.Response(200, headers={"set-cookie": "idp=1; Path=/"})
    )
    target = respx.get(f"https://{TARGET}/").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(_manager(), verify_hosts={IDP}, headers={"X-Scan": "1"}) as eng:
        assert eng._verified_client is not None
        sent_by_verified: list[str] = []
        real_send = eng._verified_client.send

        async def spy(request: httpx.Request, **kw: object) -> httpx.Response:
            sent_by_verified.append(str(request.url))
            return await real_send(request, **kw)  # type: ignore[arg-type]

        eng._verified_client.send = spy  # type: ignore[method-assign]
        eng.set_default_header("Authorization", "Bearer t0k")
        await eng.post(f"https://{IDP}/token", data={"grant_type": "client_credentials"})
        await eng.get(f"https://{TARGET}/")
    assert sent_by_verified == [f"https://{IDP}/token"]
    # Default headers reach the verified request; cookies it set are in the one jar.
    assert token.calls.last.request.headers["x-scan"] == "1"
    assert token.calls.last.request.headers["authorization"] == "Bearer t0k"
    assert target.calls.last.request.headers["authorization"] == "Bearer t0k"
    assert eng.cookies.get("idp", domain=IDP) == "1"


@respx.mock
async def test_verified_host_is_still_scope_gated() -> None:
    from scanner.scope import UnauthorizedTargetError

    m = _manager()
    m._authorizations.pop(IDP)
    route = respx.post(f"https://{IDP}/token").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(m, verify_hosts={IDP}) as eng:
        with pytest.raises(UnauthorizedTargetError):
            await eng.post(f"https://{IDP}/token")
    assert route.called is False
