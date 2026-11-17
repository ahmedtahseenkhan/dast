"""Resolved-IP pinning: the engine connects to the address the egress policy
judged, so a DNS rebinding server cannot swap in a blocked address between the
check and the connect. Host header and SNI keep the original name."""

from __future__ import annotations

import asyncio
import socket

import httpx
import pytest
import respx

from scanner.http_engine import GuardedHttpEngine, PinnedTransport
from scanner.scope import (
    AuditLog,
    BlockedEgressError,
    ScopeConfig,
    ScopeManager,
    ScopeRule,
)
from scanner.scope import egress as egress_mod

GOOD = "93.184.216.34"
META = "169.254.169.254"


@pytest.fixture(autouse=True)
def _resolve_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DAST_ALLOW_PRIVATE_TARGETS", raising=False)
    monkeypatch.delenv("DAST_BLOCK_PRIVATE_TARGETS", raising=False)
    monkeypatch.setenv("DAST_EGRESS_RESOLVE", "1")
    egress_mod.clear_resolution_cache()
    yield
    egress_mod.clear_resolution_cache()


def _manager(host: str, scheme: str = "http") -> ScopeManager:
    m = ScopeManager(
        ScopeConfig(rules=(ScopeRule(host=host, schemes=frozenset({scheme})),)),
        audit=AuditLog(),
    )
    m.authorize(host, authorized_by="tester@corp")
    return m


def _stub_resolver(monkeypatch: pytest.MonkeyPatch, table: dict[str, tuple[str, ...]]) -> None:
    async def fake(host: str) -> tuple[str, ...]:
        return table.get(host, ())

    monkeypatch.setattr(egress_mod, "_resolve", fake)


@respx.mock
async def test_request_connects_to_the_pinned_address_with_original_host_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_resolver(monkeypatch, {"pinned.example": (GOOD,)})
    by_name = respx.get(host="pinned.example").mock(return_value=httpx.Response(200))
    by_ip = respx.get(host=GOOD, path="/p").mock(return_value=httpx.Response(200, text="ok"))
    async with GuardedHttpEngine(_manager("pinned.example")) as engine:
        resp = await engine.get("http://pinned.example/p?x=1")
    assert resp.status_code == 200 and resp.text == "ok"
    assert by_ip.called and not by_name.called
    sent = by_ip.calls.last.request
    assert sent.url.host == GOOD and sent.url.query == b"x=1"
    assert sent.headers["host"] == "pinned.example"
    # The client layer still sees the original URL (cookies/redirects/scope use it).
    assert str(resp.url) == "http://pinned.example/p?x=1"


async def test_rewrite_preserves_sni_and_explicit_host_with_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_resolver(monkeypatch, {"pinned.example": (GOOD,)})
    seen: list[httpx.Request] = []

    async def capture(self: httpx.AsyncHTTPTransport, request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(204)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", capture)
    transport = PinnedTransport(verify=False)
    original = httpx.Request("POST", "https://pinned.example:8443/login", content=b"u=1")
    await transport.handle_async_request(original)
    rewritten = seen[0]
    assert rewritten.url.host == GOOD and rewritten.url.port == 8443
    assert rewritten.url.scheme == "https"
    assert rewritten.headers["host"] == "pinned.example:8443"
    assert rewritten.extensions["sni_hostname"] == "pinned.example"
    assert rewritten.headers["content-length"] == "3"
    # No SNI for plain http.
    seen.clear()
    await transport.handle_async_request(httpx.Request("GET", "http://pinned.example/"))
    assert "sni_hostname" not in seen[0].extensions


@respx.mock
async def test_one_resolution_per_host_defeats_rebinding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rebinding: the first lookup is benign, every later one is the metadata
    address. The scanner must connect to the first answer and never look again."""
    answers = iter([GOOD, META, META, META])
    lookups = 0

    async def getaddrinfo(host: str, port: object, **kw: object) -> list[tuple]:
        nonlocal lookups
        lookups += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(answers), 0))]

    loop = asyncio.get_running_loop()
    monkeypatch.setattr(loop, "getaddrinfo", getaddrinfo)
    good = respx.get(host=GOOD).mock(return_value=httpx.Response(200))
    meta = respx.get(host=META).mock(return_value=httpx.Response(200, text="creds"))
    async with GuardedHttpEngine(_manager("rebind.example")) as engine:
        await engine.get("http://rebind.example/a")
        await engine.get("http://rebind.example/b")
    assert good.call_count == 2 and meta.called is False
    assert lookups == 1


async def test_transport_refuses_a_blocked_resolved_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Defence in depth: even without the client-level hook, the transport itself
    refuses to connect to a name that resolves to a blocked address."""
    _stub_resolver(monkeypatch, {"evil.example": (META,)})
    called = False

    async def never(self: httpx.AsyncHTTPTransport, request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", never)
    with pytest.raises(BlockedEgressError):
        await PinnedTransport().handle_async_request(httpx.Request("GET", "http://evil.example/"))
    assert called is False


@respx.mock
async def test_ip_literal_hosts_are_not_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    resolver_calls = 0

    async def counting(host: str) -> tuple[str, ...]:
        nonlocal resolver_calls
        resolver_calls += 1
        return (GOOD,)

    monkeypatch.setattr(egress_mod, "_resolve", counting)
    route = respx.get("http://203.0.113.9/").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(_manager("203.0.113.9")) as engine:
        await engine.get("http://203.0.113.9/")
    assert route.called and resolver_calls == 0
    assert await PinnedTransport._pin("[2001:db8::1]") is None


@respx.mock
async def test_pinning_skipped_when_resolution_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAST_EGRESS_RESOLVE", "0")
    _stub_resolver(monkeypatch, {"pinned.example": (GOOD,)})
    by_name = respx.get(host="pinned.example").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(_manager("pinned.example")) as engine:
        await engine.get("http://pinned.example/")
    assert by_name.called


@respx.mock
async def test_unresolvable_host_passes_through_unpinned(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_resolver(monkeypatch, {})  # resolver returns nothing
    by_name = respx.get(host="fictional.example").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(_manager("fictional.example")) as engine:
        resp = await engine.get("http://fictional.example/")
    assert resp.status_code == 200 and by_name.called


async def test_pinned_address_prefers_ipv4_and_skips_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_resolver(
        monkeypatch,
        {"dual.example": ("2001:db8::1", GOOD), "mixed.example": (META, "2001:db8::2")},
    )
    assert await egress_mod.pinned_address("dual.example") == GOOD
    assert await egress_mod.pinned_address("mixed.example") == "2001:db8::2"
    assert await egress_mod.pinned_address("10.0.0.1") is None


@respx.mock
async def test_ipv6_pin_is_bracketed_in_the_url(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_resolver(monkeypatch, {"six.example": ("2001:db8::1",)})
    route = respx.get(host="2001:db8::1").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(_manager("six.example")) as engine:
        await engine.get("http://six.example/")
    assert route.called
    assert route.calls.last.request.headers["host"] == "six.example"


@respx.mock
async def test_redirect_and_cookies_operate_on_the_original_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_resolver(monkeypatch, {"pinned.example": (GOOD,)})
    respx.get(host=GOOD, path="/go").mock(
        return_value=httpx.Response(
            302, headers={"Location": "/next", "set-cookie": "sid=1; Path=/"}
        )
    )
    nxt = respx.get(host=GOOD, path="/next").mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(_manager("pinned.example"), follow_redirects=True) as engine:
        resp = await engine.get("http://pinned.example/go")
        assert str(resp.url) == "http://pinned.example/next"
        assert engine.cookies.get("sid", domain="pinned.example") == "1"
    assert "sid=1" in nxt.calls.last.request.headers.get("cookie", "")


# ------------------------------------------------- a Host header a check sets on purpose
# Pinning overwrote every Host header with the real name, so a check that forges one
# (DNS rebinding, Host-header poisoning of a password-reset link) never sent it to a
# named target: ginandjuice.shop and app.nexusline.io answer a forged Host with 421 and
# 403, and both were reported as serving the app for any Host. The unit tests of those
# checks use a fake prober, so only a test through the real engine can see this.


def _vhost_server(*, validates_host: bool):  # type: ignore[no-untyped-def]
    """A pinned site: the real page at /, 404 elsewhere, and (when it validates the
    Host header, as a CDN does) 403 for any Host but its own."""

    def respond(request: httpx.Request) -> httpx.Response:
        if validates_host and request.headers.get("host") != "pinned.example":
            return httpx.Response(403, text="forbidden")
        if request.url.path != "/":
            return httpx.Response(404, text="<html>not found</html>")
        return httpx.Response(
            200, text="<html><body>welcome to the real site</body></html>",
            headers={"content-type": "text/html"},
        )

    return respond


@respx.mock
async def test_a_forged_host_header_reaches_the_pinned_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_resolver(monkeypatch, {"pinned.example": (GOOD,)})
    route = respx.get(host=GOOD).mock(return_value=httpx.Response(200))
    async with GuardedHttpEngine(_manager("pinned.example")) as engine:
        await engine.get("http://pinned.example/", headers={"Host": "forged.invalid"})
        await engine.get("http://pinned.example/")
    forged, plain = (c.request for c in route.calls)
    assert forged.headers["host"] == "forged.invalid"
    assert plain.headers["host"] == "pinned.example"
    assert forged.url.host == plain.url.host == GOOD  # still connects to the pinned address


@pytest.mark.parametrize("validates_host", [True, False])
@respx.mock
async def test_dns_rebinding_check_through_the_pinned_engine(
    monkeypatch: pytest.MonkeyPatch, validates_host: bool,
) -> None:
    from detection.checks import HostHeaderCheck
    from scanner.executor import Executor

    _stub_resolver(monkeypatch, {"pinned.example": (GOOD,)})
    respx.get(host=GOOD).mock(side_effect=_vhost_server(validates_host=validates_host))
    async with GuardedHttpEngine(_manager("pinned.example")) as engine:
        findings = await HostHeaderCheck().scan("http://pinned.example/", [], Executor(engine))
    reported = any(f.check_id == "dns-rebinding" for f in findings)
    assert reported is (not validates_host)
