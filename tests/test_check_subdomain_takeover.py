"""Subdomain-takeover site check: a provider's unclaimed page AND a CNAME to it.

The page text alone was a High on sites with no third-party CNAME: "Repository not
found", "No such app" and "Help Center Closed" are things applications say."""

from __future__ import annotations

from detection.checks import SubdomainTakeoverCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


def _tx(url: str, body: str, status: int = 404) -> HttpTransaction:
    return HttpTransaction("GET", url, status, {}, body, 1.0)


class _Server:
    def __init__(self, body: str, status: int = 404) -> None:
        self._body, self._status = body, status

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        return ProbeResult(probe, _tx(probe.url, self._body, self._status))


def _resolver(chain):  # type: ignore[no-untyped-def]
    """A CNAME lookup that answers ``chain`` (``None``: the lookup failed)."""
    asked: list[str] = []

    async def resolve(host: str):  # type: ignore[no-untyped-def]
        asked.append(host)
        return chain

    resolve.asked = asked  # type: ignore[attr-defined]
    return resolve


_PROVIDER_CNAMES = {
    "GitHub Pages": ["acme.github.io"],
    "AWS S3": ["app.example.com.s3-website-us-east-1.amazonaws.com"],
    "Heroku": ["acme-app.herokuapp.com"],
}


async def _run(body: str, status: int = 404, chain=("acme.github.io",)):  # type: ignore[no-untyped-def]
    resolve = _resolver(list(chain) if chain is not None else None)
    return await SubdomainTakeoverCheck(resolve_cname=resolve).scan(
        "https://app.example.com/", [], _Server(body, status)
    )


async def test_github_pages_fingerprint_detected() -> None:
    findings = await _run("<html><body>There isn't a GitHub Pages site here.</body></html>")
    assert findings
    f = findings[0]
    assert f.cwe == "CWE-16"
    assert f.severity.value == "high"
    assert f.evidence["provider"] == "GitHub Pages"


async def test_s3_bucket_fingerprint_detected() -> None:
    findings = await _run("<Error><Code>NoSuchBucket</Code></Error>",
                          chain=_PROVIDER_CNAMES["AWS S3"])
    assert findings and findings[0].evidence["provider"] == "AWS S3"
    assert findings[0].evidence["points_at"].endswith("amazonaws.com")


async def test_heroku_fingerprint_detected() -> None:
    findings = await _run(
        "<html><body><a href='//www.herokucdn.com/error-pages/no-such-app.html'>"
        "</a></body></html>", chain=_PROVIDER_CNAMES["Heroku"],
    )
    assert findings and findings[0].evidence["provider"] == "Heroku"


async def test_normal_404_not_flagged() -> None:
    # An ordinary 404 with no provider signature must not false-positive.
    assert await _run("<html><body>404 Not Found</body></html>") == []


async def test_normal_page_not_flagged() -> None:
    assert await _run("<html><body><h1>Welcome to our shop</h1></body></html>", status=200) == []


async def test_transport_error_is_quiet() -> None:
    class _Dead:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            return ProbeResult(probe, None, error="connection refused")

    assert await SubdomainTakeoverCheck().scan("https://app.example.com/", [], _Dead()) == []


# ------------------------------------------------- the page alone is not the finding
import pytest  # noqa: E402


@pytest.mark.parametrize("body", [
    "<html><body><h1>Repository not found</h1><p>Check the name and try again.</p></body></html>",
    "<script>window.i18n={err:'No such app',empty:'project not found'}</script>",
    "<html><body><h2>Help Center Closed</h2><p>Back on Monday.</p></body></html>",
], ids=["app-404", "i18n-bundle", "app-notice"])
async def test_provider_words_without_a_provider_cname_are_not_reported(body: str) -> None:
    """The host resolves directly (no CNAME): the words are the site's own."""
    assert await _run(body, status=200, chain=[]) == []


async def test_a_cname_to_a_different_provider_is_not_this_providers_takeover() -> None:
    # Heroku's words, but the host points at a CDN the organisation runs.
    assert await _run("No such app", chain=["app.example.com.cdn.cloudflare.net"]) == []


async def test_a_cname_further_down_the_chain_counts() -> None:
    findings = await _run("There isn't a GitHub Pages site here.",
                          chain=["edge.example.net", "acme.github.io"])
    assert findings and findings[0].severity.value == "high"
    assert findings[0].evidence["cname_chain"] == ["edge.example.net", "acme.github.io"]


async def test_without_dns_the_page_is_only_an_unconfirmed_low() -> None:
    for resolve in (None, _resolver(None)):
        findings = await SubdomainTakeoverCheck(resolve_cname=resolve).scan(
            "https://app.example.com/", [], _Server("There isn't a GitHub Pages site here."))
        assert [f.severity.value for f in findings] == ["low"]
        assert "DNS not checked" in findings[0].title
        assert findings[0].confidence < 0.5


async def test_dns_is_only_asked_when_a_provider_page_is_seen() -> None:
    resolve = _resolver(["acme.github.io"])
    await SubdomainTakeoverCheck(resolve_cname=resolve).scan(
        "https://app.example.com/", [], _Server("<h1>Welcome</h1>", 200))
    assert resolve.asked == []  # type: ignore[attr-defined]


async def test_a_resolver_that_raises_cannot_fail_the_scan() -> None:
    async def broken(host: str):  # type: ignore[no-untyped-def]
        raise RuntimeError("resolver exploded")

    findings = await SubdomainTakeoverCheck(resolve_cname=broken).scan(
        "https://app.example.com/", [], _Server("No such app"))
    assert [f.severity.value for f in findings] == ["low"]


# ------------------------------------------------------------- the CNAME resolver
import dns.asyncresolver  # noqa: E402
import dns.resolver  # noqa: E402

from recon.dns_records import resolve_cname_chain  # noqa: E402


def _fake_dns(records: dict):  # type: ignore[no-untyped-def]
    """``records[name]`` is the CNAME target, or an exception class to raise."""

    class _Rdata:
        def __init__(self, target: str) -> None:
            self.target = target + "."

    class _Resolver:
        def __init__(self) -> None:
            self.lifetime = 0.0

        async def resolve(self, name: str, rdtype: str):  # type: ignore[no-untyped-def]
            value = records.get(name, dns.resolver.NoAnswer)
            if isinstance(value, type) and issubclass(value, Exception):
                raise value()
            return [_Rdata(value)]

    return _Resolver


@pytest.mark.live_dns_stub_off
async def test_resolver_follows_the_chain_and_tells_none_from_failure(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(dns.asyncresolver, "Resolver", _fake_dns(
        {"shop.example.com": "Edge.Example.NET", "edge.example.net": "acme.myshopify.com"}))
    assert await resolve_cname_chain("shop.example.com") == [
        "edge.example.net", "acme.myshopify.com"]
    assert await resolve_cname_chain("www.example.com") == []  # NoAnswer: no CNAME

    monkeypatch.setattr(dns.asyncresolver, "Resolver", _fake_dns(
        {"shop.example.com": dns.resolver.LifetimeTimeout}))
    assert await resolve_cname_chain("shop.example.com") is None


@pytest.mark.live_dns_stub_off
async def test_resolver_stops_on_a_loop(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(dns.asyncresolver, "Resolver", _fake_dns(
        {"a.example.com": "b.example.com", "b.example.com": "a.example.com"}))
    assert await resolve_cname_chain("a.example.com") == ["b.example.com", "a.example.com"]
