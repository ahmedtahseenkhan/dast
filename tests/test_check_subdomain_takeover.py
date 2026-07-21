"""Subdomain-takeover site check — response-fingerprint matching."""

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


async def _run(body: str, status: int = 404):
    return await SubdomainTakeoverCheck().scan(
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
    findings = await _run("<Error><Code>NoSuchBucket</Code></Error>")
    assert findings and findings[0].evidence["provider"] == "AWS S3"


async def test_heroku_fingerprint_detected() -> None:
    findings = await _run(
        "<html><body><a href='//www.herokucdn.com/error-pages/no-such-app.html'>"
        "</a></body></html>"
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
