"""Web cache poisoning site check — reflection AND cacheability both required."""

from __future__ import annotations

from detection.checks import CachePoisoningCheck
from detection.checks.cache_poisoning import _MARKER
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


def _tx(url: str, body: str, headers: dict) -> HttpTransaction:
    return HttpTransaction("GET", url, 200, {k.lower(): v for k, v in headers.items()}, body, 1.0)


class _Server:
    """Reflects the unkeyed header value into the body/headers per configuration."""

    def __init__(self, *, reflect: bool, resp_headers: dict) -> None:
        self._reflect = reflect
        self._resp_headers = resp_headers

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        xfh = probe.headers.get("X-Forwarded-Host", "")
        body = f"<html><body><a href='https://{xfh}/'>home</a></body></html>" if self._reflect \
            else "<html><body>home</body></html>"
        return ProbeResult(probe, _tx(probe.url, body, self._resp_headers))


async def _run(*, reflect: bool, resp_headers: dict):
    server = _Server(reflect=reflect, resp_headers=resp_headers)
    return await CachePoisoningCheck().scan("https://app.example.com/", [], server)


async def test_reflected_and_cacheable_is_flagged() -> None:
    findings = await _run(reflect=True, resp_headers={"cache-control": "public, max-age=60"})
    assert findings
    f = findings[0]
    assert f.cwe == "CWE-16"
    assert f.severity.value == "high"
    assert f.evidence["unkeyed_header"] == "X-Forwarded-Host"
    assert _MARKER in f.evidence["marker"]


async def test_age_header_counts_as_cacheable() -> None:
    findings = await _run(reflect=True, resp_headers={"age": "12"})
    assert findings and "Age" in findings[0].evidence["cacheability"]


async def test_reflected_but_not_cacheable_is_quiet() -> None:
    # Reflection alone (no cache indicators) is not a poisoning primitive.
    assert await _run(reflect=True, resp_headers={}) == []


async def test_no_store_suppresses_even_if_reflected() -> None:
    assert await _run(reflect=True, resp_headers={"cache-control": "no-store"}) == []


async def test_private_suppresses_even_if_reflected() -> None:
    assert await _run(reflect=True, resp_headers={"cache-control": "private, max-age=60"}) == []


async def test_cacheable_but_not_reflected_is_quiet() -> None:
    assert await _run(reflect=False, resp_headers={"cache-control": "public, max-age=60"}) == []


async def test_max_age_zero_not_treated_cacheable() -> None:
    assert await _run(reflect=True, resp_headers={"cache-control": "max-age=0"}) == []
