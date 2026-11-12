"""Web cache poisoning site check.

Two conditions are still both required (reflection AND cacheability), but the check now
(a) refuses to probe unless a cache-buster query parameter isolates the request from the
real page — so a vulnerable target is never poisoned for its own users — and (b) confirms
by re-requesting the busted URL without the header: the marker coming back from cache is
the difference between a verified finding and an unverified "possible" one.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from detection.checks import CachePoisoningCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


def _tx(url: str, body: str, headers: dict) -> HttpTransaction:
    return HttpTransaction("GET", url, 200, {k.lower(): v for k, v in headers.items()}, body, 1.0)


def _buster(probe: ProbeRequest) -> str | None:
    vals = parse_qs(urlsplit(probe.url).query).get("dast_cb")
    if vals:
        return vals[0]
    return probe.params.get("dast_cb")


class _Server:
    """Keys its cache on the buster (the realistic case). Reflects the unkeyed header
    into the body, and serves a reflected response back from cache on a later request
    for the same buster when ``cache_serves`` is set."""

    def __init__(self, *, reflect: bool, resp_headers: dict, cache_serves: bool = False) -> None:
        self._reflect = reflect
        self._resp_headers = resp_headers
        self._cache_serves = cache_serves
        self._poisoned: dict[str, str] = {}  # buster -> body held in cache

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        buster = _buster(probe) or ""
        xfh = probe.headers.get("X-Forwarded-Host", "")
        if xfh and self._reflect:
            # The origin generates and reflects; the response advertises cacheability.
            body = f"<html><body><a href='https://{xfh}/'>home</a></body></html>"
            if self._cache_serves:
                self._poisoned[buster] = body
            return ProbeResult(probe, _tx(probe.url, body, self._resp_headers))
        if not xfh and buster in self._poisoned:
            # Served from cache: carries the cacheability headers.
            return ProbeResult(probe, _tx(probe.url, self._poisoned[buster], self._resp_headers))
        # A fresh random buster is a cold cache miss — no hit/cacheability headers.
        return ProbeResult(
            probe, _tx(probe.url, "<html><body>home</body></html>", {"x-cache": "MISS"})
        )


class _QueryBlindCache:
    """A cache that ignores the query string: the second buster probe is a HIT, so the
    buster cannot isolate anything and the check must refuse to probe."""

    def __init__(self) -> None:
        self._served = False

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        headers = {"age": "0"} if not self._served else {"age": "30"}
        self._served = True
        return ProbeResult(probe, _tx(probe.url, "<html><body>home</body></html>", headers))


async def _run(**kw):
    return await CachePoisoningCheck().scan("https://app.example.com/", [], _Server(**kw))


async def test_demonstrated_poisoning_is_high_and_verified() -> None:
    findings = await _run(reflect=True, resp_headers={"cache-control": "public, max-age=60"},
                          cache_serves=True)
    assert findings
    f = findings[0]
    assert f.cwe == "CWE-16"
    assert f.severity.value == "high"
    assert f.verified is True
    assert f.evidence["verification_proof"] == f.evidence["marker"]
    assert f.evidence["marker"].startswith("dast-cachepoison-")


async def test_primitive_without_cache_serving_is_medium_and_unverified() -> None:
    findings = await _run(reflect=True, resp_headers={"cache-control": "public, max-age=60"},
                          cache_serves=False)
    assert findings
    f = findings[0]
    assert f.severity.value == "medium"
    assert f.verified is False
    assert "Possible" in f.title


async def test_x_cache_hit_counts_as_cacheable() -> None:
    findings = await _run(reflect=True, resp_headers={"x-cache": "HIT"}, cache_serves=True)
    assert findings and "x-cache" in findings[0].evidence["cacheability"]


async def test_age_header_alone_is_not_cacheability() -> None:
    # Age means "served from a cache", a hit signal — not evidence this response is
    # cacheable. Without an explicit public/max-age or X-Cache HIT, stay quiet.
    assert await _run(reflect=True, resp_headers={"age": "12"}) == []


async def test_reflected_but_not_cacheable_is_quiet() -> None:
    assert await _run(reflect=True, resp_headers={}) == []


async def test_no_store_suppresses_even_if_reflected() -> None:
    assert await _run(reflect=True, resp_headers={"cache-control": "no-store"}) == []


async def test_private_suppresses_even_if_reflected() -> None:
    assert await _run(reflect=True, resp_headers={"cache-control": "private, max-age=60"}) == []


async def test_cloudflare_dynamic_is_not_cacheable() -> None:
    assert await _run(reflect=True, resp_headers={"cf-cache-status": "DYNAMIC"}) == []


async def test_cacheable_but_not_reflected_is_quiet() -> None:
    assert await _run(reflect=False, resp_headers={"cache-control": "public, max-age=60"}) == []


async def test_max_age_zero_not_treated_cacheable() -> None:
    assert await _run(reflect=True, resp_headers={"cache-control": "max-age=0"}) == []


async def test_query_blind_cache_is_not_probed() -> None:
    # The cache ignores the query string, so probing could poison the real page: skip.
    findings = await CachePoisoningCheck().scan("https://app.example.com/", [], _QueryBlindCache())
    assert findings == []
