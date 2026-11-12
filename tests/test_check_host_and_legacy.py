"""DNS rebinding / access-by-IP site check, and legacy-header INFO check."""

from __future__ import annotations

from detection.checks import HostHeaderCheck, LegacyHeadersCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


def _tx(url: str, text: str = "body", status: int = 200, headers: dict | None = None):
    return HttpTransaction(
        "GET", url, status, {k.lower(): v for k, v in (headers or {}).items()}, text, 1.0
    )


# ---------------------------------------------------------------- host header
class _Server:
    """Serves its real content for any Host (rebinding-susceptible) but still answers
    unknown paths with a 404 — so it is a Host-validation bug, not a catch-all that
    serves one page for everything (which would not be exploitable and must not fire)."""

    def __init__(self, *, validates_host: bool) -> None:
        self._validates = validates_host

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        from urllib.parse import urlsplit

        if (urlsplit(probe.url).path or "/") != "/":
            return ProbeResult(probe, _tx(probe.url, "<html>not found</html>", status=404))
        if probe.headers.get("Host") and self._validates:
            return ProbeResult(probe, _tx(probe.url, "Bad Request", status=400))
        return ProbeResult(probe, _tx(probe.url, "<html>welcome to the real site</html>"))


class _CatchAll:
    """Serves the same 200 shell for every path and Host — an SPA/catch-all host that
    is NOT meaningfully rebinding-vulnerable and must not be flagged."""

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        return ProbeResult(probe, _tx(probe.url, "<html><div id='__next'></div></html>"))


async def test_dns_rebinding_flagged_when_forged_host_served() -> None:
    findings = await HostHeaderCheck().scan(
        "http://app.example.com/", [], _Server(validates_host=False)
    )
    assert any(f.check_id == "dns-rebinding" for f in findings)


async def test_no_rebinding_when_host_validated() -> None:
    findings = await HostHeaderCheck().scan(
        "http://app.example.com/", [], _Server(validates_host=True)
    )
    assert not any(f.check_id == "dns-rebinding" for f in findings)


async def test_no_rebinding_on_catch_all_host() -> None:
    # A host that serves one page for every path serves it for every Host too; that is
    # not a usable rebinding primitive and must not be reported.
    findings = await HostHeaderCheck().scan("http://app.example.com/", [], _CatchAll())
    assert not any(f.check_id == "dns-rebinding" for f in findings)


async def test_access_by_ip_flagged_for_ip_target() -> None:
    findings = await HostHeaderCheck().scan(
        "http://127.0.0.1:8888/", [], _Server(validates_host=False)
    )
    ids = {f.check_id for f in findings}
    assert "access-by-ip" in ids  # target addressed by IP
    assert "dns-rebinding" in ids


async def test_access_by_ip_not_flagged_for_hostname() -> None:
    findings = await HostHeaderCheck().scan(
        "http://app.example.com/", [], _Server(validates_host=True)
    )
    assert not any(f.check_id == "access-by-ip" for f in findings)


# --------------------------------------------------------------- legacy headers
def test_legacy_headers_flagged_at_info_when_absent() -> None:
    tx = _tx("https://x/", headers={"content-type": "text/html"})
    findings = LegacyHeadersCheck().inspect(tx)
    titles = {f.title for f in findings}
    assert "No X-XSS-Protection header" in titles
    assert "No Feature-Policy header" in titles
    assert all(f.severity == "info" for f in findings)


def test_legacy_feature_policy_quiet_when_permissions_policy_present() -> None:
    findings = LegacyHeadersCheck().inspect(
        _tx("https://x/", headers={"content-type": "text/html",
                                   "permissions-policy": "geolocation=()",
                                   "x-xss-protection": "0"})
    )
    assert findings == []


def test_legacy_headers_skip_non_html() -> None:
    findings = LegacyHeadersCheck().inspect(
        _tx("https://x/data.json", headers={"content-type": "application/json"})
    )
    assert findings == []
