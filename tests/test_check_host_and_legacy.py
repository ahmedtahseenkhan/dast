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
    """Serves the same page regardless of Host (rebinding-susceptible)."""

    def __init__(self, *, validates_host: bool) -> None:
        self._validates = validates_host

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.headers.get("Host") and self._validates:
            return ProbeResult(probe, _tx(probe.url, "Bad Request", status=400))
        return ProbeResult(probe, _tx(probe.url, "<html>welcome</html>"))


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
