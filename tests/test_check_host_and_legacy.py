"""DNS rebinding site check; and the findings removed for reporting correct
configuration (access by IP, absent X-XSS-Protection / Feature-Policy)."""

from __future__ import annotations

from detection.checks import HostHeaderCheck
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


async def test_scanning_by_ip_is_not_itself_a_finding() -> None:
    """access-by-ip fired whenever the operator typed an IP: a fact about the scan's
    input. It never tested whether a hostname target also answers by IP."""
    findings = await HostHeaderCheck().scan(
        "http://127.0.0.1:8888/", [], _Server(validates_host=False)
    )
    ids = {f.check_id for f in findings}
    assert "access-by-ip" not in ids
    assert "dns-rebinding" in ids  # the real host-header test still runs


# --------------------------------------------- correct configuration is not a finding
def test_absent_x_xss_protection_and_feature_policy_are_not_findings() -> None:
    """Absent X-XSS-Protection is the recommended state (the filter it enabled is gone
    from browsers and could be abused); Feature-Policy is superseded by
    Permissions-Policy, which security-headers already reports. No check may report
    either as missing."""
    from detection.orchestrator import build_default_engine

    tx = _tx("https://x/", headers={"content-type": "text/html"})
    findings = [f for c in build_default_engine().passive_checks for f in c.inspect(tx)]
    titles = " ".join(f.title.lower() for f in findings)
    assert "x-xss-protection" not in titles and "feature-policy" not in titles
    assert not {f.check_id for f in findings} & {
        "missing-x-xss-protection", "missing-feature-policy"}


async def test_no_rebinding_when_the_root_only_redirects() -> None:
    """A Next.js app's root answered 307 to its login page, for the real Host and for a
    forged one; two redirects were reported as "served the app for an arbitrary Host".
    A redirect serves nothing a rebinding page could read."""

    class _Redirects:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            from urllib.parse import urlsplit

            if (urlsplit(probe.url).path or "/") != "/":
                return ProbeResult(probe, _tx(probe.url, "<html>not found</html>", status=404))
            return ProbeResult(probe, _tx(probe.url, "", status=307,
                                          headers={"Location": "/login"}))

    findings = await HostHeaderCheck().scan("http://app.example.com/", [], _Redirects())
    assert not any(f.check_id == "dns-rebinding" for f in findings)
