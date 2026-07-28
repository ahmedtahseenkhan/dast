"""Server-config recon SiteCheck: robots.txt, cross-domain policies, directory
listing, TRACE/TRACK, security.txt."""

from __future__ import annotations

from urllib.parse import urlsplit

from detection.checks import ServerConfigCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


class _Server:
    """Serves (status, body, headers) per (method, path); everything else 404s."""

    def __init__(self, routes: dict[tuple[str, str], tuple[int, str, dict]]) -> None:
        self._routes = routes

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        path = urlsplit(probe.url).path.lstrip("/")
        key = (probe.method.upper(), path)
        if key in self._routes:
            status, body, headers = self._routes[key]
        else:
            status, body, headers = 404, "Not Found", {}
        tx = HttpTransaction(probe.method, probe.url, status, headers, body, 1.0)
        return ProbeResult(probe, tx)


async def _run(routes: dict) -> list:
    return await ServerConfigCheck().scan("https://app.example.com/", [], _Server(routes))


async def test_robots_disclosure_detected() -> None:
    body = "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n"
    findings = await _run({("GET", "robots.txt"): (200, body, {"content-type": "text/plain"})})
    robots = [f for f in findings if f.check_id == "robots-disclosure"]
    assert robots and set(robots[0].evidence["disallowed"]) == {"/admin/", "/backup/"}


async def test_robots_html_soft_404_ignored() -> None:
    # A soft-404 that serves the SPA as text/html must not be parsed as robots.
    findings = await _run(
        {("GET", "robots.txt"): (200, "<html>Disallow: /x</html>", {"content-type": "text/html"})}
    )
    assert not [f for f in findings if f.check_id == "robots-disclosure"]


async def test_wildcard_crossdomain_detected() -> None:
    xml = '<?xml version="1.0"?><cross-domain-policy>' \
          '<allow-access-from domain="*"/></cross-domain-policy>'
    findings = await _run({("GET", "crossdomain.xml"): (200, xml, {})})
    assert any(f.check_id == "permissive-cross-domain-policy" for f in findings)


async def test_directory_listing_detected() -> None:
    body = "<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1>"
    findings = await _run({("GET", "uploads/"): (200, body, {})})
    dirs = [f for f in findings if f.check_id == "directory-listing"]
    assert dirs and dirs[0].evidence["path"] == "uploads/"


async def test_trace_enabled_detected() -> None:
    # Server echoes the request headers back — classic TRACE reflection.
    echo = "TRACE / HTTP/1.1\nHost: app.example.com\nX-Dast-Trace: probe\n"
    findings = await _run({("TRACE", ""): (200, echo, {})})
    trace = [f for f in findings if f.check_id == "http-trace-enabled"]
    assert trace and trace[0].method == "TRACE"


async def test_security_txt_missing_reported_and_present_suppresses() -> None:
    # Missing → INFO finding.
    missing = await _run({})
    assert any(f.check_id == "security-txt-missing" for f in missing)
    # Present with a Contact field → suppressed.
    present = await _run(
        {("GET", ".well-known/security.txt"): (200, "Contact: mailto:sec@example.com", {})}
    )
    assert not any(f.check_id == "security-txt-missing" for f in present)


async def test_clean_server_reports_only_security_txt() -> None:
    # A locked-down server (no robots, no policies, TRACE off) still lacks security.txt.
    findings = await _run({})
    assert {f.check_id for f in findings} == {"security-txt-missing"}
