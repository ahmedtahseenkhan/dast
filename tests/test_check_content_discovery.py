"""Administrative-interface / content discovery SiteCheck."""

from __future__ import annotations

from urllib.parse import urlsplit

from detection.checks import ContentDiscoveryCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

_LOGIN = '<form method="post"><input name="user"><input type="password" name="pw"></form>'


class _Server:
    """Serves (status, body) per path; unknown paths 404. A dedicated 404 for the
    random soft-404 probe means the server returns real 404s."""

    def __init__(self, routes: dict[str, tuple[int, str]]) -> None:
        self._routes = routes

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        path = urlsplit(probe.url).path.lstrip("/")
        status, body = self._routes.get(path, (404, "Not Found"))
        return ProbeResult(probe, HttpTransaction("GET", probe.url, status, {}, body, 1.0))


async def _run(routes: dict) -> list:
    return await ContentDiscoveryCheck().scan("https://app.example.com/", [], _Server(routes))


async def test_admin_login_interface_flagged() -> None:
    findings = await _run({"admin/login": (200, _LOGIN)})
    logins = [f for f in findings if f.title == "Administrative login interface exposed"]
    assert logins and logins[0].evidence["path"] == "admin/login"


async def test_auth_challenge_flagged() -> None:
    findings = await _run({"phpmyadmin/": (401, "Unauthorized")})
    hit = next(f for f in findings if f.evidence["path"] == "phpmyadmin/")
    # A locked-down path is reported as present/restricted, never as "reachable".
    assert hit.title == "Administrative path present (access restricted)"
    assert hit.evidence["status"] == 401 and hit.evidence["access"] == "restricted"
    assert hit.confidence < 0.5


async def test_open_200_path_is_reachable() -> None:
    findings = await _run({"console": (200, "<h1>Management console</h1>" * 20)})
    hit = next(f for f in findings if f.evidence["path"] == "console")
    assert hit.title == "Administrative path reachable"
    assert hit.evidence["access"] == "open"


async def test_blanket_403_site_yields_nothing() -> None:
    # A WAF (or deny-all host) answers 403 to every path, including the random one —
    # a 403 on /wp-admin/ then says nothing, and must not become 27 INFO findings.
    class _Waf:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            return ProbeResult(probe, HttpTransaction("GET", probe.url, 403, {}, "blocked", 1.0))

    findings = await ContentDiscoveryCheck().scan("https://app.example.com/", [], _Waf())
    assert findings == []


async def test_403_on_real_404_site_is_present_restricted() -> None:
    # The site 404s unknown paths but 403s /wp-admin/: the path exists and is locked down.
    findings = await _run({"wp-admin/": (403, "Forbidden")})
    hit = next(f for f in findings if f.evidence["path"] == "wp-admin/")
    assert hit.title == "Administrative path present (access restricted)"


async def test_soft_404_site_yields_nothing() -> None:
    # Catch-all 200 of a constant body for every path — no real admin pages exist.
    class _CatchAll:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            body = "<html>Welcome to our SPA</html>"
            return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, body, 1.0))

    findings = await ContentDiscoveryCheck().scan("https://app.example.com/", [], _CatchAll())
    assert findings == []


async def test_clean_site_no_admin_paths() -> None:
    # Real 404s for everything → nothing reported.
    assert await _run({}) == []


async def test_ordinary_sign_in_page_is_not_an_admin_interface() -> None:
    # Every application has a /login. A user sign-in page there is the product
    # working, not an exposed administrative interface.
    page = "<title>Sign in · Acme</title><h1>Welcome back</h1>" + _LOGIN
    findings = await _run({"login": (200, page), "dashboard": (200, "<h1>Your projects</h1>" * 20)})
    assert findings == []


async def test_sign_in_page_that_says_admin_is_reported() -> None:
    page = "<title>Site administration | Django</title><h1>Django administration</h1>" + _LOGIN
    findings = await _run({"login": (200, page)})
    assert [f.title for f in findings] == ["Administrative login interface exposed"]


async def test_admin_word_in_a_script_does_not_count() -> None:
    # SPA bundles carry role names in their JavaScript on every route.
    page = '<title>Acme</title><script>var roles=["admin","member"]</script>' + _LOGIN
    assert await _run({"login": (200, page)}) == []


async def test_restricted_ambiguous_path_is_still_present() -> None:
    # A 401/403 on /console (on a site that 404s unknown paths) is still a locked
    # door worth listing, whatever the page says.
    findings = await _run({"console": (403, "Forbidden")})
    assert [f.evidence["path"] for f in findings] == ["console"]
