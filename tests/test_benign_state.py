"""Findings that reported correct configuration, or claimed more than they read.

Phase 3, class 1: each test is the audit's shape. A header the browsers no longer use
reported as missing; one cookie's attributes hiding another's; an Allow header on a
refusal counted as "methods enabled"; a Flash/Silverlight policy rated as if a
browser could still use it.
"""

from __future__ import annotations

from detection.checks import HttpMethodsCheck, SecurityHeadersCheck, ServerConfigCheck
from scanner.transport import (
    HttpTransaction,
    ProbeRequest,
    ProbeResult,
    cookie_parts,
    set_cookies,
)

_HTML = {"content-type": "text/html"}


def _tx(headers: dict, url: str = "https://app.example.com/") -> HttpTransaction:
    return HttpTransaction("GET", url, 200, headers, "<p>ok</p>", 1.0)


# ------------------------------------------------------------------- Set-Cookie
def test_a_merged_set_cookie_splits_into_cookies_not_at_every_comma() -> None:
    merged = ("sid=abc; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; HttpOnly, "
              "tracking=2; Path=/")
    cookies = set_cookies(_tx({"set-cookie": merged}))
    assert [cookie_parts(c)[0] for c in cookies] == ["sid", "tracking"]
    assert cookie_parts(cookies[0])[2] >= {"secure", "httponly", "expires"}


def test_attributes_are_parsed_not_searched_for() -> None:
    # A cookie *named* like an attribute is not that attribute.
    name, _, attrs = cookie_parts("secure_pref=1; Path=/")
    assert name == "secure_pref" and "secure" not in attrs


def test_each_cookie_is_judged_on_its_own() -> None:
    """The audit's missed case: ``sid`` carries all three flags, ``tracking`` none.
    Judged as one string the flags of ``sid`` covered ``tracking`` and nothing was
    reported."""
    merged = "sid=abc; HttpOnly; Secure; SameSite=Lax, tracking=2; Path=/"
    cookies = [f for f in SecurityHeadersCheck().inspect(_tx({**_HTML, "set-cookie": merged}))
               if f.check_id == "insecure-cookie"]
    assert [(f.param, f.evidence["missing_attributes"]) for f in cookies] == [
        ("tracking", ["Secure", "HttpOnly", "SameSite"])]
    assert cookies[0].cwe == "CWE-614"


def test_the_cwe_names_what_is_actually_missing() -> None:
    def cwe(set_cookie: str) -> str:
        (f,) = [f for f in SecurityHeadersCheck().inspect(_tx({**_HTML, "set-cookie": set_cookie}))
                if f.check_id == "insecure-cookie"]
        return f.cwe

    assert cwe("a=1; Secure; SameSite=Lax") == "CWE-1004"  # HttpOnly missing
    assert cwe("a=1; Secure; HttpOnly") == "CWE-1275"  # SameSite missing


# --------------------------------------------------------------------- methods
class _Options:
    def __init__(self, status: int, allow: str, headers: dict | None = None) -> None:
        self._status, self._allow, self._headers = status, allow, headers or {}

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        h = {"allow": self._allow, **self._headers}
        return ProbeResult(probe, HttpTransaction("OPTIONS", probe.url, self._status, h, "", 1.0))


async def test_an_allow_header_on_a_refusal_is_not_methods_enabled() -> None:
    for status in (403, 405):
        assert await HttpMethodsCheck().scan(
            "https://app.example.com/", [], _Options(status, "GET, PUT, DELETE")) == []


async def test_advertised_methods_are_reported_as_advertised_at_low() -> None:
    (f,) = await HttpMethodsCheck().scan(
        "https://app.example.com/", [], _Options(200, "GET, PUT, DELETE"))
    assert f.title == "Dangerous HTTP methods advertised: DELETE, PUT"
    assert f.severity == "low" and f.cvss is not None and f.cvss.score < 4.0
    assert f.verified is False


# ------------------------------------------------------- cross-domain policy
class _CrossDomain:
    async def send(self, probe: ProbeRequest) -> ProbeResult:
        body = ('<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>'
                if probe.url.endswith("crossdomain.xml") else "")
        status = 200 if body else 404
        return ProbeResult(probe, HttpTransaction("GET", probe.url, status, _HTML, body, 1.0))


async def test_a_flash_policy_is_rated_like_flash() -> None:
    findings = await ServerConfigCheck().scan("https://app.example.com/", [], _CrossDomain())
    (f,) = [f for f in findings if f.check_id == "permissive-cross-domain-policy"]
    assert f.severity == "info" and f.cvss is not None and f.cvss.score == 0.0
    assert "current browser" in f.evidence["note"]


# ------------------------------------------------------------------------ CSP
from detection.aggregation import normalize  # noqa: E402
from detection.checks import CspAnalysisCheck  # noqa: E402


def _csp(policy: str) -> dict[str, str]:
    findings = CspAnalysisCheck().inspect(_tx({**_HTML, "content-security-policy": policy}))
    return {f"{f.check_id}:{f.evidence.get('resource', f.evidence.get('issue', ''))}": f.title
            for f in findings}


def test_googles_strict_csp_is_not_flagged() -> None:
    """The backward-compatible strict CSP lists 'unsafe-inline' and https: for old
    browsers; a nonce and 'strict-dynamic' make current browsers ignore both."""
    strict = ("script-src 'nonce-r4nd0m' 'strict-dynamic' https: 'unsafe-inline'; "
              "object-src 'none'; base-uri 'none'")
    assert _csp(strict) == {}


def test_a_hash_or_nonce_neutralises_unsafe_inline() -> None:
    assert _csp("script-src 'sha256-abc=' 'unsafe-inline'; base-uri 'self'") == {}
    assert _csp("style-src 'nonce-x' 'unsafe-inline'; base-uri 'self'") == {}


def test_default_src_does_not_count_where_a_specific_directive_overrides_it() -> None:
    policy = "default-src * 'unsafe-inline'; script-src 'self'; style-src 'self'; base-uri 'self'"
    assert _csp(policy) == {}


def test_a_second_policy_that_blocks_the_weakness_wins() -> None:
    # Two policies, merged with ", ": a script must pass both.
    assert _csp("script-src 'self' 'unsafe-inline', script-src 'self'; base-uri 'self'") == {}


def test_inline_styles_are_not_reported_as_inline_scripts() -> None:
    found = _csp("script-src 'self'; style-src 'self' 'unsafe-inline' data:; base-uri 'self'")
    assert set(found) == {"csp-unsafe-inline:style"}  # data: in style-src is not "any origin"
    assert "styles" in found["csp-unsafe-inline:style"]


def test_real_csp_weaknesses_are_still_found() -> None:
    found = _csp("script-src 'self' 'unsafe-inline' 'unsafe-eval' https:")
    assert set(found) == {"csp-unsafe-inline:script", "csp-arbitrary-source:script",
                          "csp-unsafe-eval:script"}


def test_a_missing_base_uri_is_reported_only_where_it_defeats_the_policy() -> None:
    # Nonce-trusted scripts: an injected <base> retargets app.js and it still runs.
    assert set(_csp("script-src 'nonce-r4nd0m' 'strict-dynamic'")) == {"csp-base-uri:missing"}
    # An allowlist blocks the retargeted load, so there is nothing to report.
    assert _csp("default-src 'self'") == {}


def test_inline_script_and_inline_style_stay_two_findings_per_host() -> None:
    policy = "script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; base-uri 'self'"
    raw = [f for i in range(3) for f in CspAnalysisCheck().inspect(
        _tx({**_HTML, "content-security-policy": policy}, url=f"https://app.example.com/{i}"))]
    assert sorted(f.subject for f in normalize(raw)) == ["script", "style"]
