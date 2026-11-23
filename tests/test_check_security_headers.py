"""Passive security-headers check — deterministic, no network."""

from __future__ import annotations

from detection.checks import SecurityHeadersCheck
from scanner.transport import HttpTransaction

SECURE_HEADERS = {
    "content-type": "text/html",
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()",
}


def _tx(url: str, headers: dict[str, str]) -> HttpTransaction:
    return HttpTransaction(
        method="GET",
        url=url,
        status_code=200,
        response_headers={k.lower(): v for k, v in headers.items()},
        text="",
        elapsed_ms=1.0,
    )


def test_missing_headers_are_flagged() -> None:
    findings = SecurityHeadersCheck().inspect(_tx("https://app.example.com/", {}))
    hdr = [f for f in findings if f.check_id == "security-headers"]
    assert hdr and "Content-Security-Policy" in hdr[0].evidence["missing"]
    assert hdr[0].confidence == 1.0


def test_fully_secured_response_yields_no_finding() -> None:
    findings = SecurityHeadersCheck().inspect(_tx("https://app.example.com/", SECURE_HEADERS))
    assert findings == []


def test_insecure_cookie_is_flagged() -> None:
    findings = SecurityHeadersCheck().inspect(
        _tx("https://app.example.com/", {**SECURE_HEADERS, "set-cookie": "sid=1; Path=/"})
    )
    cookie = [f for f in findings if f.check_id == "insecure-cookie"]
    assert cookie and set(cookie[0].evidence["missing_attributes"]) == {
        "Secure",
        "HttpOnly",
        "SameSite",
    }


def test_xsrf_token_cookie_is_not_flagged_for_missing_httponly() -> None:
    # shaheenom.com (Laravel): the XSRF-TOKEN cookie is read by the page's JavaScript
    # and echoed in the X-XSRF-TOKEN header, so it must NOT be HttpOnly — that is the
    # double-submit design, not a defect. Secure/SameSite still apply.
    findings = SecurityHeadersCheck().inspect(
        _tx("https://app.example.com/", {**SECURE_HEADERS, "set-cookie": "XSRF-TOKEN=abc; Path=/"})
    )
    cookie = [f for f in findings if f.check_id == "insecure-cookie"]
    assert cookie and set(cookie[0].evidence["missing_attributes"]) == {"Secure", "SameSite"}
    assert "HttpOnly" not in cookie[0].evidence["missing_attributes"]


def test_xsrf_token_with_secure_and_samesite_is_silent() -> None:
    # The only attribute it "lacks" is HttpOnly, which it must lack — so nothing.
    findings = SecurityHeadersCheck().inspect(
        _tx("https://app.example.com/",
            {**SECURE_HEADERS, "set-cookie": "XSRF-TOKEN=abc; Path=/; Secure; SameSite=Lax"})
    )
    assert [f for f in findings if f.check_id == "insecure-cookie"] == []


def test_a_normal_session_cookie_still_wants_httponly() -> None:
    # The exemption is narrow: a session cookie is not a double-submit CSRF cookie.
    findings = SecurityHeadersCheck().inspect(
        _tx("https://app.example.com/",
            {**SECURE_HEADERS, "set-cookie": "laravel_session=x; Path=/; Secure; SameSite=Lax"})
    )
    cookie = [f for f in findings if f.check_id == "insecure-cookie"]
    assert cookie and cookie[0].evidence["missing_attributes"] == ["HttpOnly"]


def test_hsts_not_required_over_http() -> None:
    http_headers = {k: v for k, v in SECURE_HEADERS.items() if k != "strict-transport-security"}
    findings = SecurityHeadersCheck().inspect(_tx("http://app.example.com/", http_headers))
    assert findings == []  # HSTS only expected on https


def test_a_redirect_is_judged_only_on_the_headers_that_act_on_it() -> None:
    # Two sites' login redirects were reported as "Missing Content-Type" (proof run).
    redirect = HttpTransaction(method="GET", url="https://app.example.com/my-account",
                               status_code=302,
                               response_headers={"location": "/login", "content-length": "0"},
                               text="", elapsed_ms=1.0)
    (f,) = SecurityHeadersCheck().inspect(redirect)
    assert f.evidence["missing"] == ["Strict-Transport-Security", "Referrer-Policy"]
