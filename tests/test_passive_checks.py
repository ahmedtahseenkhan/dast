"""Passive coverage checks: CSP, SRI, information disclosure, transport."""

from __future__ import annotations

from detection.checks import (
    CspAnalysisCheck,
    ErrorMessageDisclosureCheck,
    InsecureTransportCheck,
    InternalIpDisclosureCheck,
    PathDisclosureCheck,
    PhpInfoDisclosureCheck,
    SecretInUrlCheck,
    ServerBannerCheck,
    SriCheck,
)
from scanner.transport import HttpTransaction


def _tx(url="https://app.example.com/", headers=None, text="", method="GET") -> HttpTransaction:
    return HttpTransaction(
        method=method,
        url=url,
        status_code=200,
        response_headers={k.lower(): v for k, v in (headers or {}).items()},
        text=text,
        elapsed_ms=1.0,
    )


# ----------------------------------------------------------------- CSP analysis
def test_csp_flags_unsafe_inline_and_wildcards() -> None:
    csp = (
        "default-src 'self'; script-src 'self' 'unsafe-inline' https:; "
        "base-uri *; frame-ancestors *"
    )
    findings = CspAnalysisCheck().inspect(_tx(headers={"Content-Security-Policy": csp}))
    ids = {f.check_id for f in findings}
    assert "csp-unsafe-inline" in ids
    assert "csp-arbitrary-source" in ids
    assert "csp-frame-ancestors" in ids
    assert "csp-base-uri" in ids  # base-uri * → flagged


def test_csp_clean_policy_is_quiet() -> None:
    csp = "default-src 'self'; script-src 'self'; base-uri 'self'; frame-ancestors 'self'"
    assert CspAnalysisCheck().inspect(_tx(headers={"Content-Security-Policy": csp})) == []


def test_csp_absent_header_is_not_this_checks_job() -> None:
    assert CspAnalysisCheck().inspect(_tx()) == []


# --------------------------------------------------------------------------- SRI
def test_sri_flags_external_script_without_integrity() -> None:
    html = (
        '<html><head>'
        '<script src="https://cdn.other.com/a.js"></script>'
        '<script src="https://cdn.other.com/b.js" integrity="sha384-x"></script>'
        '<script src="/local.js"></script>'
        '<link rel="stylesheet" href="https://cdn.other.com/s.css">'
        '</head></html>'
    )
    findings = SriCheck().inspect(_tx(headers={"Content-Type": "text/html"}, text=html))
    ids = {f.check_id for f in findings}
    assert "missing-sri-script" in ids
    assert "missing-sri-stylesheet" in ids
    script = next(f for f in findings if f.check_id == "missing-sri-script")
    assert script.evidence["resources_without_integrity"] == ["https://cdn.other.com/a.js"]


def test_sri_not_asked_of_resources_that_change_by_design() -> None:
    """Google Fonts serves different CSS to each browser, so no hash can stay valid; a
    site was told to add SRI to its Google Fonts stylesheet. Loaders their vendors
    update in place (Maps, Tag Manager, Stripe.js) are the same case. A pinned CDN
    file beside them is still reported."""
    html = (
        '<html><head>'
        '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter&display=swap">'
        '<script src="https://maps.googleapis.com/maps/api/js?key=k"></script>'
        '<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>'
        '<script src="//js.stripe.com/v3/"></script>'
        '<script src="https://cdn.jsdelivr.net/npm/lib@1.0.0/x.js"></script>'
        '</head></html>'
    )
    findings = SriCheck().inspect(_tx(headers={"Content-Type": "text/html"}, text=html))
    assert [f.check_id for f in findings] == ["missing-sri-script"]
    assert findings[0].evidence["resources_without_integrity"] == [
        "https://cdn.jsdelivr.net/npm/lib@1.0.0/x.js"]
    fonts_only = ('<html><head><link rel="stylesheet" '
                  'href="https://fonts.googleapis.com/css?family=Roboto"></head></html>')
    assert SriCheck().inspect(_tx(headers={"Content-Type": "text/html"}, text=fonts_only)) == []


def test_sri_ignores_resources_inside_html_comments() -> None:
    """shaheenom.com: select2 was loaded by a <script> that is commented out, so the
    browser never fetches it — no SRI risk. A commented tag must not be flagged, while
    a real external script on the same page still is."""
    html = (
        '<html><head>'
        '<!-- old integration, disabled:\n'
        '<script src="https://cdn.other.com/select2.min.js"></script> -->\n'
        '<script src="https://cdn.other.com/real.js"></script>'
        '</head></html>'
    )
    findings = SriCheck().inspect(_tx(headers={"Content-Type": "text/html"}, text=html))
    assert [f.check_id for f in findings] == ["missing-sri-script"]
    assert findings[0].evidence["resources_without_integrity"] == ["https://cdn.other.com/real.js"]


# ------------------------------------------------------------ information leakage
def test_error_message_disclosure() -> None:
    text = "Warning: mysqli_query() expects parameter 1 ... You have an error in your SQL syntax"
    assert ErrorMessageDisclosureCheck().inspect(_tx(text=text))


def test_unix_and_windows_path_disclosure() -> None:
    text = "open failed at /var/www/html/dvwa/index.php and C:\\inetpub\\wwwroot\\app.aspx"
    findings = PathDisclosureCheck().inspect(_tx(text=text))
    titles = {f.title for f in findings}
    assert "Unix path disclosure" in titles
    assert "Windows path disclosure" in titles


def test_internal_ip_disclosure() -> None:
    findings = InternalIpDisclosureCheck().inspect(_tx(text="backend at 192.168.10.5 and 10.0.0.1"))
    assert findings and set(findings[0].evidence["addresses"]) >= {"192.168.10.5", "10.0.0.1"}


def test_public_ip_is_not_flagged() -> None:
    assert InternalIpDisclosureCheck().inspect(_tx(text="see 8.8.8.8")) == []


def test_server_banner_with_version() -> None:
    findings = ServerBannerCheck().inspect(
        _tx(headers={"Server": "Apache/2.4.49", "X-Powered-By": "PHP/7.4.3"})
    )
    assert findings and "server" in findings[0].evidence["headers"]


def test_server_banner_without_version_is_quiet() -> None:
    assert ServerBannerCheck().inspect(_tx(headers={"Server": "nginx"})) == []


def test_phpinfo_disclosure_parses_insecure_settings() -> None:
    html = (
        '<h1 class="p">PHP Version 7.4.3</h1> phpinfo()'
        '<table class="phpinfo">'
        '<tr><td class="e">allow_url_fopen</td><td class="v">On</td><td class="v">On</td></tr>'
        '<tr><td class="e">expose_php</td><td class="v">On</td><td class="v">On</td></tr>'
        '<tr><td class="e">display_errors</td><td class="v">On</td><td class="v">On</td></tr>'
        '<tr><td class="e">session.cookie_httponly</td>'
        '<td class="v">Off</td><td class="v">Off</td></tr>'
        # log_errors=On is secure → must NOT be flagged
        '<tr><td class="e">log_errors</td><td class="v">On</td><td class="v">On</td></tr>'
        '</table>'
    )
    findings = PhpInfoDisclosureCheck().inspect(_tx(text=html))
    labels = set(findings[0].evidence["insecure_settings"])
    assert "Enabled allow_url_fopen setting in php.ini" in labels
    assert "Enabled expose_php setting in php.ini" in labels
    assert "Disabled session.cookie_httponly setting in php.ini" in labels
    assert not any("log_errors" in x for x in labels)  # log_errors=On is fine


# ------------------------------------------------------------------- transport
def test_http_access_flagged() -> None:
    findings = InsecureTransportCheck().inspect(_tx(url="http://app.example.com/"))
    assert findings and findings[0].title == "Access using insecure protocol"


def test_mixed_content_form_action() -> None:
    html = '<form action="http://app.example.com/login" method="post"></form>'
    findings = InsecureTransportCheck().inspect(_tx(text=html))
    assert any("Mismatching protocol" in f.title for f in findings)


def test_secret_in_url_query() -> None:
    findings = SecretInUrlCheck().inspect(_tx(url="https://app.example.com/login?password=hunter2"))
    assert findings and findings[0].evidence["secret_parameters"] == ["password"]


def test_credentials_in_authority() -> None:
    findings = SecretInUrlCheck().inspect(_tx(url="https://user:pass@app.example.com/"))
    assert findings and "userinfo" in findings[0].evidence


def test_clean_url_is_quiet() -> None:
    assert SecretInUrlCheck().inspect(_tx(url="https://app.example.com/search?q=hello")) == []
