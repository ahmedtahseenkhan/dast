"""Body patterns are read where they mean something (audit Phase 3, class 3).

Error markers, file paths and internal addresses were matched against the raw body:
"Warning: this cannot be undone" in a dialog, ``/home/`` in a link, a macOS version in
a user-agent table and strings inside bundled scripts all became findings. Mixed
content counted links that load nothing; the secrets check reported the scanner's own
session token echoed back, and an image name as an email. Each case below is one the
old matching got wrong, beside the same signal where it is real. Placeholder values
only: AWS's documented example key id, and an all-zero browser key.
"""

from __future__ import annotations

from detection.checks import (
    ErrorMessageDisclosureCheck,
    InsecureTransportCheck,
    InternalIpDisclosureCheck,
    PathDisclosureCheck,
    SensitiveDataExposureCheck,
)
from scanner.transport import HttpTransaction

HTML = {"content-type": "text/html; charset=utf-8"}
EXAMPLE_KEY_ID = "AKIAIOSFODNN7EXAMPLE"          # AWS documentation's own example
BROWSER_KEY = "AIza" + "0" * 35                   # shape of a Google browser key


def _tx(body: str, *, url: str = "https://app.example.com/page", headers: dict | None = None,
        status: int = 200, sent: dict | None = None) -> HttpTransaction:
    return HttpTransaction("GET", url, status, {**HTML, **(headers or {})}, body, 5.0,
                           request_headers=sent or {})


def _page(inner: str) -> str:
    return f"<!doctype html><html><body>{inner}</body></html>"


def _ids(check, tx: HttpTransaction) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.title for f in check.inspect(tx)]


# ------------------------------------------------------------- error output
def test_an_error_marker_counts_only_in_the_text_a_person_reads() -> None:
    trace = "Traceback (most recent call last): File app.py, line 3"
    check = ErrorMessageDisclosureCheck()
    assert check.inspect(_tx(_page(f"<script>const msg = '{trace}';</script>"))) == []
    assert check.inspect(_tx(_page(f"<!-- {trace} -->"))) == []
    assert check.inspect(_tx(_page(f'<div data-help="{trace}">ok</div>'))) == []
    assert check.inspect(_tx(_page(f"<pre>{trace}</pre>")))


def test_a_script_or_stylesheet_body_is_not_read_as_error_output() -> None:
    js = _tx("var e = 'Traceback (most recent call last)';",
             headers={"content-type": "application/javascript"})
    assert ErrorMessageDisclosureCheck().inspect(js) == []


def test_a_php_warning_needs_phps_own_tail() -> None:
    check = ErrorMessageDisclosureCheck()
    assert check.inspect(_tx(_page("<p>Warning: this cannot be undone.</p>"))) == []
    real = "<b>Warning</b>: Undefined variable $x in /var/www/html/a.php on line 12"
    assert check.inspect(_tx(_page(f"<p>{real}</p>")))


# --------------------------------------------------------------------- paths
def test_a_path_in_a_link_or_a_url_is_not_a_disclosure() -> None:
    check = PathDisclosureCheck()
    assert check.inspect(_tx(_page('<a href="/home/docs/start">Docs</a>'))) == []
    assert check.inspect(_tx(_page("<p>See https://example.com/var/www/readme</p>"))) == []
    assert check.inspect(_tx(_page("<p>Edit /etc/hosts to point the name at it.</p>"))) == []
    found = check.inspect(_tx(_page("<p>in /var/www/app/config/db.php</p>")))
    assert [f.title for f in found] == ["Unix path disclosure"]


# ----------------------------------------------------------- internal addresses
def test_a_version_number_or_an_impossible_octet_is_not_an_address() -> None:
    check = InternalIpDisclosureCheck()
    versions = "<td>Mac OS X 10.15.7.2</td><td>version 10.0.19045.2</td>"
    assert check.inspect(_tx(_page(versions))) == []
    assert check.inspect(_tx(_page("<p>node 10.300.1.1</p>"))) == []
    assert check.inspect(_tx(_page("<p>upstream 10.0.12.7 timed out</p>")))


def test_an_internal_address_in_a_response_header_is_read_too() -> None:
    tx = _tx(_page("<p>ok</p>"), headers={"x-backend-server": "10.0.12.7"})
    assert InternalIpDisclosureCheck().inspect(tx)


# -------------------------------------------------------------- mixed content
def test_only_elements_that_load_something_are_mixed_content() -> None:
    check = InsecureTransportCheck()
    assert check.inspect(_tx(_page('<a href="http://partner.example.org/">Partner</a>'))) == []
    in_code = '<script>var u = "http://cdn.example.org/a.js";</script>'
    assert check.inspect(_tx(_page(in_code))) == []
    assert check.inspect(_tx(_page('<script src="http://cdn.example.org/a.js"></script>')))


def test_an_http_url_that_redirects_to_https_is_not_plaintext_use() -> None:
    redirect = _tx("", url="http://app.example.com/", status=301,
                   headers={"location": "https://app.example.com/"})
    assert InsecureTransportCheck().inspect(redirect) == []
    assert InsecureTransportCheck().inspect(_tx(_page("<p>hi</p>"), url="http://app.example.com/"))


# -------------------------------------------------------------------- secrets
def test_the_scanners_own_credential_echoed_back_is_not_a_leak() -> None:
    sent = {"authorization": f"Bearer {EXAMPLE_KEY_ID}"}
    check = SensitiveDataExposureCheck()
    assert check.inspect(_tx(_page(f"<p>{EXAMPLE_KEY_ID}</p>"), sent=sent)) == []
    (leak,) = check.inspect(_tx(_page(f"<p>{EXAMPLE_KEY_ID}</p>")))
    # A key *id* names a key and does not authenticate alone; the evidence masks it.
    assert leak.severity == "medium" and EXAMPLE_KEY_ID not in str(leak.evidence)


def test_a_maps_browser_key_is_public_by_design_and_a_bare_one_is_not() -> None:
    check = SensitiveDataExposureCheck()
    maps = _page(f'<script src="https://maps.googleapis.com/maps/api/js?key={BROWSER_KEY}">'
                 "</script>")
    assert [f.severity for f in check.inspect(_tx(maps)) if "key" in f.title.lower()] == ["low"]
    bare = _page(f"<script>const k = '{BROWSER_KEY}';</script>")
    assert [f.severity for f in check.inspect(_tx(bare)) if "key" in f.title.lower()] == ["high"]


def test_an_image_name_is_not_an_email_address() -> None:
    names = "".join(f'<img src="/img/logo{i}@2x.png">' for i in range(12))
    assert not [f for f in SensitiveDataExposureCheck().inspect(_tx(_page(names)))
                if "email" in f.title.lower()]
