"""The differential helpers strip every echoed form of our own payload.

A page that writes its own URL back (canonical link, og:url, pagination, a Next.js RSC
payload) carries the injected value percent-encoded. Stripping only the verbatim form
left two different URLs in two otherwise identical pages, which read as an LDAP filter
differential (benchmark case ``precision-hpp-nextjs-url-echo``, 2026-11-28).
"""

from __future__ import annotations

from html import escape
from urllib.parse import quote

from detection.checks._diff import normalize, ratio

_PAGE = ('<link rel="canonical" href="https://app.test/search?q={url}">'
         "<p>Results for {text}</p><p>No matching products.</p>"
         '<script>self.__next_f.push([1,"/search?q={url}\\u0026page=1"])</script>')


def _echo(value: str) -> str:
    return _PAGE.format(url=escape(quote(value, safe="")), text=escape(value))


def test_url_encoded_echo_of_two_payloads_normalises_alike() -> None:
    wildcard, false = "shoes*", "shoes)(!(dast=dast))"
    a = normalize(_echo(wildcard), wildcard)
    b = normalize(_echo(false), false)
    assert a == b
    assert ratio(a, b) == 1.0


def test_lowercase_percent_encoding_is_stripped_too() -> None:
    value = "a)(b"
    page = f"<a href='/x?q={quote(value, safe='').lower()}'>next</a>"
    assert normalize(page, value) == "<a href='/x?q='>next</a>"


def test_the_application_answer_is_kept() -> None:
    # Only our own value is removed: a different result set still differs.
    value = "shoes*"
    hits = normalize(_echo(value) + "<li>Trail shoe</li><li>Road shoe</li>", value)
    none = normalize(_echo(value), value)
    assert hits != none
