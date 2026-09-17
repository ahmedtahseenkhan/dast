"""Public Suffix List resolution (pure, offline — reads the vendored list)."""

from __future__ import annotations

import pytest

from recon.psl import organisation_label, public_suffix, registrable_domain


@pytest.mark.parametrize(
    ("host", "suffix", "apex"),
    [
        ("easypaisa.com.pk", "com.pk", "easypaisa.com.pk"),
        ("www.easypaisa.com.pk", "com.pk", "easypaisa.com.pk"),
        ("api.staging.example.com", "com", "example.com"),
        ("example.com", "com", "example.com"),
        ("foo.co.uk", "co.uk", "foo.co.uk"),
        ("foo.github.io", "github.io", "foo.github.io"),  # private section counts
        ("x.bar.ck", "bar.ck", "x.bar.ck"),  # wildcard rule *.ck
        ("www.ck", "ck", "www.ck"),  # exception rule !www.ck
        ("www.city.kawasaki.jp", "kawasaki.jp", "city.kawasaki.jp"),  # !city.kawasaki.jp
        ("example.unknowntld", "unknowntld", "example.unknowntld"),  # implicit * rule
        ("EXAMPLE.COM.", "com", "example.com"),  # case + trailing dot
    ],
)
def test_registrable_domain(host: str, suffix: str, apex: str) -> None:
    assert public_suffix(host) == suffix
    assert registrable_domain(host) == apex


@pytest.mark.parametrize("host", ["com.pk", "pk", "localhost", "", "1.2.3.4", "[::1]", "::1"])
def test_no_registrable_domain(host: str) -> None:
    assert registrable_domain(host) == ""
    assert organisation_label(host) == ""


def test_organisation_label() -> None:
    assert organisation_label("www.easypaisa.com.pk") == "easypaisa"
    assert organisation_label("www.dawn.com") == "dawn"
