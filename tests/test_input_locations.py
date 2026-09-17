"""Which active checks accept which injectable-input locations.

The crawler discovers PATH, HEADER, COOKIE and JSON_POINTER inputs in addition to
QUERY/BODY. This pins down, per check, exactly which of those it opts into — so a
future narrowing or widening is a deliberate, visible change and not an accident.
"""

from __future__ import annotations

import pytest

from detection.checks import (
    CommandInjectionCheck,
    CrlfInjectionCheck,
    JsCodeInjectionCheck,
    LdapInjectionCheck,
    NoSqlInjectionCheck,
    OobCommandInjectionCheck,
    OobSqlInjectionCheck,
    OpenRedirectCheck,
    PathTraversalCheck,
    PhpCodeInjectionCheck,
    ReflectedXssCheck,
    RemoteFileInclusionCheck,
    SqlInjectionCheck,
    SsrfCheck,
    SstiCheck,
    XPathInjectionCheck,
)
from scanner.inputs import InjectableInput, InputLocation

L = InputLocation


class _StubOast:
    """Enough of the Oast surface to construct the OOB checks; never called here."""

    def new_probe(self):  # type: ignore[no-untyped-def]
        return ("token", "http://oast.example/probe")

    async def poll(self, _token):  # type: ignore[no-untyped-def]
        return []


def _inp(location: InputLocation, name: str = "p") -> InjectableInput:
    return InjectableInput(
        url="https://app.example.com/x", method="GET", location=location,
        name=name, example_value="1",
    )


# Each check paired with the set of locations it must accept for a generic param
# name. HEADER acceptance that depends on the header *name* is asserted separately.
_GENERIC_NAME_MATRIX = [
    # SQLi (in-band + blind): everything, including generic headers/cookies.
    (SqlInjectionCheck(), {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER, L.COOKIE, L.HEADER}),
    (OobSqlInjectionCheck(_StubOast()),
     {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER, L.COOKIE, L.HEADER}),
    # SSTI: everything.
    (SstiCheck(), {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER, L.COOKIE, L.HEADER}),
    # OOB command injection: everything (blind, callback-proven).
    (OobCommandInjectionCheck(_StubOast()),
     {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER, L.COOKIE, L.HEADER}),
    # In-band command / code injection: cookie yes, header no.
    (CommandInjectionCheck(), {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER, L.COOKIE}),
    (PhpCodeInjectionCheck(), {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER, L.COOKIE}),
    (JsCodeInjectionCheck(), {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER, L.COOKIE}),
    # Value-oracle injections that gained path/JSON only.
    (NoSqlInjectionCheck(), {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER}),
    (XPathInjectionCheck(), {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER}),
    (LdapInjectionCheck(), {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER}),
    (CrlfInjectionCheck(), {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER}),
    (PathTraversalCheck(), {L.QUERY, L.BODY, L.PATH, L.JSON_POINTER}),
]


@pytest.mark.parametrize("check, accepted", _GENERIC_NAME_MATRIX)
def test_generic_name_location_matrix(check, accepted) -> None:  # type: ignore[no-untyped-def]
    for location in InputLocation:
        expected = location in accepted
        assert check.applies_to(_inp(location, name="p")) is expected, (
            f"{type(check).__name__} location={location}"
        )


def test_reflected_xss_headers_gated_by_name() -> None:
    check = ReflectedXssCheck()
    # Value-bearing locations always accepted.
    for loc in (L.QUERY, L.BODY, L.PATH, L.JSON_POINTER, L.COOKIE):
        assert check.applies_to(_inp(loc))
    # Headers: only the reflected-into-page ones.
    assert check.applies_to(_inp(L.HEADER, "Referer"))
    assert check.applies_to(_inp(L.HEADER, "User-Agent"))
    assert not check.applies_to(_inp(L.HEADER, "X-Forwarded-For"))
    assert not check.applies_to(_inp(L.HEADER, "X-Forwarded-Host"))


@pytest.mark.parametrize("check", [SsrfCheck(_StubOast()), OpenRedirectCheck(),
                                   RemoteFileInclusionCheck(_StubOast())])
def test_host_style_checks_accept_only_x_forwarded_host_header(check) -> None:  # type: ignore[no-untyped-def]
    for loc in (L.QUERY, L.BODY, L.PATH, L.JSON_POINTER):
        assert check.applies_to(_inp(loc))
    assert check.applies_to(_inp(L.HEADER, "X-Forwarded-Host"))
    # Other headers, and cookies, are not host-controllable here.
    assert not check.applies_to(_inp(L.HEADER, "User-Agent"))
    assert not check.applies_to(_inp(L.COOKIE, "sid"))
