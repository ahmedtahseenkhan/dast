"""Transport: how each input location becomes a wire request.

Focus on the two locations that were previously mis-handled or absent:
  * COOKIE — must ride in a ``Cookie`` header merged over the session jar, never as
    a bogus ``<name>: <payload>`` header;
  * HEADER — must ride in a single request header.
"""

from __future__ import annotations

import httpx
import respx

from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager
from scanner.transport import mutate


def _inp(
    location: InputLocation, name: str, url: str = "https://app.example.com/"
) -> InjectableInput:
    return InjectableInput(url=url, method="GET", location=location, name=name, example_value="x")


# --------------------------------------------------------------- mutate() shape


def test_cookie_input_rides_in_cookies_not_a_header() -> None:
    probe = mutate(_inp(InputLocation.COOKIE, "sid"), "PAYLOAD")
    assert probe.cookies == {"sid": "PAYLOAD"}
    # The old fall-through put the value in a header named after the cookie — a bug.
    assert "sid" not in probe.headers
    assert probe.headers == {}


def test_header_input_rides_in_a_single_header() -> None:
    probe = mutate(_inp(InputLocation.HEADER, "User-Agent"), "PAYLOAD")
    assert probe.headers == {"User-Agent": "PAYLOAD"}
    assert probe.cookies == {}


def test_path_input_still_substitutes_into_the_url() -> None:
    inp = InjectableInput(
        url="https://app.example.com/item/{id}", method="GET",
        location=InputLocation.PATH, name="id", example_value="42",
    )
    probe = mutate(inp, "9 9")
    assert probe.url == "https://app.example.com/item/9%209"


# ------------------------------------------------------ COOKIE injection on wire


@respx.mock
async def test_cookie_probe_merges_over_the_session_jar(manager: ScopeManager) -> None:
    """An authenticated scan keeps its session: the injected cookie is added, the
    session cookie already in the jar is preserved, and no stray ``sid`` header
    leaks."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["cookie"] = request.headers.get("cookie")
        seen["sid_header"] = request.headers.get("sid")
        return httpx.Response(200, text="ok")

    respx.route(host="app.example.com").mock(side_effect=handler)

    async with GuardedHttpEngine(manager) as engine:
        # Model an authenticated session: the jar already holds a session cookie.
        engine.cookies.set("session", "KEEP", domain="app.example.com", path="/")
        probe = mutate(_inp(InputLocation.COOKIE, "sid"), "PAYLOAD")
        result = await Executor(engine).send(probe)

    assert result.ok
    cookie = seen["cookie"]
    assert cookie is not None
    # Both cookies present: the injected one AND the preserved session.
    assert "sid=PAYLOAD" in cookie
    assert "session=KEEP" in cookie
    # No bogus per-cookie header.
    assert seen["sid_header"] is None
