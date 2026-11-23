"""Phase-5 access-control checks: authorization-schema bypass (#72) and vertical
privilege escalation (#71)."""

from __future__ import annotations

import httpx
import respx

from detection.checks import AuthorizationBypassCheck, VerticalPrivEscCheck
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.scope import ScopeManager

ADMIN = "https://app.example.com/admin/users"
# A realistically-long admin page body (clears the check's minimum-body threshold).
_ADMIN_BODY = (
    "<html>Admin console: manage all users, roles, settings, logs, and the full "
    "system configuration from this privileged administrative panel.</html>"
)


def _authorized(manager: ScopeManager) -> ScopeManager:
    manager.authorize("app.example.com", authorized_by="t")
    return manager


# ------------------------------------------------------- #72 authorization bypass
@respx.mock
async def test_bypass_via_trailing_slash_flagged(manager: ScopeManager) -> None:
    _authorized(manager)

    def handler(request: httpx.Request) -> httpx.Response:
        # The exact path is forbidden; a trailing-slash variant is (wrongly) allowed.
        if request.url.path == "/admin":
            return httpx.Response(403, text="Forbidden")
        if request.url.path == "/admin/":
            return httpx.Response(200, text=_ADMIN_BODY)
        return httpx.Response(404, text="nope")

    respx.route(host="app.example.com").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as e:
        fs = await AuthorizationBypassCheck().run(
            [], ["https://app.example.com/admin"], Executor(e)
        )
    assert len(fs) == 1
    assert fs[0].check_id == "authorization-bypass"
    assert fs[0].evidence["technique"] == "trailing-slash"


@respx.mock
async def test_consistently_forbidden_not_flagged(manager: ScopeManager) -> None:
    _authorized(manager)
    # Every variant is forbidden — no bypass exists.
    respx.route(host="app.example.com").mock(return_value=httpx.Response(403, text="Forbidden"))
    async with GuardedHttpEngine(manager) as e:
        fs = await AuthorizationBypassCheck().run(
            [], ["https://app.example.com/admin"], Executor(e)
        )
    assert fs == []


@respx.mock
async def test_public_endpoint_not_probed_for_bypass(manager: ScopeManager) -> None:
    """A 200 endpoint isn't forbidden, so there's nothing to bypass — no finding."""
    _authorized(manager)
    respx.route(host="app.example.com").mock(return_value=httpx.Response(200, text="public page"))
    async with GuardedHttpEngine(manager) as e:
        fs = await AuthorizationBypassCheck().run([], ["https://app.example.com/home"], Executor(e))
    assert fs == []


# ---------------------------------------------------- #71 vertical privilege escal.
HOME = "https://app.example.com/home"


def _home(request: httpx.Request) -> httpx.Response:
    """The admin's navigation links the admin page; a user's does not."""
    admin = "role=admin" in request.headers.get("cookie", "")
    nav = '<a href="/admin/users">Users</a>' if admin else ""
    return httpx.Response(200, text=f"<html><nav>{nav}<a href='/home'>Home</a></nav></html>",
                          headers={"content-type": "text/html"})


@respx.mock
async def test_vertical_privesc_flagged(manager: ScopeManager) -> None:
    """The app offers the admin page to the primary only, and the secondary opens it
    anyway → escalation."""
    _authorized(manager)
    respx.get(HOME).mock(side_effect=_home)
    respx.get(ADMIN).mock(return_value=httpx.Response(200, text=_ADMIN_BODY))
    async with GuardedHttpEngine(manager) as primary, GuardedHttpEngine(manager) as secondary:
        primary.set_default_cookie("role", "admin", "app.example.com")
        check = VerticalPrivEscCheck(Executor(secondary))
        fs = await check.run([], [HOME, ADMIN], Executor(primary))
    assert len(fs) == 1
    assert fs[0].check_id == "vertical-privilege-escalation"


@respx.mock
async def test_a_peer_second_identity_is_not_an_escalation(manager: ScopeManager) -> None:
    """Two users of the same role see the same navigation, so a "privileged-looking"
    page both reach is just their page: Laravel Breeze's /dashboard, reached by Alice
    and Bob, was reported (precision suite, 2026-11-22)."""
    _authorized(manager)
    dashboard = "https://app.example.com/dashboard"
    respx.get(HOME).mock(return_value=httpx.Response(
        200, text="<html><nav><a href='/dashboard'>Dashboard</a></nav></html>",
        headers={"content-type": "text/html"}))
    respx.get(dashboard).mock(return_value=httpx.Response(200, text=_ADMIN_BODY))
    async with GuardedHttpEngine(manager) as primary, GuardedHttpEngine(manager) as secondary:
        fs = await VerticalPrivEscCheck(Executor(secondary)).run(
            [], [HOME, dashboard], Executor(primary))
    assert fs == []


@respx.mock
async def test_vertical_privesc_secondary_denied_not_flagged(manager: ScopeManager) -> None:
    """The low-priv secondary is correctly denied (403) → no escalation."""
    _authorized(manager)

    def handler(request: httpx.Request) -> httpx.Response:
        # Primary carries a marker header; secondary does not (distinguish them).
        if request.headers.get("x-role") == "admin":
            return httpx.Response(200, text=_ADMIN_BODY)
        return httpx.Response(403, text="Forbidden")

    respx.get(ADMIN).mock(side_effect=handler)
    async with GuardedHttpEngine(manager, headers={"x-role": "admin"}) as primary, \
            GuardedHttpEngine(manager) as secondary:
        check = VerticalPrivEscCheck(Executor(secondary))
        fs = await check.run([], [ADMIN], Executor(primary))
    assert fs == []


@respx.mock
async def test_non_privileged_path_not_probed(manager: ScopeManager) -> None:
    """A non-admin path is skipped even if both identities see it (it's public)."""
    _authorized(manager)
    respx.get("https://app.example.com/home").mock(
        return_value=httpx.Response(200, text="<html>public homepage content here</html>")
    )
    async with GuardedHttpEngine(manager) as primary, GuardedHttpEngine(manager) as secondary:
        check = VerticalPrivEscCheck(Executor(secondary))
        fs = await check.run([], ["https://app.example.com/home"], Executor(primary))
    assert fs == []


async def test_no_secondary_identity_is_a_noop() -> None:
    check = VerticalPrivEscCheck(None)
    assert await check.run([], [ADMIN], None) == []  # type: ignore[arg-type]
