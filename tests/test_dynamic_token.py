"""Tokens an API mints for itself: fetch, carry, and refresh before they expire.

The failure this exists to prevent is silent. A scan configured with a hand-pasted
token starts authenticated, the token expires fifteen minutes in, and every request
after that is answered 401 — so the second half of the scan tests a logged-out API
and finds nothing. That is indistinguishable in the report from a clean result.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from scanner.executor import Executor
from scanner.http_engine import DynamicTokenAuthenticator, DynamicTokenConfig, GuardedHttpEngine
from scanner.http_engine.dynamic_token import extract_token
from scanner.scope import ScopeManager


def _cfg(**over: object) -> DynamicTokenConfig:
    base: dict = dict(
        token_url="https://id.example.com/auth",
        method="POST",
        body='{"user":"scanner","pass":"s3cret"}',
        extract_kind="json",
        extract_expr="data.access_token",
        apply_location="header",
        apply_name="Authorization",
        apply_prefix="Bearer ",
    )
    base.update(over)
    return DynamicTokenConfig(**base)  # type: ignore[arg-type]


# ------------------------------------------------------------- extraction

def test_every_extraction_shape_a_real_api_uses() -> None:
    assert extract_token(_cfg(), '{"data":{"access_token":"T1"}}', {}) == "T1"
    assert extract_token(_cfg(extract_expr="items.0.tok"), '{"items":[{"tok":"T2"}]}', {}) == "T2"
    assert extract_token(
        _cfg(extract_kind="header", extract_expr="X-Token"), "", {"x-token": "T3"}
    ) == "T3"
    assert extract_token(_cfg(extract_kind="body", extract_expr=""), "  T4\n", {}) == "T4"
    assert extract_token(
        _cfg(extract_kind="xpath", extract_expr="//token"), "<r><token>T5</token></r>", {}
    ) == "T5"


def test_a_token_that_is_not_where_we_were_told_yields_nothing() -> None:
    """Returning a stray value would install a non-token and make every later 401
    look like the application's fault."""
    assert extract_token(_cfg(extract_expr="nope.here"), '{"a":1}', {}) is None
    assert extract_token(_cfg(), "not json at all", {}) is None
    # A path landing on a container is not a token.
    assert extract_token(_cfg(extract_expr="data"), '{"data":{"access_token":"T"}}', {}) is None


def test_an_xxe_in_the_token_response_cannot_read_our_files() -> None:
    """The token service's response is off the network. Parsing it must not turn our
    own credential fetch into a file read against the scanner."""
    xxe = '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r><token>&x;</token></r>'
    assert extract_token(_cfg(extract_kind="xpath", extract_expr="//token"), xxe, {}) is None


# ------------------------------------------------------------- config guards

@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"token_url": " "}, "URL of the service"),
        ({"extract_kind": "telepathy"}, "unsupported token extraction"),
        ({"apply_location": "smoke-signal"}, "unsupported token location"),
        ({"apply_name": ""}, "header, parameter or cookie name"),
        ({"extract_expr": ""}, "where in the response"),
        ({"refresh_every_s": 5}, "between 60 and 86400"),
        ({"refresh_every_s": 999_999}, "between 60 and 86400"),
    ],
)
def test_misconfiguration_is_refused_with_a_usable_message(
    kwargs: dict, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        _cfg(**kwargs)


# ------------------------------------------------------------- the exchange

@respx.mock
async def test_token_is_fetched_and_sent_on_every_request(manager: ScopeManager) -> None:
    manager.authorize("id.example.com", authorized_by="tester@corp")
    manager.authorize("app.example.com", authorized_by="tester@corp")
    auth = respx.post(host="id.example.com", path="/auth").mock(
        return_value=httpx.Response(200, json={"data": {"access_token": "T1"}}))
    api = respx.get(host="app.example.com", path="/orders").mock(
        return_value=httpx.Response(200, text="[]"))

    async with GuardedHttpEngine(manager) as engine:
        result = await DynamicTokenAuthenticator(_cfg()).authenticate(engine)
        assert result.success, result.detail
        await engine.get("https://app.example.com/orders")

    assert auth.called
    assert api.calls.last.request.headers["authorization"] == "Bearer T1"
    # The token must not travel in the detail: it reaches the audit log and the scan.
    assert "T1" not in result.detail


@respx.mock
async def test_an_expiring_token_is_renewed_rather_than_ending_coverage(
    manager: ScopeManager,
) -> None:
    manager.authorize("id.example.com", authorized_by="tester@corp")
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.post(host="id.example.com", path="/auth").mock(side_effect=[
        httpx.Response(200, json={"data": {"access_token": "T1"}}),
        httpx.Response(200, json={"data": {"access_token": "T2"}}),
    ])
    api = respx.get(host="app.example.com", path="/orders").mock(
        return_value=httpx.Response(200, text="[]"))

    authenticator = DynamicTokenAuthenticator(_cfg(refresh_every_s=60))
    async with GuardedHttpEngine(manager) as engine:
        await authenticator.authenticate(engine)
        await engine.get("https://app.example.com/orders")
        assert api.calls.last.request.headers["authorization"] == "Bearer T1"

        # Not yet due; then past the horizon.
        assert authenticator.needs_refresh(now=0) is False
        import time as _time
        assert authenticator.needs_refresh(now=_time.monotonic() + 61) is True

        assert await authenticator.reauthenticate(engine) is True
        await engine.get("https://app.example.com/orders")
        assert api.calls.last.request.headers["authorization"] == "Bearer T2"


@respx.mock
async def test_a_query_token_does_not_overwrite_an_injected_payload(
    manager: ScopeManager,
) -> None:
    """An API key in the URL is set per request, not as an httpx client param —
    assigning that replaces the whole query string, so every query-injection probe
    would go out with its payload discarded while still appearing to run."""
    manager.authorize("id.example.com", authorized_by="tester@corp")
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.post(host="id.example.com", path="/auth").mock(
        return_value=httpx.Response(200, json={"data": {"access_token": "K1"}}))
    api = respx.get(host="app.example.com", path="/search").mock(
        return_value=httpx.Response(200, text="[]"))

    config = _cfg(apply_location="query", apply_name="api_key", apply_prefix="")
    async with GuardedHttpEngine(manager) as engine:
        assert (await DynamicTokenAuthenticator(config).authenticate(engine)).success
        await engine.get("https://app.example.com/search?q=' OR 1=1--")

    sent = str(api.calls.last.request.url)
    assert "api_key=K1" in sent
    assert "OR+1%3D1--" in sent or "OR%201%3D1--" in sent, f"payload lost: {sent}"


@respx.mock
async def test_a_cookie_token_is_scoped_to_the_target_host(manager: ScopeManager) -> None:
    """A domainless credential cookie is attached to every host the engine talks to."""
    manager.authorize("id.example.com", authorized_by="tester@corp")
    manager.authorize("app.example.com", authorized_by="tester@corp")
    manager.authorize("other.example.com", authorized_by="tester@corp")
    respx.post(host="id.example.com", path="/auth").mock(
        return_value=httpx.Response(200, json={"data": {"access_token": "C1"}}))
    target = respx.get(host="app.example.com", path="/a").mock(
        return_value=httpx.Response(200, text="ok"))
    other = respx.get(host="other.example.com", path="/a").mock(
        return_value=httpx.Response(200, text="ok"))

    config = _cfg(apply_location="cookie", apply_name="session", apply_prefix="",
                  cookie_domain="app.example.com")
    async with GuardedHttpEngine(manager) as engine:
        assert (await DynamicTokenAuthenticator(config).authenticate(engine)).success
        await engine.get("https://app.example.com/a")
        await engine.get("https://other.example.com/a")

    assert "session=C1" in target.calls.last.request.headers.get("cookie", "")
    assert "C1" not in other.calls.last.request.headers.get("cookie", "")


# ------------------------------------------------------------- failure modes

@respx.mock
async def test_an_unauthorized_token_service_is_refused_with_a_clear_message(
    manager: ScopeManager,
) -> None:
    """Configuring a token endpoint must not widen what the scanner may touch."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    async with GuardedHttpEngine(manager) as engine:
        result = await DynamicTokenAuthenticator(_cfg()).authenticate(engine)
    assert result.success is False
    assert "scope gate" in result.detail and "authorize it" in result.detail


@respx.mock
async def test_a_rejected_login_says_so_rather_than_scanning_unauthenticated(
    manager: ScopeManager,
) -> None:
    manager.authorize("id.example.com", authorized_by="tester@corp")
    respx.post(host="id.example.com", path="/auth").mock(
        return_value=httpx.Response(401, text='{"detail":"bad credentials"}'))
    async with GuardedHttpEngine(manager) as engine:
        result = await DynamicTokenAuthenticator(_cfg()).authenticate(engine)
    assert result.success is False and "returned 401" in result.detail


@respx.mock
async def test_a_token_in_an_unexpected_place_names_where_we_looked(
    manager: ScopeManager,
) -> None:
    """The single most likely misconfiguration: the right endpoint, the wrong path."""
    manager.authorize("id.example.com", authorized_by="tester@corp")
    respx.post(host="id.example.com", path="/auth").mock(
        return_value=httpx.Response(200, json={"token": "T1"}))
    async with GuardedHttpEngine(manager) as engine:
        result = await DynamicTokenAuthenticator(_cfg()).authenticate(engine)
    assert result.success is False
    assert "data.access_token" in result.detail


@respx.mock
async def test_the_token_is_renewed_before_it_expires_not_after(
    manager: ScopeManager,
) -> None:
    """The configured interval has to *do* something. Refreshing only on a 401 means
    one probe always sees a logged-out response first, and its check reads that as
    the application's answer — so the interval would be a setting that changed
    nothing."""
    from scanner.http_engine import SessionKeeper
    from scanner.transport import ProbeRequest

    manager.authorize("id.example.com", authorized_by="tester@corp")
    manager.authorize("app.example.com", authorized_by="tester@corp")
    auth = respx.post(host="id.example.com", path="/auth").mock(side_effect=[
        httpx.Response(200, json={"data": {"access_token": "T1"}}),
        httpx.Response(200, json={"data": {"access_token": "T2"}}),
    ])
    api = respx.get(host="app.example.com", path="/orders").mock(
        return_value=httpx.Response(200, text="[]"))

    authenticator = DynamicTokenAuthenticator(_cfg(refresh_every_s=60))
    async with GuardedHttpEngine(manager) as engine:
        await authenticator.authenticate(engine)
        keeper = SessionKeeper(Executor(engine), engine, authenticator)

        await keeper.send(ProbeRequest("GET", "https://app.example.com/orders"))
        assert api.calls.last.request.headers["authorization"] == "Bearer T1"
        assert auth.call_count == 1

        # Force the horizon past without waiting, then send again.
        authenticator._expires_at = 0.0  # noqa: SLF001 — simulating the clock
        await keeper.send(ProbeRequest("GET", "https://app.example.com/orders"))

    assert auth.call_count == 2, "the token should have been renewed before sending"
    assert api.calls.last.request.headers["authorization"] == "Bearer T2"
    # No 401 was ever returned, so nothing should look like a lost session.
    assert keeper.session_lost is False


@respx.mock
async def test_the_session_keeper_treats_it_like_oauth(manager: ScopeManager) -> None:
    """It satisfies the Reauthenticator protocol, so a mid-scan 401 is recovered by
    the existing keeper with no changes to it."""
    from scanner.http_engine import SessionKeeper
    from scanner.transport import ProbeRequest

    manager.authorize("id.example.com", authorized_by="tester@corp")
    manager.authorize("app.example.com", authorized_by="tester@corp")
    respx.post(host="id.example.com", path="/auth").mock(side_effect=[
        httpx.Response(200, json={"data": {"access_token": "T1"}}),
        httpx.Response(200, json={"data": {"access_token": "T2"}}),
    ])
    respx.get(host="app.example.com", path="/orders").mock(side_effect=[
        httpx.Response(401, text='{"detail":"expired"}'),
        httpx.Response(200, text='[{"id":1}]'),
    ])

    authenticator = DynamicTokenAuthenticator(_cfg())
    async with GuardedHttpEngine(manager) as engine:
        await authenticator.authenticate(engine)
        keeper = SessionKeeper(Executor(engine), engine, authenticator)
        result = await keeper.send(
            ProbeRequest("GET", "https://app.example.com/orders", marker="t")
        )
    assert result.ok and result.transaction is not None
    assert result.transaction.status_code == 200, "the 401 should have been retried"


# ------------------------------------------------- fixed credentials elsewhere

def test_basic_auth_is_computed_for_the_operator() -> None:
    """Making someone base64 a credential by hand and paste it into a "custom
    header" box turns a typo into a silently unauthenticated scan."""
    import base64

    import api.main as apimain
    from api.schemas import LoginIn

    headers = apimain._basic_auth_headers(
        LoginIn(mode="basic", username="alice", password="s3cret")
    )
    assert headers is not None
    scheme, _, encoded = headers["Authorization"].partition(" ")
    assert scheme == "Basic"
    assert base64.b64decode(encoded).decode() == "alice:s3cret"
    # Other modes must not produce one.
    assert apimain._basic_auth_headers(LoginIn(mode="form", username="a")) is None
    assert apimain._basic_auth_headers(None) is None


def test_a_basic_login_is_not_also_treated_as_a_form_login() -> None:
    """Basic has no login step; routing it to the form authenticator would make the
    scan POST credentials to a page that does not exist and fail."""
    import api.main as apimain
    from api.schemas import LoginIn

    assert apimain._login_from(LoginIn(mode="basic", username="a", password="b")) is None


@respx.mock
async def test_a_fixed_api_key_in_the_query_keeps_each_probes_own_query(
    manager: ScopeManager,
) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    route = respx.get(host="app.example.com", path="/search").mock(
        return_value=httpx.Response(200, text="[]"))
    async with GuardedHttpEngine(manager) as engine:
        engine.set_default_query_param("api_key", "K1")
        await engine.get("https://app.example.com/search?q=payload&page=2")
    sent = str(route.calls.last.request.url)
    assert "api_key=K1" in sent and "q=payload" in sent and "page=2" in sent


@respx.mock
async def test_a_probe_injecting_into_the_credential_parameter_still_tests_it(
    manager: ScopeManager,
) -> None:
    """Overwriting the probe's value would make that one parameter permanently
    untestable while the scan appeared to cover it."""
    manager.authorize("app.example.com", authorized_by="tester@corp")
    route = respx.get(host="app.example.com", path="/search").mock(
        return_value=httpx.Response(200, text="[]"))
    async with GuardedHttpEngine(manager) as engine:
        engine.set_default_query_param("api_key", "K1")
        await engine.get("https://app.example.com/search?api_key=' OR 1=1--")
    sent = str(route.calls.last.request.url)
    assert "K1" not in sent and "OR" in sent
