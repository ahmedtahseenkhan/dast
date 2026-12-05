"""Signing in before and during a scan: one-time codes, and the pre-scan check.

A test account with MFA on is scanned with its authenticator secret: each sign-in
submits the code current at that moment. The pre-scan check signs in exactly as the
scan would and says whether a signed-in page can be told from a signed-out one, which
the scan needs to notice that its session ended.
"""

from __future__ import annotations

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from scanner.http_engine import FormLoginAuthenticator, FormLoginConfig, GuardedHttpEngine
from scanner.http_engine.otp import normalize_secret, totp, valid_secret
from scanner.scope import AuditLog, ScopeConfig, ScopeManager, ScopeRule

HOST = "https://app.example.com"
SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238's "12345678901234567890"


# ---------------------------------------------------------------- the codes
def _b32(seed: str) -> str:
    import base64

    return base64.b32encode(seed.encode()).decode().rstrip("=")


@pytest.mark.parametrize(("at", "algorithm", "secret", "code"), [
    (59, "SHA1", SECRET, "94287082"),
    (1111111109, "SHA1", SECRET, "07081804"),
    (59, "SHA256", _b32("12345678901234567890123456789012"), "46119246"),
    (59, "SHA512", _b32("1234567890123456789012345678901234567890123456789012345678901234"),
     "90693936"),
])
def test_codes_match_the_rfc_6238_vectors(at, algorithm, secret, code) -> None:  # type: ignore[no-untyped-def]
    assert totp(secret, at=at, digits=8, algorithm=algorithm) == code


def test_a_secret_is_read_however_it_is_pasted() -> None:
    assert normalize_secret("gezd gnbv-gy3t") == "GEZDGNBVGY3T"
    link = f"otpauth://totp/App:alice?secret={SECRET}&issuer=App"
    assert normalize_secret(link) == SECRET
    assert valid_secret(link) and not valid_secret("not base32!") and not valid_secret("")


# ----------------------------------------------- a login that asks for a code
def _mfa_app() -> dict:
    seen: dict = {"codes": []}

    def login_page(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=(
            '<form method="post" action="/login"><input name="username">'
            '<input type="password" name="password"><button>Sign in</button></form>'))

    def login_post(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "/2fa", "set-cookie": "pending=1; Path=/"})

    def code_page(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=(
            '<form method="post" action="/2fa/verify"><input type="hidden" name="t" value="x">'
            '<label>Enter the 6-digit code<input name="code" inputmode="numeric"></label>'
            '<button>Verify</button></form>'))

    def verify(request: httpx.Request) -> httpx.Response:
        sent = dict(httpx.QueryParams(request.content.decode()))
        seen["codes"].append(sent)
        if sent.get("code") == totp(SECRET) and sent.get("t") == "x":
            return httpx.Response(302, headers={"location": "/dashboard",
                                                "set-cookie": "session=ok; Path=/"})
        return httpx.Response(302, headers={"location": "/2fa"})

    respx.get(f"{HOST}/login").mock(side_effect=login_page)
    respx.post(f"{HOST}/login").mock(side_effect=login_post)
    respx.get(f"{HOST}/2fa").mock(side_effect=code_page)
    respx.post(f"{HOST}/2fa/verify").mock(side_effect=verify)
    respx.get(f"{HOST}/dashboard").mock(side_effect=lambda r: httpx.Response(
        200, text="<html>Welcome back, alice</html>") if "session=ok" in r.headers.get(
            "cookie", "") else httpx.Response(302, headers={"location": "/login"}))
    return seen


async def _sign_in(**extra) -> object:  # type: ignore[no-untyped-def]
    scope = ScopeManager(ScopeConfig(rules=(ScopeRule(host="app.example.com"),)), audit=AuditLog())
    scope.authorize("app.example.com", authorized_by="t")
    async with GuardedHttpEngine(scope) as engine:
        return await FormLoginAuthenticator(FormLoginConfig(
            login_url=f"{HOST}/login", username_field="username", password_field="password",
            username="alice", password="pw", verify_url=f"{HOST}/dashboard",
            success_contains="Welcome back", **extra,
        )).authenticate(engine)


@respx.mock
async def test_a_login_that_asks_for_a_code_gets_the_current_one() -> None:
    seen = _mfa_app()
    result = await _sign_in(totp_secret=SECRET)
    assert result.success, result.detail
    assert seen["codes"] and seen["codes"][0]["code"] == totp(SECRET)


@respx.mock
async def test_without_the_secret_the_code_page_is_a_failed_login() -> None:
    _mfa_app()
    assert not (await _sign_in()).success


@respx.mock
async def test_a_code_page_that_cannot_be_found_is_said_plainly() -> None:
    _mfa_app()
    result = await _sign_in(totp_secret=SECRET, totp_field="otp")
    assert not result.success and "no form asking for a code" in result.detail


# ------------------------------------------------------- the pre-scan check
@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


def _check(client: TestClient, **login) -> dict:  # type: ignore[no-untyped-def]
    resp = client.post("/sign-in-check", json={
        "target_url": f"{HOST}/", "authorized_by": "t", "confirm": True,
        "login": {"login_url": f"{HOST}/login", "username": "alice", "password": "pw",
                  "verify_url": f"{HOST}/dashboard", **login}})
    assert resp.status_code == 200, resp.text
    return resp.json()


@respx.mock
def test_the_check_signs_in_and_compares_the_views(client: TestClient) -> None:
    _mfa_app()
    out = _check(client, totp_secret=SECRET, success_contains="Welcome back")
    assert out["signed_in"] is True and out["distinguishable"] is True
    assert out["signed_in_view"]["status"] == 200
    assert "notice if the session ends" in out["verdict"]
    assert any("login page" in s for s in out["sign_out_signals"])
    assert apimain.state.repo.list_scans() == []  # no scan was created


@respx.mock
def test_the_check_says_when_the_login_fails(client: TestClient) -> None:
    _mfa_app()
    out = _check(client)  # no code: stuck on the code page
    assert out["signed_in"] is False and out["verdict"].startswith("Sign-in failed")


@respx.mock
def test_the_check_says_when_signed_in_and_out_look_the_same(client: TestClient) -> None:
    respx.get(f"{HOST}/login").mock(return_value=httpx.Response(200, text=(
        '<form method="post" action="/login"><input name="username">'
        '<input type="password" name="password"></form>')))
    respx.post(f"{HOST}/login").mock(return_value=httpx.Response(
        302, headers={"location": "/dashboard", "set-cookie": "session=ok; Path=/"}))
    respx.get(f"{HOST}/dashboard").mock(return_value=httpx.Response(
        200, text="<html><h1>Public news</h1><p>Same for everyone.</p></html>"))
    out = _check(client)
    assert out["signed_in"] is True and out["distinguishable"] is False
    assert "looks the same signed out" in out["verdict"]


@respx.mock
def test_a_check_page_that_is_missing_is_named_not_called_alike(client: TestClient) -> None:
    """A check page that answers 404 when signed in shows nothing either way. Reported as
    "looks the same signed out", the operator went looking for the wrong problem."""
    respx.get(f"{HOST}/login").mock(return_value=httpx.Response(200, text=(
        '<form method="post" action="/login"><input name="username">'
        '<input type="password" name="password"></form>')))
    respx.post(f"{HOST}/login").mock(return_value=httpx.Response(
        302, headers={"location": "/home", "set-cookie": "session=ok; Path=/"}))
    # No verify page: the check page is the target, which a signed-in visitor gets 404 on.
    respx.get(f"{HOST}/").mock(side_effect=lambda r: httpx.Response(
        404, text="not found") if "session=ok" in r.headers.get("cookie", "") else
        httpx.Response(307, headers={"location": "/login"}))
    resp = client.post("/sign-in-check", json={
        "target_url": f"{HOST}/", "authorized_by": "t", "confirm": True,
        "login": {"login_url": f"{HOST}/login", "username": "alice", "password": "pw"}})
    out = resp.json()
    assert out["signed_in"] is True and out["distinguishable"] is False, out
    assert "answers 404 to a signed-in visitor" in out["verdict"]


@respx.mock
def test_a_check_page_that_redirects_both_ways_is_told_apart_by_where(
    client: TestClient,
) -> None:
    respx.get(f"{HOST}/login").mock(return_value=httpx.Response(200, text=(
        '<form method="post" action="/login"><input name="username">'
        '<input type="password" name="password"></form>')))
    respx.post(f"{HOST}/login").mock(return_value=httpx.Response(
        302, headers={"location": "/home", "set-cookie": "session=ok; Path=/"}))
    respx.get(f"{HOST}/dashboard").mock(side_effect=lambda r: httpx.Response(
        307, headers={"location": "/clients"}) if "session=ok" in r.headers.get("cookie", "")
        else httpx.Response(307, headers={"location": "/login?next=%2Fdashboard"}))
    out = _check(client)
    assert out["distinguishable"] is True
    assert out["signed_in_view"]["redirect"] == "/clients"


def test_a_bad_secret_is_refused(client: TestClient) -> None:
    resp = client.post("/sign-in-check", json={
        "target_url": f"{HOST}/", "authorized_by": "t", "confirm": True,
        "login": {"login_url": f"{HOST}/login", "username": "a", "password": "p",
                  "totp_secret": "not base32!"}})
    assert resp.status_code == 422 and "totp_secret" in resp.json()["detail"]


# ------------------------------------------- the operator's sign-out signals
def _keeper(**login):  # type: ignore[no-untyped-def]
    from scanner.http_engine.session import FormLoginReauthenticator, SessionKeeper

    cfg = FormLoginConfig(login_url=f"{HOST}/login", username_field="u", password_field="p",
                          username="a", password="b", **login)
    return SessionKeeper(inner=None, engine=None,  # type: ignore[arg-type]
                         reauthenticator=FormLoginReauthenticator(cfg))


def _answer(status: int, body: str = "", location: str = ""):  # type: ignore[no-untyped-def]
    from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

    probe = ProbeRequest("GET", f"{HOST}/account")
    headers = {"location": location} if location else {}
    return probe, ProbeResult(probe, HttpTransaction("GET", probe.url, status, headers, body, 5.0))


def test_the_operators_signals_catch_what_the_scanner_cannot() -> None:
    page = "<html><p>Your session has expired. Please sign in to continue.</p></html>"
    plain = _keeper()
    assert not plain._looks_logged_out(*_answer(200, page))  # a 200 the scanner can't read
    told = _keeper(signed_out_contains="session has expired")
    assert told._looks_logged_out(*_answer(200, page))
    assert not told._looks_logged_out(*_answer(200, "<html>Welcome back</html>"))
    regex = _keeper(signed_out_contains="/please\\s+sign\\s*in/")
    assert regex._looks_logged_out(*_answer(200, page))
    sso = _keeper(signed_out_redirect="idp.example.com/authorize")
    assert sso._looks_logged_out(*_answer(302, location="https://idp.example.com/authorize?x=1"))
    assert not sso._looks_logged_out(*_answer(302, location=f"{HOST}/next"))


@respx.mock
def test_the_check_warns_when_the_signal_matches_the_signed_in_page(client: TestClient) -> None:
    _mfa_app()
    out = _check(client, totp_secret=SECRET, success_contains="Welcome back",
                 signed_out_contains="Welcome")
    assert any("make it more specific" in s for s in out["sign_out_signals"])
