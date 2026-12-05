"""Personas: several other accounts for the access-control checks.

The scan signs in as its main account; each persona is another account, ``lower``
(less privilege) or ``peer`` (another user at the same level). IDOR asks every one of
them for the main account's objects and names each that could read one; privilege
escalation asks only the lower ones for pages the app offers the main account alone.
The older single second account is the persona "second identity" and its findings
read exactly as before. An account that cannot sign in is reported, never silently
dropped.
"""

from __future__ import annotations

from contextlib import AsyncExitStack

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection.checks import IdorCheck, VerticalPrivEscCheck
from detection.identities import LOWER, PEER, Identity
from scanner.executor import Executor
from scanner.http_engine import FormLoginConfig, GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.personas import Persona
from scanner.scope import ScopeConfig, ScopeManager, ScopeRule
from scanner.transport import HttpTransaction, ProbeResult

ID_INPUT = InjectableInput(url="https://app/account", method="GET",
                           location=InputLocation.QUERY, name="id", example_value="5")
_DB = {"5": "alice private balance 1000 ssn 111 " * 4, "6": "bob private balance 22 ssn 999 " * 4}


def _tx(text: str, status: int = 200) -> HttpTransaction:
    return HttpTransaction("GET", "https://app/account", status, {}, text, 1.0)


class _ObjectApp:
    """Serves objects by id, to anyone or only to their owner."""

    def __init__(self, owner: str | None = None) -> None:
        self._owner = owner

    async def send(self, probe) -> ProbeResult:  # type: ignore[no-untyped-def]
        value = next(iter((probe.params or {}).values()), "")
        if self._owner is not None and value != self._owner:
            return ProbeResult(probe, _tx("403 forbidden", 403))
        if value in _DB:
            return ProbeResult(probe, _tx(_DB[value]))
        return ProbeResult(probe, _tx("not found", 404))


# ------------------------------------------------------------------- IDOR
async def test_every_identity_is_asked_and_the_finding_names_who_read() -> None:
    check = IdorCheck(identities=[
        Identity("member", LOWER, _ObjectApp()),            # reads the object: broken
        Identity("guest", PEER, _ObjectApp(owner="6")),      # refused: fine
        Identity("auditor", PEER, _ObjectApp()),            # reads it too
    ])
    findings = await check.run([ID_INPUT], [], _ObjectApp())
    assert len(findings) == 1
    f = findings[0]
    assert f.title == "IDOR / BOLA — member and auditor read another user's object"
    assert [i["label"] for i in f.evidence["identities"]] == ["member", "auditor"]
    assert f.evidence["identities_tested"] == 3


async def test_no_finding_when_every_identity_is_refused() -> None:
    check = IdorCheck(identities=[Identity("member", LOWER, _ObjectApp(owner="6")),
                                  Identity("guest", PEER, _ObjectApp(owner="7"))])
    assert await check.run([ID_INPUT], [], _ObjectApp()) == []


async def test_the_older_second_identity_reads_as_before() -> None:
    findings = await IdorCheck(_ObjectApp()).run([ID_INPUT], [], _ObjectApp())
    assert findings[0].title == "IDOR / BOLA — second identity read another user's object"


# ---------------------------------------------------- privilege escalation
HOME = "https://app.example.com/home"
ADMIN = "https://app.example.com/admin/users"
_ADMIN_BODY = ("<html>Admin console: manage all users, roles, settings, logs, and the full "
               "system configuration from this privileged administrative panel.</html>")


def _home(request: httpx.Request) -> httpx.Response:
    admin = "role=admin" in request.headers.get("cookie", "")
    nav = '<a href="/admin/users">Users</a>' if admin else ""
    return httpx.Response(200, text=f"<html><nav>{nav}<a href='/home'>Home</a></nav></html>",
                          headers={"content-type": "text/html"})


@respx.mock
async def test_only_lower_identities_are_tested_for_privileged_pages(
    manager: ScopeManager,
) -> None:
    manager.authorize("app.example.com", authorized_by="t")
    respx.get(HOME).mock(side_effect=_home)
    respx.get(ADMIN).mock(return_value=httpx.Response(200, text=_ADMIN_BODY))
    async with GuardedHttpEngine(manager) as primary, GuardedHttpEngine(manager) as peer, \
            GuardedHttpEngine(manager) as member:
        primary.set_default_cookie("role", "admin", "app.example.com")
        both = [Identity("colleague", PEER, Executor(peer)),
                Identity("member", LOWER, Executor(member))]
        fs = await VerticalPrivEscCheck(identities=both).run([], [HOME, ADMIN], Executor(primary))
        assert len(fs) == 1
        assert fs[0].title == "Vertical privilege escalation — member reached a privileged endpoint"
        assert [i["label"] for i in fs[0].evidence["identities"]] == ["member"]
        # A peer alone is never asked: two users at one level share their pages.
        assert await VerticalPrivEscCheck(identities=both[:1]).run(
            [], [HOME, ADMIN], Executor(primary)) == []
        legacy = await VerticalPrivEscCheck(Executor(member)).run(
            [], [HOME, ADMIN], Executor(primary))
    assert legacy[0].title == ("Vertical privilege escalation — low-privilege identity "
                               "reached a privileged endpoint")


# --------------------------------------------------------------------- API
@pytest.fixture
def client(monkeypatch) -> TestClient:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)

    async def no_dispatch(record, login=None):  # type: ignore[no-untyped-def]
        return None

    monkeypatch.setattr(apimain, "_dispatch", no_dispatch)
    return TestClient(apimain.app)


_MEMBER = {"label": "member", "level": "lower",
           "login": {"login_url": "https://app.example.com/login", "username": "mia",
                     "password": "m3mber!", "username_field": "username",
                     "password_field": "password"}}
_GUEST = {"label": "guest", "level": "peer", "auth_headers": {"Authorization": "Bearer g-t0k"}}


def _quick(client: TestClient, **extra):  # type: ignore[no-untyped-def]
    return client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        **extra})


def test_personas_are_stored_with_the_scan_and_never_returned(client: TestClient) -> None:
    resp = _quick(client, personas=[_MEMBER, _GUEST])
    assert resp.status_code == 201, resp.text
    assert "m3mber" not in resp.text and "g-t0k" not in resp.text
    record = apimain.state.load_scan_for_run(resp.json()["id"])
    assert [(p.label, p.level) for p in record.personas] == [("member", "lower"),
                                                              ("guest", "peer")]
    assert record.personas[0].login.password == "m3mber!"
    assert record.personas[1].headers == {"Authorization": "Bearer g-t0k"}


def test_persona_rules(client: TestClient) -> None:
    assert _quick(client, personas=[_MEMBER, {**_GUEST, "label": "Member"}]).status_code == 422
    six = [{**_GUEST, "label": f"p{i}"} for i in range(6)]
    assert _quick(client, personas=six).status_code == 422
    both = {**_MEMBER, "auth_headers": {"X": "1"}}
    assert _quick(client, personas=[both]).status_code == 422
    neither = {"label": "x", "level": "peer"}
    assert _quick(client, personas=[neither]).status_code == 422
    elsewhere = {**_MEMBER, "login": {**_MEMBER["login"],
                                      "login_url": "https://other.test/login"}}
    assert _quick(client, personas=[elsewhere]).status_code in (403, 422)


def test_a_saved_target_keeps_its_personas_until_cleared(client: TestClient) -> None:
    target = client.post("/targets", json={
        "name": "app", "seed_url": "https://app.example.com/", "authorized_by": "t",
        "confirm": True, "personas": [_MEMBER]})
    assert target.status_code == 201, target.text
    assert "personas" in target.json()["auth_kinds"]
    scan = client.post(f"/targets/{target.json()['id']}/scan")
    assert apimain.state.load_scan_for_run(scan.json()["id"]).personas[0].label == "member"
    client.patch(f"/targets/{target.json()['id']}", json={"personas": None})
    again = client.post(f"/targets/{target.json()['id']}/scan")
    assert apimain.state.load_scan_for_run(again.json()["id"]).personas is None


# ------------------------------------------------------------------ runner
@respx.mock(assert_all_called=False)
async def test_an_account_that_cannot_sign_in_is_reported(respx_mock) -> None:  # type: ignore[no-untyped-def]
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(rules=(ScopeRule(
        host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="t")
    respx_mock.get("https://app.example.com/login").mock(return_value=httpx.Response(
        200, text="<form method=post><input name=username><input type=password "
                  "name=password></form>", headers={"content-type": "text/html"}))
    respx_mock.post("https://app.example.com/login").mock(
        return_value=httpx.Response(401, text="Invalid username or password"))
    record = state.create_scan("https://app.example.com/", personas=[
        Persona("member", LOWER, login=FormLoginConfig(
            login_url="https://app.example.com/login", username_field="username",
            password_field="password", username="mia", password="wrong")),
        Persona("guest", PEER, headers={"Authorization": "Bearer g"}),
    ])
    async with AsyncExitStack() as stack:
        identities = await state._identities(record, stack)  # noqa: SLF001
    assert [i.label for i in identities] == ["guest"]
    outcomes = {o["label"]: o for o in record.identity_outcomes}
    assert outcomes["guest"]["signed_in"] and not outcomes["member"]["signed_in"]
    warning = next(w for w in state.coverage_warnings(record) if "could not sign in" in w)
    assert "member" in warning and "ran without it" in warning


# ------------------------------------------------------------- since last scan
def test_a_finding_is_not_called_fixed_when_its_accounts_did_not_sign_in() -> None:
    from detection import Finding, Severity
    from reports.comparability import Retest

    def finding(check_id: str, labels: list[str] | None = None) -> Finding:
        evidence = {"identities": [{"label": x, "level": "peer"} for x in labels]} if labels else {}
        return Finding(check_id=check_id, title="t", severity=Severity.HIGH, confidence=0.7,
                       cwe="CWE-639", target_url="https://app.example.com/orders/1",
                       param="id", location="path", evidence=evidence)

    def current(*identities: tuple[str, str, bool]) -> Retest:
        return Retest.of({"result": {"identities": [
            {"label": label, "level": level, "signed_in": ok} for label, level, ok in identities]}},
            [], [])

    idor = finding("idor-bola", ["member"])
    assert not current().reached(idor)                                   # no account at all
    assert not current(("member", "peer", False)).reached(idor)          # it failed to sign in
    assert not current(("guest", "peer", True)).reached(idor)            # a different account
    assert current(("member", "peer", True)).reached(idor)
    legacy = finding("idor-bola")                                        # before personas
    assert current(("second identity", "lower", True)).reached(legacy)
    privesc = finding("vertical-privilege-escalation")
    assert not current(("guest", "peer", True)).reached(privesc)         # no lower account
    assert current(("member", "lower", True)).reached(privesc)
    # A scan from before accounts were recorded is judged as it always was.
    assert Retest.of({"result": {}}, [], []).reached(idor)
    # Other checks are untouched by the accounts.
    assert current().reached(finding("reflected-xss"))


# ------------------------------------------------------------- command line
def test_command_line_personas() -> None:
    from types import SimpleNamespace

    from cli.main import _personas_from_opts
    from cli.remote import _personas_payload
    from scanner.personas import parse_option

    assert parse_option("member:lower:mia:pa:ss", token=False) == (
        "member", "lower", "mia", "pa:ss")
    assert parse_option("guest:peer:eyJ.x.y", token=True) == ("guest", "peer", "", "eyJ.x.y")
    for bad in ("member:admin:mia:pw", "member:lower:mia", ":lower:mia:pw"):
        with pytest.raises(ValueError):
            parse_option(bad, token=False)

    main_login = FormLoginConfig(login_url="https://app.example.com/login",
                                 username_field="username", password_field="password",
                                 username="admin", password="a")
    opts = SimpleNamespace(persona=["member:lower:mia:pa:ss"], persona_token=["guest:peer:tok"])
    local = _personas_from_opts(opts, main_login)
    assert local[0].login.username == "mia" and local[0].login.password == "pa:ss"
    assert local[0].login.login_url == main_login.login_url
    assert local[1].headers == {"Authorization": "Bearer tok"}
    with pytest.raises(ValueError):
        _personas_from_opts(SimpleNamespace(persona=["a:peer:u:p"], persona_token=[]), None)
    with pytest.raises(ValueError):
        _personas_from_opts(SimpleNamespace(persona=["a:peer:u:p", "A:lower:v:q"],
                                            persona_token=[]), main_login)
    remote = _personas_payload(opts, {"login_url": "https://app.example.com/login",
                                      "username": "admin", "password": "a"})
    assert remote[0]["login"]["username"] == "mia" and remote[0]["level"] == "lower"
    assert remote[1]["auth_headers"] == {"Authorization": "Bearer tok"}


@respx.mock(assert_all_called=False)
async def test_the_sign_in_check_signs_the_other_accounts_in(respx_mock) -> None:  # type: ignore[no-untyped-def]
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(rules=(ScopeRule(
        host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="t")
    respx_mock.get("https://app.example.com/").mock(return_value=httpx.Response(200, text="hi"))
    respx_mock.get("https://app.example.com/login").mock(return_value=httpx.Response(
        200, text="<form method=post><input name=username><input type=password "
                  "name=password></form>", headers={"content-type": "text/html"}))
    respx_mock.post("https://app.example.com/login").mock(
        return_value=httpx.Response(401, text="Invalid username or password"))
    from api.state import ScanRecord

    record = ScanRecord(id="sign-in-check", seed_url="https://app.example.com/",
                        target="app.example.com", personas=[
        Persona("member", LOWER, login=FormLoginConfig(
            login_url="https://app.example.com/login", username_field="username",
            password_field="password", username="mia", password="wrong")),
        Persona("guest", PEER, headers={"Authorization": "Bearer g"})])
    result = await state.check_sign_in(record)
    by_label = {i["label"]: i for i in result["identities"]}
    assert by_label["guest"]["signed_in"] and not by_label["member"]["signed_in"]


# ------------------------------------------------- nothing to test is said, not silent
async def test_the_checks_count_what_they_had_to_test() -> None:
    idor = IdorCheck(identities=[Identity("member", LOWER, _ObjectApp())])
    assert idor.objects_tested is None
    text_only = InjectableInput(url="https://app/search", method="GET",
                                location=InputLocation.QUERY, name="q", example_value="shoes")
    await idor.run([text_only], [], _ObjectApp())
    assert idor.objects_tested == 0
    await idor.run([ID_INPUT], [], _ObjectApp())
    assert idor.objects_tested == 1


def test_signed_in_accounts_with_nothing_to_test_are_noted() -> None:
    state = AppState(audit_path=None)
    record = state.create_scan("https://app.example.com/", personas=[
        Persona("member", LOWER, headers={"Authorization": "Bearer m"})])
    record.identity_outcomes = [{"label": "member", "level": "lower", "signed_in": True,
                                 "detail": ""}]
    record.access_tested = {"objects": 0, "privileged_pages": 0,
                            "id_paths": ["/orgs/{id}/users/{id}"]}
    warnings = state.coverage_warnings(record)
    idor = next(w for w in warnings if "IDOR/BOLA check found no object" in w)
    assert "/orgs/{id}/users/{id}" in idor  # several ids: not tested, and said so
    assert any("found no page the app offers the main account" in w for w in warnings)
    record.access_tested = {"objects": 3, "privileged_pages": 2, "id_paths": []}
    assert not any("found no" in w for w in state.coverage_warnings(record))
    # Every account marked as sharing the data: IDOR asked nobody, and says why.
    record.identity_outcomes = [{"label": "member", "level": "lower", "signed_in": True,
                                 "shares_data": True, "detail": ""}]
    record.access_tested = {"privileged_pages": 2, "id_paths": []}
    assert any("marked as sharing the main account's data" in w
               for w in state.coverage_warnings(record))



# ------------------------------------------------------------- object pages
_POST = "https://app.example.com/posts/ckq3x9v2a0000abcd1234efgh"
_POST_TEXT = "Spring launch notes for the new product line, second draft."


_MENU = "".join(f"<li>{item}</li>" for item in (
    "Workspaces", "Calendar", "Posts", "Compose", "Bulk import", "Library", "Analytics",
    "Reports", "Notifications", "Branding", "Team", "Billing", "API keys", "Webhooks"))


def _page(role: str, body: str) -> str:
    # The app's layout: a banner, a long menu and the signed-in name around the object,
    # as a real dashboard draws it; a script payload that is not text a person reads.
    return ("<html><div>Your free trial has ended. Drafts are safe, but scheduling is paused "
            f"until you choose a plan.</div><nav><ul>{_MENU}</ul>Signed in as {role}</nav>"
            f"<main>{body}</main><footer><p>Help centre</p><p>Privacy policy</p>"
            "<p>Terms of service</p><p>Demo Agency, all rights reserved</p></footer>"
            f"<script>self.__next_f.push([1, 'payload {role}'])</script></html>")


def _post_app(viewer: str, *, may_read: bool, other_post: bool = False):  # type: ignore[no-untyped-def]
    """The object page in the app's layout; the list page in the same layout; and, as
    such apps do, a bare "not found" page without the layout for an absent id."""
    class App:
        async def send(self, probe):  # type: ignore[no-untyped-def]
            def ok(body: str) -> ProbeResult:
                return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {},
                                                          _page(viewer, body), 1.0))
            if probe.url == _POST and may_read:
                return ok(f"<h1>Post</h1><p>{_POST_TEXT}</p><p>Author: Ada Admin</p>")
            if probe.url == _POST and other_post:
                return ok("<h1>Post</h1><p>Hello from another workspace entirely, friends.</p>"
                          "<p>Author: Ada Admin</p>")
            if probe.url == "https://app.example.com/posts":
                return ok("<h1>Posts</h1><p>Author: Ada Admin</p>")
            return ProbeResult(probe, HttpTransaction(
                "GET", probe.url, 404, {}, "<h1>This page could not be found.</h1>", 1.0))
    return App()


_ENDPOINTS = [_POST, "https://app.example.com/posts", "https://app.example.com/posts/new"]


async def test_an_object_page_another_account_reads_is_reported() -> None:
    check = IdorCheck(
        anonymous=_post_app("anonymous", may_read=False),
        identities=[Identity("reviewer", LOWER, _post_app("reviewer", may_read=True)),
                    Identity("outsider", PEER, _post_app("outsider", may_read=False))])
    findings = await check.run([], _ENDPOINTS, _post_app("owner", may_read=True))
    assert len(findings) == 1 and check.objects_tested == 1
    f = findings[0]
    assert f.title == "IDOR / BOLA — reviewer read another user's object"
    assert f.target_url == _POST and f.location == "path"
    assert f.evidence["object_page"] == "/posts/{id}"
    assert f.evidence["control_url"].endswith("/posts/ckq3x9v2a0000abcd0dast404")
    assert any("Spring launch notes" in line for line in f.evidence["object_text"])
    # The layout (menu, signed-in name, author shown on every post) is not the object.
    assert not any("trial" in line or "Author" in line for line in f.evidence["object_text"])


async def test_the_layout_around_a_different_object_is_not_a_read() -> None:
    """The other account gets the same layout around a different post. Counted as the
    object's text, the menus and banner alone passed for "read the object"."""
    check = IdorCheck(identities=[Identity("reviewer", LOWER, _post_app(
        "reviewer", may_read=False, other_post=True))])
    assert await check.run([], _ENDPOINTS, _post_app("owner", may_read=True)) == []


async def test_without_a_page_in_the_same_layout_nothing_is_concluded() -> None:
    check = IdorCheck(identities=[Identity("reviewer", LOWER, _post_app("reviewer",
                                                                         may_read=True))])
    assert await check.run([], [_POST], _post_app("owner", may_read=True)) == []


async def test_a_teammate_is_not_asked_and_a_public_page_is_not_reported() -> None:
    teammate = Identity("member", LOWER, _post_app("member", may_read=True), shares_data=True)
    check = IdorCheck(identities=[teammate])
    assert await check.run([], _ENDPOINTS, _post_app("owner", may_read=True)) == []
    assert check.objects_tested is None  # nobody to ask
    public = IdorCheck(anonymous=_post_app("anonymous", may_read=True),
                       identities=[Identity("reviewer", LOWER, _post_app("reviewer",
                                                                         may_read=True))])
    assert await public.run([], _ENDPOINTS, _post_app("owner", may_read=True)) == []


def test_a_teammate_must_be_lower_and_rides_through_the_api(client: TestClient) -> None:
    teammate = {**_MEMBER, "shares_data": True}
    resp = _quick(client, personas=[teammate])
    assert resp.status_code == 201, resp.text
    assert apimain.state.load_scan_for_run(resp.json()["id"]).personas[0].shares_data
    assert _quick(client, personas=[{**_GUEST, "shares_data": True}]).status_code == 422


def test_same_shape_absent_ids() -> None:
    from detection.checks.idor import _alt_value

    assert _alt_value("ckq3x9v2a0000abcd1234efgh") == "ckq3x9v2a0000abcd0dast404"
    assert _alt_value("507f1f77bcf86cd799439011") == "507f1f77bcf86cd799000000"
    assert len(_alt_value("01ARZ3NDEKTSV4RRFFQ69G5FAV")) == 26
