"""A scan does not change the password of the account it tests with (proof run).

DVWA's change-password form is a GET form. The crawler submitted it to find more
pages, and the active pass tested its fields, each time with the same fill value in
both boxes: the admin password changed, the scan's re-login failed, and the rest of
the scan ran logged out (reported "partial"). The crawler no longer submits a GET
form with a password (tests/test_formfill.py); testing the fields of a form that
sets a password waits for destructive checks, like the other account-changing tests.
"""

from __future__ import annotations

import httpx
import pytest
import respx

import api.state as apistate
from api.state import AppState
from scanner.inputs import InjectableInput, InputLocation, sets_password
from scanner.scope import ScopeConfig, ScopeRule
from tests._fake_engine import FixedFindingsEngine

HTML = {"content-type": "text/html"}
URL = "https://app.example.com/account"


def _field(name: str, *others: str, location: InputLocation = InputLocation.QUERY,
           ) -> InjectableInput:
    return InjectableInput(url=URL, method="GET", location=location, name=name,
                           siblings={o: "x" for o in others})


def test_a_form_with_new_and_confirm_passwords_sets_one() -> None:
    assert sets_password(_field("password_new", "password_conf", "Change"))
    assert sets_password(_field("Change", "password_new", "password_conf"))
    assert sets_password(_field("email", "password", "passwordRepeat",
                                location=InputLocation.JSON_POINTER))


def test_a_sign_in_form_or_a_lookalike_name_does_not() -> None:
    assert not sets_password(_field("username", "password", "Login"))
    assert not sets_password(_field("passport_no", "bypass_cache", "compass"))
    assert not sets_password(_field("q"))


class _Recording(FixedFindingsEngine):
    def __init__(self) -> None:
        super().__init__([])
        self.inputs: list[str] = []

    async def run(self, prober, inputs, endpoints, on_progress=None, *, deadline=None):  # type: ignore[no-untyped-def]
        self.inputs = sorted({i.name for i in inputs})
        return await super().run(prober, inputs, endpoints, on_progress, deadline=deadline)


@pytest.mark.parametrize("destructive", [False, True])
@respx.mock
async def test_password_setting_fields_are_tested_only_with_destructive_checks(
        monkeypatch, destructive: bool) -> None:  # type: ignore[no-untyped-def]
    respx.get(host="app.example.com", path="/").mock(return_value=httpx.Response(
        200, headers=HTML, text=(
            '<html><a href="/search?q=1">s</a>'
            '<form action="/account" method="GET"><input type="password" name="password_new">'
            '<input type="password" name="password_conf"><input type="submit" name="Change">'
            "</form></html>")))
    respx.get(host="app.example.com").mock(
        return_value=httpx.Response(200, headers=HTML, text="<html>ok</html>"))
    monkeypatch.setenv("DAST_REVERIFY", "0")
    engine = _Recording()
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: engine)
    state = AppState(audit_path=None)
    state.set_scope_config(ScopeConfig(rules=(
        ScopeRule(host="app.example.com", schemes=frozenset({"https"})),)))
    state.authorize("app.example.com", authorized_by="tester@corp")
    record = state.create_scan("https://app.example.com/", max_pages=3,
                               allow_destructive=destructive)
    await state.run_scan(record)

    assert "q" in engine.inputs
    assert ("password_new" in engine.inputs) is destructive
    warned = any("forms that set a password" in w
                 for w in (record.result or {}).get("coverage_warnings", []))
    assert warned is not destructive
