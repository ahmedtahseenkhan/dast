"""Phase-1 checklist gap checks: HTTP methods, malformed input, mail injection, CSS
injection, and the session-identifier extension to secret-in-url.

Each has a vulnerable case that must fire and a defended case that must stay silent —
the false-positive control is the point, so the "safe" assertions matter as much as
the detections.
"""

from __future__ import annotations

import httpx
import pytest
import respx

from detection.checks import (
    CssInjectionCheck,
    HttpMethodsCheck,
    MailHeaderInjectionCheck,
    MalformedInputCheck,
    SecretInUrlCheck,
)
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeManager
from scanner.transport import HttpTransaction

HTML = {"content-type": "text/html"}


def _inp(name: str, path: str = "/x", value: str = "1") -> InjectableInput:
    return InjectableInput(
        url=f"https://app.example.com{path}", method="GET",
        location=InputLocation.QUERY, name=name, example_value=value,
    )


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


# ------------------------------------------------------- #10 dangerous HTTP methods
@respx.mock
async def test_dangerous_methods_flagged(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="t")
    respx.route(method="OPTIONS", host="app.example.com").mock(
        return_value=httpx.Response(200, headers={"Allow": "GET, POST, PUT, DELETE, OPTIONS"})
    )
    async with GuardedHttpEngine(manager) as e:
        fs = await HttpMethodsCheck().scan("https://app.example.com/", [], Executor(e))
    assert len(fs) == 1
    assert fs[0].check_id == "dangerous-http-methods"
    assert "PUT" in fs[0].evidence["dangerous_methods"]


@respx.mock
async def test_safe_methods_not_flagged(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="t")
    respx.route(method="OPTIONS", host="app.example.com").mock(
        return_value=httpx.Response(200, headers={"Allow": "GET, HEAD, OPTIONS"})
    )
    async with GuardedHttpEngine(manager) as e:
        fs = await HttpMethodsCheck().scan("https://app.example.com/", [], Executor(e))
    assert fs == []


# ------------------------------------------------------------- #28 malformed input
@respx.mock
async def test_malformed_input_500_flagged(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="t")

    def handler(request: httpx.Request) -> httpx.Response:
        v = _val(request)
        if len(v) > 100 or "\x00" in v or "%n" in v:
            return httpx.Response(500, text="Traceback (most recent call last): boom")
        return httpx.Response(200, text=f"id={v}", headers=HTML)

    respx.route(host="app.example.com", path="/x").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as e:
        fs = await MalformedInputCheck().run(_inp("id"), Executor(e))
    assert len(fs) == 1
    assert fs[0].check_id == "malformed-input-handling"


@respx.mock
async def test_graceful_validation_not_flagged(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="t")

    def handler(request: httpx.Request) -> httpx.Response:
        v = _val(request)
        if not v.isalnum() or len(v) > 64:
            return httpx.Response(400, text="bad request")  # controlled, not a 500
        return httpx.Response(200, text=f"id={v}", headers=HTML)

    respx.route(host="app.example.com", path="/x").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as e:
        fs = await MalformedInputCheck().run(_inp("id"), Executor(e))
    assert fs == []


# --------------------------------------------------------------- #63 mail injection
@respx.mock
async def test_mail_crlf_reflected_flagged(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="t")
    respx.route(host="app.example.com", path="/x").mock(
        side_effect=lambda r: httpx.Response(200, text=f"copy to: {_val(r)}", headers=HTML)
    )
    async with GuardedHttpEngine(manager) as e:
        fs = await MailHeaderInjectionCheck().run(_inp("email", value="a@b.com"), Executor(e))
    assert len(fs) == 1
    assert fs[0].check_id == "mail-header-injection"


@respx.mock
async def test_mail_crlf_stripped_not_flagged(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="t")

    def handler(request: httpx.Request) -> httpx.Response:
        v = _val(request).replace("\r", "").replace("\n", "")  # strips CRLF
        return httpx.Response(200, text=f"copy to: {v}", headers=HTML)

    respx.route(host="app.example.com", path="/x").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as e:
        fs = await MailHeaderInjectionCheck().run(_inp("email", value="a@b.com"), Executor(e))
    assert fs == []


@respx.mock
@pytest.mark.parametrize("status,template", [
    # The audit's simulation: a 422 re-render quoting the rejected address.
    (422, "<p class=err>Invalid e-mail</p><input value='{v}'>"),
    # The same, as a 200 re-render of the form.
    (200, "<form><p>Please enter a valid email address</p><input value='{v}'></form>"),
], ids=["422-rerender", "200-rerender"])
async def test_mail_crlf_quoted_by_a_validation_error_not_flagged(
    manager: ScopeManager, status: int, template: str,
) -> None:
    manager.authorize("app.example.com", authorized_by="t")
    respx.route(host="app.example.com", path="/x").mock(
        side_effect=lambda r: httpx.Response(status, text=template.format(v=_val(r)),
                                             headers=HTML))
    async with GuardedHttpEngine(manager) as e:
        fs = await MailHeaderInjectionCheck().run(_inp("email", value="a@b.com"), Executor(e))
    assert fs == []


async def test_mail_check_only_applies_to_email_fields() -> None:
    check = MailHeaderInjectionCheck()
    assert check.applies_to(_inp("email"))
    assert check.applies_to(_inp("cc"))
    assert not check.applies_to(_inp("q"))  # not an email-shaped field


# ---------------------------------------------------------------- #77 CSS injection
@respx.mock
async def test_css_injection_flagged(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="t")

    def handler(request: httpx.Request) -> httpx.Response:
        v = _val(request).replace("<", "").replace(">", "")  # blocks XSS breakout only
        return httpx.Response(200, text=f"<style>.b {{ color: {v}; }}</style>", headers=HTML)

    respx.route(host="app.example.com", path="/x").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as e:
        fs = await CssInjectionCheck().run(_inp("theme", value="blue"), Executor(e))
    assert len(fs) == 1
    assert fs[0].check_id == "css-injection"


@respx.mock
async def test_css_allowlisted_not_flagged(manager: ScopeManager) -> None:
    manager.authorize("app.example.com", authorized_by="t")

    def handler(request: httpx.Request) -> httpx.Response:
        import re
        v = re.sub(r"[^a-zA-Z]", "", _val(request)) or "blue"
        return httpx.Response(200, text=f"<style>.b {{ color: {v}; }}</style>", headers=HTML)

    respx.route(host="app.example.com", path="/x").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as e:
        fs = await CssInjectionCheck().run(_inp("theme", value="blue"), Executor(e))
    assert fs == []


# ------------------------------------------------- #45 session identifier in the URL
def test_secret_in_url_flags_session_identifier() -> None:
    tx = HttpTransaction(
        "GET", "https://app.example.com/dashboard?jsessionid=ABC123DEF456", 200, HTML, "ok", 1.0
    )
    fs = SecretInUrlCheck().inspect(tx)
    assert len(fs) == 1
    assert "session_parameters" in fs[0].evidence
    assert "session identifier" in fs[0].title


def test_secret_in_url_clean_url_not_flagged() -> None:
    tx = HttpTransaction("GET", "https://app.example.com/dashboard?page=2", 200, HTML, "ok", 1.0)
    assert SecretInUrlCheck().inspect(tx) == []
