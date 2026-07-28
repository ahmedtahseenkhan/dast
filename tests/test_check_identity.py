"""Identity-flow site checks — weak registration + weak password policy.

Both are DESTRUCTIVE (they submit the sign-up form). The false-positive control is
the important part: an app that *rejects* weak passwords — by re-rendering the form
with a strength error — must produce no findings.
"""

from __future__ import annotations

import httpx
import respx

from detection.checks.identity_flows import PasswordPolicyCheck, RegistrationWeaknessCheck
from scanner.executor import Executor
from scanner.http_engine import GuardedHttpEngine
from scanner.scope import ScopeManager

BASE = "https://app.example.com/"

# A registration form: identity fields + a password/confirm-password pair.
_REGISTER_FORM = (
    "<html><body><form method='post' action='/register'>"
    "<input type='text' name='username'>"
    "<input type='email' name='email'>"
    "<input type='password' name='password'>"
    "<input type='password' name='confirm_password'>"
    "<button>Sign up</button></form></body></html>"
)

_SUCCESS_BODY = "<html><body><h1>Welcome!</h1><p>Your account has been created.</p></body></html>"
# A rejection: the form comes back with a password-strength error.
_WEAK_REJECT_BODY = (
    "<html><body><p class='error'>Password too weak.</p>"
    "<form method='post' action='/register'>"
    "<input type='text' name='username'>"
    "<input type='email' name='email'>"
    "<input type='password' name='password'>"
    "<input type='password' name='confirm_password'>"
    "</form></body></html>"
)


def _mount(post_status: int, post_body: str) -> None:
    """Serve the registration form on GET and a fixed response on POST."""

    def app(request: httpx.Request) -> httpx.Response:
        headers = {"content-type": "text/html"}
        if request.method == "GET":
            return httpx.Response(200, text=_REGISTER_FORM, headers=headers)
        return httpx.Response(post_status, text=post_body, headers=headers)

    respx.route(host="app.example.com").mock(side_effect=app)


@respx.mock
async def test_registration_accepts_weak_password_is_flagged(manager: ScopeManager) -> None:
    _mount(200, _SUCCESS_BODY)
    async with GuardedHttpEngine(manager) as engine:
        manager.authorize("app.example.com", authorized_by="tester@corp")
        findings = await RegistrationWeaknessCheck().scan(BASE, [], Executor(engine))

    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "registration-weaknesses"
    assert f.cwe == "CWE-521"
    assert f.confidence == 0.6
    assert f.severity.value == "medium"
    assert f.cvss is not None and f.cvss.score > 0
    assert f.evidence["weak_password_accepted"] == "password123"
    assert f.evidence["throwaway_email"].endswith("@dast.invalid")


@respx.mock
async def test_weak_password_policy_reports_weakest_accepted(manager: ScopeManager) -> None:
    _mount(200, _SUCCESS_BODY)
    async with GuardedHttpEngine(manager) as engine:
        manager.authorize("app.example.com", authorized_by="tester@corp")
        findings = await PasswordPolicyCheck().scan(BASE, [], Executor(engine))

    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "weak-password-policy"
    assert f.cwe == "CWE-521"
    # Every rung of the ladder was accepted → the weakest is the strongest signal.
    assert f.evidence["weakest_password_accepted"] == "123456"
    assert f.evidence["all_accepted"] == ["Password1!", "password", "123456"]
    assert f.cvss is not None and f.cvss.score > 0


@respx.mock
async def test_registration_rejecting_weak_password_is_not_flagged(manager: ScopeManager) -> None:
    # Safe app: re-renders the form with a "Password too weak" error → no finding.
    _mount(200, _WEAK_REJECT_BODY)
    async with GuardedHttpEngine(manager) as engine:
        manager.authorize("app.example.com", authorized_by="tester@corp")
        prober = Executor(engine)
        assert await RegistrationWeaknessCheck().scan(BASE, [], prober) == []
        assert await PasswordPolicyCheck().scan(BASE, [], prober) == []


@respx.mock
async def test_no_registration_form_is_quiet(manager: ScopeManager) -> None:
    def app(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text="<html><body>nothing here</body></html>",
            headers={"content-type": "text/html"},
        )

    respx.route(host="app.example.com").mock(side_effect=app)
    async with GuardedHttpEngine(manager) as engine:
        manager.authorize("app.example.com", authorized_by="tester@corp")
        prober = Executor(engine)
        assert await RegistrationWeaknessCheck().scan(BASE, [], prober) == []
        assert await PasswordPolicyCheck().scan(BASE, [], prober) == []
