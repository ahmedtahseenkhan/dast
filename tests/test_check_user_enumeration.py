"""Username-enumeration site check — differential login responses, low-FP design."""

from __future__ import annotations

from detection.checks import UserEnumerationCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

_LOGIN_PAGE = (
    "<html><body><form method='post' action='/login'>"
    "<input type='text' name='username'>"
    "<input type='password' name='password'>"
    "<button>Log in</button></form></body></html>"
)

_EXISTING = {"admin", "administrator", "test"}


def _tx(url: str, text: str, status: int = 200) -> HttpTransaction:
    return HttpTransaction("POST", url, status, {}, text, 1.0)


class _LoginServer:
    """Serves the login form on GET and a configurable response on POST."""

    def __init__(self, responder) -> None:  # responder(username) -> (status, body)
        self._responder = responder

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.method == "GET":
            return ProbeResult(probe, _tx(probe.url, _LOGIN_PAGE))
        username = probe.data.get("username", "")
        status, body = self._responder(username)
        return ProbeResult(probe, _tx(probe.url, body, status))


async def _run(responder) -> list:
    return await UserEnumerationCheck().scan(
        "https://app.example.com/login", [], _LoginServer(responder)
    )


async def test_enumeration_detected_when_messages_differ() -> None:
    def responder(username):
        if username.lower() in _EXISTING:
            return 200, "Incorrect password."
        return 200, "No such user."

    findings = await _run(responder)
    assert findings, "expected a user-enumeration finding"
    f = findings[0]
    assert f.cwe == "CWE-204"
    assert f.evidence["existing_username_probed"] in _EXISTING
    assert f.severity.value == "medium"


async def test_generic_message_yields_no_finding() -> None:
    # Same response for everyone → no enumeration, no false positive.
    def responder(_username):
        return 200, "Invalid username or password."

    assert await _run(responder) == []


async def test_status_code_differential_detected() -> None:
    def responder(username):
        if username.lower() in _EXISTING:
            return 401, "Login failed."
        return 404, "Login failed."

    findings = await _run(responder)
    assert findings and "401" in findings[0].evidence["discrepancy"]


async def test_noisy_endpoint_does_not_false_positive() -> None:
    # Response varies on every request (e.g. a nonce/CSRF echoed in the body) even
    # for two different non-existent users → baseline unstable → must bail.
    counter = {"n": 0}

    def responder(_username):
        counter["n"] += 1
        return 200, f"Invalid credentials. request-id={counter['n']}"

    assert await _run(responder) == []


async def test_no_login_form_found_is_quiet() -> None:
    class _NoForm:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            return ProbeResult(probe, _tx(probe.url, "<html><body>nothing here</body></html>"))

    assert await UserEnumerationCheck().scan("https://app.example.com/", [], _NoForm()) == []


async def test_username_reflection_is_normalized_away() -> None:
    # The app echoes the submitted username but is otherwise identical for all users.
    # Stripping the username must prevent a false positive.
    def responder(username):
        return 200, f"Login failed for {username}. Please try again."

    assert await _run(responder) == []


def _with_fresh_token(message: str) -> str:
    """A framework login re-rendered with a fresh anti-CSRF token, as Laravel, Django
    and Rails do on every response."""
    import secrets

    return (f"<form method='post' action='/login'><input type='hidden' name='_token' "
            f"value='{secrets.token_urlsafe(24)}'><p>{message}</p></form>")


async def test_enumeration_detected_despite_fresh_csrf_token_per_response() -> None:
    # Regression (benchmark case user-enum-distinct-messages, 2026-11-28): the token
    # made the two unknown-user baselines differ, so the check judged the endpoint
    # noisy and never compared a real account — on exactly the apps that do CSRF right.
    def responder(username):
        if username.lower() in _EXISTING:
            return 200, _with_fresh_token("Incorrect password.")
        return 200, _with_fresh_token("No such user.")

    findings = await _run(responder)
    assert findings and findings[0].check_id == "user-enumeration"


async def test_fresh_csrf_token_alone_is_not_enumeration() -> None:
    def responder(_username):
        return 200, _with_fresh_token("Invalid username or password.")

    assert await _run(responder) == []
