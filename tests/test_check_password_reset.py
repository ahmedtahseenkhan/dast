"""Password-reset abuse site check — three low-FP sub-tests (CWE-640)."""

from __future__ import annotations

from detection.checks.password_reset import PasswordResetAbuseCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

_RESET_PAGE = (
    "<html><body><form method='post' action='/password/reset'>"
    "<input type='email' name='email'>"
    "<button>Send reset link</button></form></body></html>"
)

_BASE = "https://app.example.com/"


def _tx(
    url: str,
    text: str,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HttpTransaction:
    return HttpTransaction("POST", url, status, headers or {}, text, 1.0)


class _ResetServer:
    """Serves the reset form on GET and a configurable response on POST.

    ``responder(email, headers) -> (status, body, response_headers)``.
    """

    def __init__(self, responder) -> None:
        self._responder = responder

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.method == "GET":
            return ProbeResult(probe, _tx(probe.url, _RESET_PAGE))
        email = probe.data.get("email", "")
        status, body, headers = self._responder(email, probe.headers)
        return ProbeResult(probe, _tx(probe.url, body, status, headers))


async def _run(responder) -> list:
    return await PasswordResetAbuseCheck().scan(_BASE, [], _ResetServer(responder))


def _subtypes(findings) -> set[str]:
    return {f.evidence.get("subtype") for f in findings}


async def test_vulnerable_app_fires_enumeration_and_rate_limit() -> None:
    # (a) enumeration: distinct message for a known account vs unknown addresses.
    # (b) no rate limiting: reset requests never throttle.
    def responder(email, _headers):
        if email.lower().startswith("admin@"):
            return 200, "A reset link has been sent to your inbox.", {}
        return 200, "No account with that email address exists.", {}

    findings = await _run(responder)
    subs = _subtypes(findings)
    assert "enumeration" in subs, "expected an enumeration finding"
    assert "rate-limit" in subs, "expected a missing-rate-limit finding"

    enum = next(f for f in findings if f.evidence["subtype"] == "enumeration")
    assert enum.check_id == "password-reset-enumeration"
    assert enum.cwe == "CWE-640"
    assert enum.owasp.startswith("A07")
    assert enum.evidence["existing_email_probed"] == "admin@app.example.com"

    rl = next(f for f in findings if f.evidence["subtype"] == "rate-limit")
    assert rl.check_id == "password-reset-rate-limit"
    assert rl.evidence["throttled"] is False


async def test_safe_app_fires_nothing() -> None:
    # Identical generic response for every address (no enumeration, no host
    # reflection), and a 429 once an address is hit repeatedly (rate limited).
    seen: dict[str, int] = {}

    def responder(email, _headers):
        seen[email] = seen.get(email, 0) + 1
        if seen[email] > 3:
            return 429, "Too many requests. Try again later.", {"retry-after": "60"}
        return 200, "If an account exists, a reset link has been sent.", {}

    assert await _run(responder) == []


async def test_host_header_reflection_reported_as_potential() -> None:
    # Accepted request AND the forged host reflected in the body → potential finding.
    def responder(_email, headers):
        host = headers.get("Host", "the-site")
        body = f"A reset link was sent: https://{host}/reset?token=abc"
        return 200, body, {}

    findings = await _run(responder)
    hh = next(f for f in findings if f.evidence["subtype"] == "host-header")
    assert hh.check_id == "password-reset-host-header"
    assert hh.evidence["attacker_host"] == "evil-dast.invalid"
    assert hh.evidence["attacker_host_reflected"] is True
    assert hh.verified is False  # potential only — needs the out-of-band email
    assert hh.confidence <= 0.5


async def test_host_header_not_reported_without_reflection() -> None:
    # Accepted but the forged host is never echoed → must NOT report host-header (FP).
    def responder(_email, _headers):
        return 200, "If an account exists, a reset link has been sent.", {}

    findings = await _run(responder)
    assert "host-header" not in _subtypes(findings)


async def test_no_reset_form_is_quiet() -> None:
    class _NoForm:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            return ProbeResult(probe, _tx(probe.url, "<html><body>nothing here</body></html>"))

    assert await PasswordResetAbuseCheck().scan(_BASE, [], _NoForm()) == []


async def test_noisy_endpoint_does_not_enumerate() -> None:
    # Response varies on every request (e.g. an echoed nonce) even for unknown
    # addresses → unstable baseline → no enumeration finding.
    counter = {"n": 0}

    def responder(_email, _headers):
        counter["n"] += 1
        return 200, f"Request received. ref={counter['n']}", {}

    assert "enumeration" not in _subtypes(await _run(responder))


def test_the_forms_own_action_is_not_a_reset_token() -> None:
    # A reset form posting to /reset/password re-renders with that action; the
    # "/reset/<token>" pattern read "password" as the token, and the same "token" on
    # every response was reported as reused (benchmark, 2026-11-28).
    from detection.checks.password_reset import PasswordResetAbuseCheck
    from scanner.transport import HttpTransaction

    html = ('<form method="post" action="/reset/password"><input type="email" '
            'name="email"></form><p>If an account exists, we sent a link.</p>')
    tx = HttpTransaction("POST", "https://app.example.com/reset/password", 200, {}, html, 1.0)
    action = "https://app.example.com/reset/password"
    assert PasswordResetAbuseCheck._extract_tokens(tx, action) == []
    shown = html + '<a href="/reset/confirm?token=Q9f3Kx">Continue</a>'
    tx2 = HttpTransaction("POST", "https://app.example.com/reset/password", 200, {}, shown, 1.0)
    assert PasswordResetAbuseCheck._extract_tokens(tx2, action) == ["Q9f3Kx"]
