"""CORS misconfiguration (site check) and CSRF token absence (passive check)."""

from __future__ import annotations

from detection.checks import CorsCheck, CsrfCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult


def _tx(url: str, text: str = "", headers: dict | None = None) -> HttpTransaction:
    return HttpTransaction(
        "GET", url, 200, {k.lower(): v for k, v in (headers or {}).items()}, text, 1.0
    )


# ------------------------------------------------------------------------- CORS
class _CorsServer:
    """Echoes CORS headers according to a configured policy."""

    def __init__(self, policy) -> None:  # policy(origin) -> dict headers
        self._policy = policy

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        origin = probe.headers.get("Origin", "")
        return ProbeResult(probe, _tx(probe.url, headers=self._policy(origin)))


async def test_cors_reflects_origin_with_credentials_is_high() -> None:
    def policy(origin):
        return {
            "access-control-allow-origin": origin,  # reflects whatever we send
            "access-control-allow-credentials": "true",
        }

    findings = await CorsCheck().scan("https://app.example.com/", [], _CorsServer(policy))
    assert findings and findings[0].severity == "high"
    assert findings[0].evidence["access-control-allow-credentials"] is True


async def test_cors_wildcard_without_credentials_is_low() -> None:
    def policy(_origin):
        return {"access-control-allow-origin": "*"}

    findings = await CorsCheck().scan("https://app.example.com/", [], _CorsServer(policy))
    assert findings and findings[0].severity == "low"


async def test_cors_strict_policy_is_quiet() -> None:
    def policy(_origin):
        return {"access-control-allow-origin": "https://app.example.com"}

    assert await CorsCheck().scan("https://app.example.com/", [], _CorsServer(policy)) == []


async def test_cors_null_origin_with_credentials_is_high() -> None:
    def policy(origin):
        if origin == "null":
            return {
                "access-control-allow-origin": "null",
                "access-control-allow-credentials": "true",
            }
        return {}

    findings = await CorsCheck().scan("https://app.example.com/", [], _CorsServer(policy))
    assert findings and findings[0].severity == "high"


# ------------------------------------------------------------------------- CSRF
def _csrf(html: str):
    tx = _tx("https://app.example.com/x", html, {"content-type": "text/html"})
    return CsrfCheck().inspect(tx)


def test_csrf_flags_post_form_without_token() -> None:
    html = (
        "<html><body><form method='post' action='/transfer'>"
        "<input name='amount'><input name='to'>"
        "<input type='submit'></form></body></html>"
    )
    findings = _csrf(html)
    assert findings and findings[0].evidence["post_forms_without_token"] == 1


def test_csrf_quiet_when_token_present() -> None:
    html = (
        "<html><body><form method='post' action='/transfer'>"
        "<input name='amount'><input type='hidden' name='csrf_token' value='x'>"
        "</form></body></html>"
    )
    assert _csrf(html) == []


def test_csrf_ignores_get_forms() -> None:
    html = "<html><body><form method='get' action='/search'><input name='q'></form></body></html>"
    assert _csrf(html) == []
