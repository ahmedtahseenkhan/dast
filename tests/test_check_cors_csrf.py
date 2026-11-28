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
    assert len(findings) == 1
    assert findings[0].evidence["form"] == "POST /transfer [amount, to]"
    assert findings[0].provenance == "inferred"  # a header token or Origin check is invisible


# A Next.js app's sidebar Sign-out (a server action) was a CSRF finding on all 19 pages
# it appears on; sent from a foreign site, Next.js refused it.
_SIGN_OUT = ("<form action='' encType='multipart/form-data' method='POST'>"
             "<input type='hidden' name='$ACTION_ID_00f58248fd70a4f95d7ae3429f475ff3434b9d0aa6'/>"
             "<button type='submit'>Sign out</button></form>")


def test_csrf_skips_forms_the_framework_defends() -> None:
    assert _csrf(f"<html><body>{_SIGN_OUT}</body></html>") == []
    sveltekit = ("<html><body><form method='POST' action='?/rename'>"
                 "<input name='title'></form></body></html>")
    assert _csrf(sveltekit) == []


def test_csrf_one_finding_per_form_across_pages() -> None:
    from detection.aggregation import normalize
    from detection.checks.csrf import CsrfCheck
    from scanner.transport import HttpTransaction

    form = ("<form method='post' action='/logout'><input name='next'>"
            "<button>Log out</button></form>")
    other = "<form method='post' action='/notes'><input name='body'></form>"
    pages = [f"https://app.example.com/{p}" for p in ("a", "b", "c")]
    raw = []
    for url in pages:
        extra = other if url.endswith("c") else ""
        tx = HttpTransaction("GET", url, 200, {"content-type": "text/html"},
                             f"<html><body>{form}{extra}</body></html>", 1.0)
        raw += CsrfCheck().inspect(tx)
    merged = normalize(raw)
    assert len(merged) == 2
    layout = next(f for f in merged if f.evidence["form"].startswith("POST /logout"))
    assert sorted(layout.evidence["affected_urls"]) == pages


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


def test_csrf_flags_a_get_form_that_changes_the_password() -> None:
    # DVWA's CSRF exercise (recall suite, 2026-11-28): the password change is a GET
    # form, so a link or <img> on any site changes the password.
    html = ("<html><body><form action='#' method='GET'>"
            "<input type='password' name='password_new'>"
            "<input type='password' name='password_conf'>"
            "<input type='submit' name='Change' value='Change'></form></body></html>")
    findings = _csrf(html)
    assert len(findings) == 1
    assert findings[0].check_id == "missing-csrf-token"
    assert "over GET" in findings[0].title


def test_csrf_leaves_a_get_sign_in_form_alone() -> None:
    # One password field signs in; it changes nothing (a password in the URL is the
    # secret-in-url check's to report).
    html = ("<html><body><form method='get' action='/login'><input name='username'>"
            "<input type='password' name='password'></form></body></html>")
    assert _csrf(html) == []


def test_csrf_get_password_form_with_a_token_is_quiet() -> None:
    html = ("<html><body><form method='get'><input type='password' name='password_new'>"
            "<input type='password' name='password_conf'>"
            "<input type='hidden' name='user_token' value='abc'></form></body></html>")
    assert _csrf(html) == []
