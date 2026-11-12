"""The shared response classifier: who answered a probe."""

from __future__ import annotations

from detection.responder import Responder, classify, is_application, is_refusal
from scanner.transport import HttpTransaction


def _tx(status: int, body: str = "", headers: dict | None = None) -> HttpTransaction:
    return HttpTransaction("GET", "https://app.test/", status,
                           {k.lower(): v for k, v in (headers or {}).items()}, body, 5.0)


def test_plain_200_is_the_application() -> None:
    assert classify(_tx(200, "<html>ok</html>")) is Responder.APPLICATION
    assert is_application(_tx(200, "<html>ok</html>"))


def test_ordinary_app_errors_are_the_application() -> None:
    # A real 500 from the app (stack trace, framework error) is the app, not the edge.
    assert classify(_tx(500, "Traceback (most recent call last): ...")) is Responder.APPLICATION
    assert classify(_tx(404, "<p>Not found</p>")) is Responder.APPLICATION
    assert classify(_tx(400, '{"error": "bad limit"}')) is Responder.APPLICATION


def test_cloudflare_520_is_edge_error() -> None:
    tx = _tx(520, "<div id='cf-error-details'>Error code 520</div>",
             {"server": "cloudflare", "retry-after": "60"})
    # Retry-After makes it a refusal to the engine, but the body/status say edge error;
    # either way it is NOT the application. The classifier prefers the refusal reading.
    assert classify(tx) is not Responder.APPLICATION
    assert not is_application(tx)


def test_cloudflare_520_without_retry_after_is_edge_error() -> None:
    tx = _tx(521, "<link rel='stylesheet' href='/cdn-cgi/styles/main.css'>",
             {"server": "cloudflare"})
    assert classify(tx) is Responder.EDGE_ERROR


def test_nginx_429_and_503_are_throttled() -> None:
    assert classify(_tx(429, "429 Too Many Requests", {"server": "nginx"})) is Responder.THROTTLED
    assert classify(_tx(503, "503 Service Temporarily Unavailable",
                        {"server": "nginx"})) is Responder.THROTTLED


def test_retry_after_on_any_status_is_throttled() -> None:
    assert classify(_tx(200, "ok", {"retry-after": "30"})) is Responder.THROTTLED


def test_locked_423_is_throttled() -> None:
    assert classify(_tx(423, "Account locked")) is Responder.THROTTLED
    assert is_refusal(_tx(423, "Account locked"))


def test_bot_challenge_is_challenge() -> None:
    tx = _tx(403, "<div id='challenge-platform'>Just a moment...</div>",
             {"server": "cloudflare", "cf-mitigated": "challenge"})
    assert classify(tx) is Responder.CHALLENGE
    assert is_refusal(tx)


def test_waf_block_page_is_block() -> None:
    tx = _tx(403, "<h1>Sorry, you have been blocked</h1> you are unable to access app.test",
             {"server": "cloudflare"})
    assert classify(tx) is Responder.BLOCK
    assert is_refusal(tx)


def test_ordinary_403_is_still_the_application() -> None:
    # A plain forbidden with no block/challenge markers is a real app answer
    # (authorization checks rely on telling 403 from 200).
    assert classify(_tx(403, "<p>Forbidden</p>")) is Responder.APPLICATION


def test_none_transaction_is_not_the_application() -> None:
    assert classify(None) is Responder.THROTTLED
    assert not is_application(None)


# ------------------------------------------------- ordinary words on a real page
def test_spa_shell_with_try_again_later_string_is_the_application() -> None:
    # Most SPA bundles inline their i18n strings. Reading "try again later" on a 200
    # as a throttle made every passive check skip the page.
    shell = ('<div id="__next"></div><script>self.__I18N={"err":"Something went '
             'wrong, please try again later."}</script>')
    assert classify(_tx(200, shell)) is Responder.APPLICATION


def test_pricing_page_mentioning_rate_limits_is_the_application() -> None:
    assert classify(_tx(200, "<h2>Plans</h2><p>Pro: rate limit 1,000 requests/min</p>")) \
        is Responder.APPLICATION


def test_page_about_firewalls_is_the_application() -> None:
    page = "<h1>Why every site needs a web application firewall</h1><p>Attention required…</p>"
    assert classify(_tx(200, page)) is Responder.APPLICATION


def test_throttle_phrase_on_a_refusal_status_is_throttled() -> None:
    assert classify(_tx(403, "<p>Too many attempts. Try again later.</p>")) \
        is Responder.THROTTLED


def test_generic_waf_phrase_on_a_refusal_status_is_block() -> None:
    assert classify(_tx(406, "<p>Not Acceptable. mod_security rule 942100</p>")) \
        is Responder.BLOCK


def test_f5_rejection_page_is_block_even_on_200() -> None:
    # F5 ASM serves its rejection page with 200 by default.
    page = ("<html><head><title>Request Rejected</title></head><body>The requested URL "
            "was rejected. Please consult with your administrator.<br><br>Your support "
            "ID is: 1234567890123456789</body></html>")
    assert classify(_tx(200, page)) is Responder.BLOCK


def test_login_rerender_with_too_many_attempts_still_stops_a_burst() -> None:
    # The login helper reads throttle phrases on any status: a login form re-renders
    # with 200 and the message, and a burst must stop there.
    from detection.checks._login_probe import is_lockout_or_throttle

    page = '<form><input type="password" name="p"></form><p>Too many attempts</p>'
    assert classify(_tx(200, page)) is Responder.APPLICATION
    assert is_lockout_or_throttle(_tx(200, page))
