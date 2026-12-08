"""A probe a rate limiter refused is retried once; one still refused is counted, never
read as an answer. And no check reads a verdict off a response the application did not
give (a 429, a WAF block, a single-page app's catch-all shell).

Each test names the false positive or false negative it pins.
"""

from __future__ import annotations

from collections.abc import Callable
from urllib.parse import urlsplit

import httpx
import pytest
import respx

from detection.api_coverage import REFUSED, TESTED
from detection.api_coverage import measure as measure_api_coverage
from detection.checks import AuthorizationBypassCheck, VerticalPrivEscCheck
from detection.checks.business_logic import BusinessLogicNumericCheck
from detection.checks.idor import IdorCheck
from detection.checks.otp_bruteforce import OtpBruteForceCheck
from detection.checks.sqli import SqlInjectionCheck
from detection.checks.weak_lockout import WeakLockoutCheck
from detection.engine import Finding, Severity
from detection.orchestrator import LocalDetectionEngine
from detection.passes import PassClock
from detection.retry import (
    GIVE_UP_AFTER,
    UNANSWERED_GIVE_UP_AFTER,
    RetryingProber,
    ThrottleStats,
)
from detection.verify import reverify
from scanner.importers import Operation
from scanner.inputs import InjectableInput, InputLocation
from scanner.transport import (
    HttpTransaction,
    ProbeRequest,
    ProbeResult,
    ScanStopped,
    merge_query,
)

_429 = (429, {"retry-after": "1", "server": "nginx"}, "<h1>429 Too Many Requests</h1>")


def _tx(url: str, status: int, body: str, headers: dict | None = None,
        method: str = "GET") -> HttpTransaction:
    return HttpTransaction(method, url, status, dict(headers or {}), body, 3.0)


class _Scripted:
    """Answers each request from ``answer(probe, n)`` → (status, headers, body), where
    ``n`` counts requests so far (1-based)."""

    def __init__(self, answer: Callable[[ProbeRequest, int], tuple]) -> None:
        self._answer = answer
        self.sent: list[ProbeRequest] = []

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.sent.append(probe)
        status, headers, body = self._answer(probe, len(self.sent))
        return ProbeResult(probe, _tx(merge_query(probe.url, probe.params), status, body,
                                      headers, probe.method))


def _ok(body: str = "<p>ok</p>") -> tuple:
    return (200, {}, body)


# ----------------------------------------------------------------- the retry itself
async def test_a_refused_probe_is_sent_once_more_and_recovered() -> None:
    server = _Scripted(lambda p, n: _429 if n == 1 else _ok())
    stats = ThrottleStats()
    result = await RetryingProber(server, stats, "xss").send(ProbeRequest("GET", "https://a/"))
    assert result.transaction.status_code == 200
    assert len(server.sent) == 2
    assert (stats.retried, stats.recovered, stats.lost) == (1, 1, 0)


async def test_a_probe_refused_twice_is_counted_against_its_check() -> None:
    server = _Scripted(lambda p, n: _429)
    stats = ThrottleStats()
    result = await RetryingProber(server, stats, "sql-injection").send(
        ProbeRequest("GET", "https://a/")
    )
    assert result.transaction.status_code == 429
    assert stats.lost == 1 and stats.lost_by_check == {"sql-injection": 1}


async def test_an_answered_probe_is_not_resent() -> None:
    server = _Scripted(lambda p, n: _ok())
    await RetryingProber(server, ThrottleStats()).send(ProbeRequest("GET", "https://a/"))
    assert len(server.sent) == 1


@pytest.mark.parametrize("status,body", [
    (423, "Account locked"),                      # a lockout outlasts any retry
    (403, "Too many attempts, try again later"),  # and resending deepens it
    (520, "origin error"),                        # a CDN error is not a rate limit
])
async def test_lockouts_and_edge_errors_are_not_retried(status: int, body: str) -> None:
    server = _Scripted(lambda p, n: (status, {}, body))
    stats = ThrottleStats()
    await RetryingProber(server, stats).send(ProbeRequest("POST", "https://a/login"))
    assert len(server.sent) == 1 and stats.retried == 0


async def test_retrying_stops_once_retries_stop_helping_and_rearms() -> None:
    refuse = {"on": True}
    server = _Scripted(lambda p, n: _429 if refuse["on"] else _ok())
    stats = ThrottleStats()
    prober = RetryingProber(server, stats)
    for _ in range(GIVE_UP_AFTER + 5):
        await prober.send(ProbeRequest("GET", "https://a/"))
    assert stats.retried == GIVE_UP_AFTER          # then no more doubled requests
    assert stats.lost == GIVE_UP_AFTER + 5         # but every loss is still counted
    refuse["on"] = False
    await prober.send(ProbeRequest("GET", "https://a/"))  # a first-time success…
    refuse["on"] = True
    sent = len(server.sent)
    await prober.send(ProbeRequest("GET", "https://a/"))  # …re-arms the retry
    assert len(server.sent) == sent + 2


async def test_a_scan_stop_during_the_retry_propagates() -> None:
    class _StopsOnRetry:
        n = 0

        async def send(self, probe: ProbeRequest) -> ProbeResult:
            self.n += 1
            if self.n == 2:
                raise ScanStopped("time limit reached")
            return ProbeResult(probe, _tx(probe.url, *_429[:1], _429[2], _429[1]))

    with pytest.raises(ScanStopped):
        await RetryingProber(_StopsOnRetry(), ThrottleStats()).send(
            ProbeRequest("GET", "https://a/")
        )


# ----------------------------------------------- who gets the retry, and who must not
class _Records:
    """A check that records which prober it was handed."""

    observes_throttling = False

    def __init__(self, check_id: str, observes: bool = False) -> None:
        self.check_id = check_id
        self.observes_throttling = observes
        self.got: object = None
        self.cvss = None

    async def scan(self, base_url, endpoints, prober):  # type: ignore[no-untyped-def]
        self.got = prober
        await prober.send(ProbeRequest("GET", base_url))
        return []


async def test_observer_checks_get_the_raw_prober_and_others_the_retrying_one() -> None:
    server = _Scripted(lambda p, n: _ok())
    plain, observer = _Records("sensitive-files"), _Records("weak-lockout", observes=True)
    engine = LocalDetectionEngine([], [], site_checks=[plain, observer])  # type: ignore[list-item]
    await engine.run(server, [], ["https://a.test/"])
    assert isinstance(plain.got, RetryingProber) and plain.got.label == "sensitive-files"
    # No retry layer: only the pass clock (detection/passes.py), straight onto the server.
    assert not isinstance(observer.got, RetryingProber)
    assert isinstance(observer.got, PassClock) and observer.got.inner is server


# ------------------------------------------- the checks that look for throttling
def test_every_check_that_reports_missing_throttling_opts_out_of_the_retry() -> None:
    from detection.checks.default_credentials import DefaultCredentialsCheck
    from detection.checks.password_reset import PasswordResetAbuseCheck
    from detection.checks.rate_limit import ApiRateLimitCheck
    from detection.checks.user_enumeration import UserEnumerationCheck

    for check in (ApiRateLimitCheck, WeakLockoutCheck, OtpBruteForceCheck,
                  PasswordResetAbuseCheck, DefaultCredentialsCheck, UserEnumerationCheck):
        assert check.observes_throttling is True, check.__name__


# ------------------------------------------------------------- re-verification
def _high_finding(url: str) -> Finding:
    marker = "dast-xss-7f3a"
    return Finding(
        check_id="reflected-xss", title="Reflected XSS", severity=Severity.HIGH,
        confidence=0.9, cwe="CWE-79", target_url=url, param="q", location="query",
        method="GET", evidence={"verification_proof": marker},
        transaction=_tx(url + "?q=x", 200, f"<b>{marker}</b>"), verified=True,
    )


async def test_a_throttled_replay_does_not_demote_a_real_finding() -> None:
    finding = _high_finding("https://a.test/search")
    out = await reverify([finding], _Scripted(lambda p, n: _429))
    after = out[0]
    assert after.verified is True                      # left as the check reported it
    assert "reverified" not in after.evidence
    assert "throttled" in after.evidence["reverify_error"]


# ------------------------------------------------------------- API coverage baseline
async def test_a_429_baseline_is_refused_not_tested() -> None:
    op = Operation(method="GET", path="/items", url="https://api.test/items")
    coverage = await measure_api_coverage([op], _Scripted(lambda p, n: _429))
    assert coverage.endpoints[0].status == REFUSED
    assert coverage.tested == 0


async def test_a_waf_block_baseline_is_refused_not_needs_credentials() -> None:
    op = Operation(method="GET", path="/items", url="https://api.test/items")
    block = (403, {"server": "cloudflare"}, "<h1>Sorry, you have been blocked</h1>")
    coverage = await measure_api_coverage([op], _Scripted(lambda p, n: block))
    assert coverage.endpoints[0].status == REFUSED


async def test_an_ordinary_baseline_is_still_tested() -> None:
    op = Operation(method="GET", path="/items", url="https://api.test/items")
    coverage = await measure_api_coverage([op], _Scripted(lambda p, n: _ok('{"items":[]}')))
    assert coverage.endpoints[0].status == TESTED


# ------------------------------------------------------------- SQL injection
def _query_input(url: str = "https://a.test/items", name: str = "id",
                 value: str = "10") -> InjectableInput:
    return InjectableInput(url=url, method="GET", location=InputLocation.QUERY, name=name,
                           example_value=value)


async def test_sqli_reads_nothing_off_a_limiter_that_refuses_everything() -> None:
    # Baseline 429, "true" 429, "false" 503 (limit_req and limit_conn answer
    # differently): same-vs-different, exactly a boolean differential, all limiter.
    def answer(probe: ProbeRequest, n: int) -> tuple:
        value = probe.params.get("id", "")
        if "'1'='2" in value or "1=2" in value:
            return (503, {"server": "nginx"}, "<h1>503 Service Temporarily Unavailable</h1>"
                    "<hr><center>nginx</center>" * 4)
        return _429

    assert await SqlInjectionCheck().run(_query_input(), _Scripted(answer)) == []


async def test_sqli_error_is_not_cleared_by_a_throttled_balanced_quote() -> None:
    """The quote draws a SQL error; the balanced quote is answered by the limiter (no
    error in a 429 page, so it looked "cleared"); the error reproduces."""
    def answer(probe: ProbeRequest, n: int) -> tuple:
        value = probe.params.get("id", "")
        if value.endswith("''"):
            return _429
        if value.endswith("'"):
            return (500, {}, "You have an error in your SQL syntax; check the manual that "
                             "corresponds to your MySQL server version")
        return _ok("<p>item 10</p>")

    findings = await SqlInjectionCheck().run(_query_input(), _Scripted(answer))
    assert not [f for f in findings if f.evidence.get("technique") == "error-based"]


# ------------------------------------------------------------- IDOR
async def test_idor_control_answered_by_the_limiter_is_not_a_scoped_id() -> None:
    page = "<h1>Order 1001</h1>" + "<p>line item</p>" * 20
    primary = _Scripted(lambda p, n: _ok(page))
    # Secondary sees the same page for the real id, then a 429 for the control id.
    secondary = _Scripted(lambda p, n: _ok(page) if n == 1 else _429)
    inp = InjectableInput(url="https://a.test/orders", method="GET",
                          location=InputLocation.QUERY, name="order_id", example_value="1001")
    findings = await IdorCheck(secondary).run([inp], [], primary)
    assert findings == []


# ------------------------------------------------------------- authorization bypass
_SHELL = ("<!doctype html><html><head><title>App</title><script src='/_next/main.js'>"
          "</script></head><body><div id='__next'></div></body></html>")


async def test_a_waf_403_is_not_an_access_rule_to_bypass() -> None:
    # The WAF blocks /admin; /admin/ slips past it to the app. That bypassed the WAF
    # rule, not an access rule the application enforces.
    def answer(probe: ProbeRequest, n: int) -> tuple:
        path = urlsplit(probe.url).path
        if path == "/admin":
            return (403, {"server": "cloudflare"}, "<h1>Sorry, you have been blocked</h1>")
        if path == "/admin/":
            return _ok("<h1>Admin</h1>" + "<p>users and roles</p>" * 10)
        return (404, {}, "Not found")

    findings = await AuthorizationBypassCheck().run(
        [], ["https://a.test/admin"], _Scripted(answer)
    )
    assert findings == []


async def test_a_variant_that_lands_on_the_spa_shell_is_not_a_bypass() -> None:
    def answer(probe: ProbeRequest, n: int) -> tuple:
        path = urlsplit(probe.url).path
        if path == "/api/admin":
            return (403, {"content-type": "application/json"}, '{"error":"forbidden"}')
        return _ok(_SHELL)  # every other path, variants included, gets the shell

    findings = await AuthorizationBypassCheck().run(
        [], ["https://a.test/api/admin"], _Scripted(answer)
    )
    assert findings == []


async def test_a_real_bypass_on_a_host_with_real_404s_is_still_found() -> None:
    def answer(probe: ProbeRequest, n: int) -> tuple:
        path = urlsplit(probe.url).path
        if path == "/admin":
            return (403, {}, "Forbidden")
        if path == "/admin/":
            return _ok("<h1>Admin console</h1>" + "<p>manage users and roles</p>" * 10)
        return (404, {}, "Not found")

    findings = await AuthorizationBypassCheck().run(
        [], ["https://a.test/admin"], _Scripted(answer)
    )
    assert [f.check_id for f in findings] == ["authorization-bypass"]


async def test_two_identities_getting_the_spa_shell_is_not_privilege_escalation() -> None:
    shell_everywhere = _Scripted(lambda p, n: _ok(_SHELL))
    check = VerticalPrivEscCheck(_Scripted(lambda p, n: _ok(_SHELL)))
    findings = await check.run([], ["https://a.test/admin/users"], shell_everywhere)
    assert findings == []


# ------------------------------------------------------------- business logic
async def test_a_throttled_junk_control_is_not_input_validation() -> None:
    def answer(probe: ProbeRequest, n: int) -> tuple:
        value = probe.params.get("amount", "")
        return _429 if value == "notanumber" else _ok("<p>Order placed</p>")

    inp = InjectableInput(url="https://a.test/checkout", method="GET",
                          location=InputLocation.QUERY, name="amount", example_value="25")
    assert await BusinessLogicNumericCheck().run(inp, _Scripted(answer)) == []


# ------------------------------------------------------------- OTP field detection
_LOGIN_WITH_CSRF = (
    "<form method='post' action='/login'>"
    "<input type='hidden' name='csrf_token' value='4f1c9e0b7a2d6e35'>"
    "<input type='email' name='email'><input type='password' name='password'></form>"
)


@pytest.mark.parametrize("form", [
    _LOGIN_WITH_CSRF,
    "<form method='post'><input type='hidden' name='authenticity_token' value='x'>"
    "<input name='q'></form>",
    "<form method='post'><input name='shipping_option'><input name='spinner'></form>",
    "<form method='post'><input type='hidden' name='_token' value='x'>"
    "<input name='email'></form>",
], ids=["csrf_token", "rails-authenticity", "pin-inside-words", "laravel-_token"])
def test_these_are_not_otp_forms(form: str) -> None:
    assert OtpBruteForceCheck._find_otp_form("https://a.test/", form) is None


@pytest.mark.parametrize("form,field", [
    ("<form method='post'><input name='otp'></form>", "otp"),
    ("<form method='post'><input name='c' autocomplete='one-time-code'></form>", "c"),
    ("<form method='post'><input type='hidden' name='csrf_token' value='x'>"
     "<input name='verification_code'></form>", "verification_code"),
    ("<form method='post'><input name='pin'></form>", "pin"),
], ids=["otp", "one-time-code", "next-to-csrf", "pin"])
def test_these_are_otp_forms(form: str, field: str) -> None:
    found = OtpBruteForceCheck._find_otp_form("https://a.test/", form)
    assert found is not None and found[2] == field


async def test_a_login_form_with_a_csrf_token_draws_no_otp_finding() -> None:
    """The defect: ten wrong "codes" posted into csrf_token, no throttle, High finding."""
    server = _Scripted(lambda p, n: _ok(_LOGIN_WITH_CSRF) if p.method == "GET"
                       else _ok("<p>Invalid email or password.</p>"))
    assert await OtpBruteForceCheck().scan("https://a.test/", [], server) == []


# ------------------------------------------------------------- weak lockout
def _login_page(token: str, message: str = "") -> str:
    return (f"<form method='post' action='/login'><input type='hidden' name='csrf_token' "
            f"value='{token}'><input type='email' name='email'><input type='password' "
            f"name='password'></form><p>{message}</p>")


async def test_weak_lockout_fires_on_an_app_that_rotates_its_csrf_token() -> None:
    """Rotating tokens made every failed-login response "different", so the check could
    never fire on an app that does CSRF properly."""
    def answer(probe: ProbeRequest, n: int) -> tuple:
        token = f"{n * 2654435761 % 2**64:016x}"
        message = "Invalid email or password." if probe.method == "POST" else ""
        return _ok(_login_page(token, message))

    findings = await WeakLockoutCheck().scan("https://a.test/login", [], _Scripted(answer))
    assert [f.check_id for f in findings] == ["weak-lockout"]


async def test_weak_lockout_still_sees_a_counting_down_lockout() -> None:
    def answer(probe: ProbeRequest, n: int) -> tuple:
        if probe.method != "POST":
            return _ok(_login_page("a1b2c3d4e5f60718"))
        return _ok(_login_page("a1b2c3d4e5f60718", f"Invalid password. {10 - n} tries to go."))

    assert await WeakLockoutCheck().scan("https://a.test/login", [], _Scripted(answer)) == []


# ------------------------------------------------- probes that got no answer at all
class _Flaky:
    """Answers like a shell-injectable page, but drops the first ``drop`` requests
    (no response: a time-out under load)."""

    def __init__(self, drop: int) -> None:
        self.drop = drop
        self.sent = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.sent += 1
        if self.sent <= self.drop:
            return ProbeResult(probe, None, error="ReadTimeout: timed out")
        value = next(iter((probe.data or probe.params or {}).values()), "")
        import re

        m = re.search(r"echo (\w+)\$\(\((\d+)\*(\d+)\)\)(\w+)", value)
        body = f"{m.group(1)}{int(m.group(2)) * int(m.group(3))}{m.group(4)}" if m else "pong"
        return ProbeResult(probe, _tx(probe.url, 200, f"<pre>{body}</pre>"))


async def test_a_probe_that_got_no_answer_is_sent_again() -> None:
    """Under load a time-out ended the command-injection test with 'no proof', and a
    full scan missed a real one in two of four runs."""
    from detection.checks.command_injection import CommandInjectionCheck

    inp = InjectableInput(url="https://app.example.com/exec", method="POST",
                          location=InputLocation.BODY, name="ip", example_value="1.1.1.1")
    stats = ThrottleStats()
    findings = await CommandInjectionCheck().run(inp, RetryingProber(_Flaky(1), stats,
                                                                     "command-injection"))
    assert findings and stats.unanswered_retried == 1 and stats.unanswered_recovered == 1
    assert stats.unanswered_lost == 0


async def test_a_probe_still_unanswered_is_counted_against_its_check() -> None:
    stats = ThrottleStats()
    prober = RetryingProber(_Flaky(10), stats, "command-injection")
    result = await prober.send(ProbeRequest("GET", "https://app.example.com/"))
    assert not result.ok
    assert stats.unanswered_lost == 1
    assert stats.to_dict()["unanswered_by_check"] == {"command-injection": 1}


class _GoesDark:
    """Answers until ``dark_after`` requests, then drops everything (a firewall that
    started dropping the scanner's packets); answers again from ``back_at`` on."""

    def __init__(self, dark_after: int, back_at: int | None = None) -> None:
        self.dark_after, self.back_at = dark_after, back_at
        self.sent = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.sent += 1
        dark = self.sent > self.dark_after and (self.back_at is None or self.sent < self.back_at)
        if dark:
            return ProbeResult(probe, None, error="ReadTimeout: timed out")
        return ProbeResult(probe, _tx(probe.url, 200, "<p>ok</p>"))


async def test_resending_stops_when_the_target_goes_dark_and_rearms() -> None:
    """Review of PR #4: with no breaker, a target that stopped answering cost every
    probe the first wait plus the 60 s patient one, to the end of the scan."""
    server = _GoesDark(dark_after=0)
    stats = ThrottleStats()
    prober = RetryingProber(server, stats, "xss")
    for _ in range(UNANSWERED_GIVE_UP_AFTER + 4):
        await prober.send(ProbeRequest("GET", "https://a.test/"))
    # Each of the first N is sent twice; the 4 after the breaker trips go once.
    assert server.sent == UNANSWERED_GIVE_UP_AFTER * 2 + 4
    assert stats.unanswered_retried == UNANSWERED_GIVE_UP_AFTER
    assert stats.unanswered_not_resent == 4
    assert stats.unanswered_lost == UNANSWERED_GIVE_UP_AFTER + 4
    # It answers again: the breaker re-arms, and the next lost probe is resent.
    server.back_at = server.sent + 1
    assert (await prober.send(ProbeRequest("GET", "https://a.test/"))).ok
    server.back_at, server.dark_after = None, server.sent
    await prober.send(ProbeRequest("GET", "https://a.test/"))
    assert stats.unanswered_retried == UNANSWERED_GIVE_UP_AFTER + 1


async def test_an_answer_between_lost_probes_keeps_the_resend() -> None:
    """A slow page now and then (the queued-session case) never trips the breaker:
    only resends that go unanswered back to back count."""
    answers = iter([None, None, "ok"] * (UNANSWERED_GIVE_UP_AFTER + 2))

    class _Intermittent:
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            if next(answers) is None:
                return ProbeResult(probe, None, error="ReadTimeout: timed out")
            return ProbeResult(probe, _tx(probe.url, 200, "<p>ok</p>"))

    stats = ThrottleStats()
    prober = RetryingProber(_Intermittent(), stats, "xss")
    for _ in range(UNANSWERED_GIVE_UP_AFTER + 2):
        await prober.send(ProbeRequest("GET", "https://a.test/"))  # lost, resend lost
        await prober.send(ProbeRequest("GET", "https://a.test/"))  # answered
    assert stats.unanswered_not_resent == 0


async def test_a_resend_refused_by_the_rate_limiter_is_retried_and_counted() -> None:
    """Review of PR #4: the resend's 429 went straight back to the check, which read
    the limiter's page as the application's answer, and no count recorded it."""
    def answer(probe: ProbeRequest, n: int) -> tuple:
        return _429 if n == 2 else _ok()

    calls = {"n": 0}

    class _TimeoutThenScripted(_Scripted):
        async def send(self, probe: ProbeRequest) -> ProbeResult:
            calls["n"] += 1
            if calls["n"] == 1:
                self.sent.append(probe)
                return ProbeResult(probe, None, error="ReadTimeout: timed out")
            return await super().send(probe)

    server = _TimeoutThenScripted(answer)
    stats = ThrottleStats()
    result = await RetryingProber(server, stats, "sql-injection").send(
        ProbeRequest("GET", "https://a.test/"))
    assert result.transaction is not None and result.transaction.status_code == 200
    assert len(server.sent) == 3  # timed out, resent (429), retried (200)
    assert (stats.unanswered_recovered, stats.retried, stats.recovered) == (1, 1, 1)


class _OneAtATime:
    """A target that serves one session's requests one at a time (PHP's session lock)
    behind a page that hangs on a DNS lookup: a probe is answered only if it may wait
    ``queue_s`` for its turn. The command-injection proof itself takes no time."""

    def __init__(self, queue_s: float) -> None:
        self.queue_s = queue_s
        self.waits: list[float | None] = []

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        wait = probe.meta.get("timeout")
        self.waits.append(wait)
        if (wait or 15.0) < self.queue_s:
            return ProbeResult(probe, None, error="ReadTimeout: timed out")
        return await _Flaky(0).send(probe)


async def test_a_probe_queued_behind_a_slow_request_is_resent_with_a_longer_wait() -> None:
    """Regression (recall suite, 2026-12-06): a shell page that pinged a hostname-like
    payload held the session for 16 s, past the 15 s limit. Probes queued behind it
    timed out, their resend had the same 15 s, and a command injection was missed."""
    from detection.checks.command_injection import CommandInjectionCheck
    from detection.retry import UNANSWERED_RESEND_TIMEOUT_S

    inp = InjectableInput(url="https://app.example.com/exec", method="POST",
                          location=InputLocation.BODY, name="ip", example_value="1.1.1.1")
    target = _OneAtATime(queue_s=20.0)
    stats = ThrottleStats()
    findings = await CommandInjectionCheck().run(
        inp, RetryingProber(target, stats, "command-injection"))
    assert findings and stats.unanswered_lost == 0
    assert target.waits[0] is None  # the first send keeps the engine's own limit
    assert UNANSWERED_RESEND_TIMEOUT_S in target.waits


@respx.mock
async def test_the_executor_gives_a_probe_its_own_longer_wait(manager) -> None:  # type: ignore[no-untyped-def]
    from scanner.executor import Executor
    from scanner.http_engine import GuardedHttpEngine

    manager.authorize("app.example.com", authorized_by="t")
    seen: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.extensions["timeout"]["read"])
        return httpx.Response(200, text="ok")

    respx.route(host="app.example.com").mock(side_effect=handler)
    async with GuardedHttpEngine(manager) as engine:
        executor = Executor(engine)
        await executor.send(ProbeRequest("GET", "https://app.example.com/a"))
        await executor.send(ProbeRequest("GET", "https://app.example.com/a",
                                         meta={"timeout": 60.0}))
    assert seen == [15.0, 60.0]


async def test_a_scope_refusal_is_never_sent_again() -> None:
    class Refusing:
        sent = 0

        async def send(self, probe: ProbeRequest) -> ProbeResult:
            Refusing.sent += 1
            return ProbeResult(probe, None, error="OutOfScopeError: host_not_in_scope")

    stats = ThrottleStats()
    await RetryingProber(Refusing(), stats, "x").send(ProbeRequest("GET", "https://x.test/"))
    assert Refusing.sent == 1 and stats.unanswered_retried == 0


def test_unanswered_probes_are_named_in_the_coverage_notes() -> None:
    from api.state import AppState

    state = AppState(audit_path=None)
    record = state.create_scan("https://app.example.com/")
    record.throttle_stats = {"lost": 0, "recovered": 0, "unanswered_lost": 3,
                             "unanswered_by_check": {"command-injection": 2, "sql-injection": 1}}
    note = next(w for w in state.coverage_warnings(record) if "got no answer" in w)
    assert "command-injection (2)" in note and "'not tested', not 'secure'" in note
    assert "60-second wait" in note
    assert "were not sent again" not in note


def test_the_coverage_note_says_when_resending_stopped() -> None:
    from api.state import AppState

    state = AppState(audit_path=None)
    record = state.create_scan("https://app.example.com/")
    record.throttle_stats = {"unanswered_lost": 9, "unanswered_not_resent": 4,
                             "unanswered_by_check": {"xss": 9}}
    note = next(w for w in state.coverage_warnings(record) if "got no answer" in w)
    assert (f"4 of them were not sent again: after {UNANSWERED_GIVE_UP_AFTER} resends in a "
            "row") in note


async def test_a_probe_meant_to_be_slow_is_not_sent_again() -> None:
    """A time-based payload that makes the database sleep past the time-out gets no
    answer by design; resending it doubled the wait (680 re-sends in one scan)."""
    from scanner.transport import expecting_delay

    flaky = _Flaky(10)
    stats = ThrottleStats()
    await RetryingProber(flaky, stats, "sql-injection").send(
        expecting_delay(ProbeRequest("GET", "https://app.example.com/?id=1")))
    assert flaky.sent == 1 and stats.unanswered_retried == 0 and stats.unanswered_lost == 0


async def test_an_error_raised_before_sending_is_not_sent_again() -> None:
    """An illegal header value never reaches the target: re-sending changes nothing."""
    class Refused:
        sent = 0

        async def send(self, probe: ProbeRequest) -> ProbeResult:
            Refused.sent += 1
            return ProbeResult(probe, None, error="LocalProtocolError: Illegal header value")

    stats = ThrottleStats()
    await RetryingProber(Refused(), stats, "x").send(ProbeRequest("GET", "https://x.test/"))
    assert Refused.sent == 1 and stats.unanswered_retried == 0


def test_an_injected_header_value_is_sent_without_surrounding_whitespace() -> None:
    """" UNION SELECT …" into an empty Referer was refused by the HTTP client and
    never sent: sixty SQL-injection probes per page."""
    import httpx

    from scanner.transport import mutate

    inp = InjectableInput(url="https://app.example.com/", method="GET",
                          location=InputLocation.HEADER, name="Referer", example_value="")
    probe = mutate(inp, " UNION SELECT CONCAT('a','b')-- -")
    assert probe.headers == {"Referer": "UNION SELECT CONCAT('a','b')-- -"}
    httpx.Request("GET", probe.url, headers=probe.headers)  # a legal header value
