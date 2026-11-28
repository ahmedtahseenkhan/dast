"""Session-identifier predictability / entropy / lifetime site check."""

from __future__ import annotations

import base64
import json

import pytest

from detection.checks import SessionTokenQualityCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

_BASE = "https://app.example.com/"
_ENDPOINTS = [_BASE + p for p in ("p1", "p2", "p3")]  # 4 requests total with the root


class _Server:
    """Issues a session cookie decided per request by ``cookie_fn(n) -> setcookie|None``."""

    def __init__(self, cookie_fn) -> None:
        self._cookie_fn = cookie_fn
        self._n = 0

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self._n += 1
        setcookie = self._cookie_fn(self._n)
        headers = {"set-cookie": setcookie} if setcookie else {}
        tx = HttpTransaction("GET", probe.url, 200, headers, "<html>ok</html>", 1.0)
        return ProbeResult(probe, tx)


async def _run(cookie_fn, endpoints=None, *, fresh=True) -> list:
    # ``_Server`` issues a cookie per request, i.e. it already behaves like a stream of
    # independent sessions — which is exactly a fresh-session prober. The predictability
    # verdicts (reused / sequential) are only valid across independent sessions, so they
    # are proven only when a fresh-session prober is supplied; ``fresh=False`` models the
    # scan's own reused session, where those verdicts must stay silent.
    server = _Server(cookie_fn)
    eps = _ENDPOINTS if endpoints is None else endpoints
    check = SessionTokenQualityCheck(fresh_prober=server if fresh else None)
    return await check.scan(_BASE, eps, server)


def _by_id(findings, check_id):
    return [f for f in findings if f.check_id == check_id]


async def test_reused_session_id_is_proven_predictable() -> None:
    findings = _by_id(await _run(lambda _n: "sessionid=SAME_SESSION_VALUE_0001; Path=/"),
                      "session-token-entropy")
    assert findings, "expected a predictable-session finding"
    f = findings[0]
    assert f.cwe == "CWE-330"
    assert f.evidence["issue"] == "reused"
    assert f.verified is True
    assert f.severity.value == "high"


async def test_sequential_session_id_is_proven_predictable() -> None:
    findings = _by_id(
        await _run(lambda n: f"sessionid={1000 + n}; Path=/"), "session-token-entropy"
    )
    assert findings and findings[0].evidence["issue"] == "sequential"
    assert findings[0].verified is True


async def test_low_entropy_session_id_reported_inferentially() -> None:
    findings = _by_id(await _run(lambda n: f"sessionid=ab{n:02d}; Path=/"), "session-token-entropy")
    assert findings and findings[0].evidence["issue"] == "low-entropy"
    assert findings[0].verified is False


async def test_strong_random_session_id_is_quiet() -> None:
    tokens = [
        "Zk7Qw3Vx9Lp2Rn8Ty4Bc6Df0Gh1Jm5Ns",
        "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv",
        "Wx2Yz3A4b5C6d7E8f9G0h1I2j3K4l5M6n",
        "P9o8I7u6Y5t4R3e2W1q0Z9x8C7v6B5n4M",
        "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J",
    ]  # at least _FRESH_SESSIONS distinct values, so none repeats across the sessions
    findings = await _run(lambda n: f"sessionid={tokens[(n - 1) % len(tokens)]}; Path=/")
    assert findings == []


async def test_over_long_lifetime_flagged() -> None:
    strong = "Zk7Qw3Vx9Lp2Rn8Ty4Bc6Df0Gh1Jm5Ns"
    findings = _by_id(
        await _run(lambda n: f"sessionid={strong}{n}; Max-Age=2592000; Path=/"),
        "session-token-expiry",
    )
    assert findings, "expected an over-long-lifetime finding"
    f = findings[0]
    assert f.cwe == "CWE-613"
    assert f.verified is False
    assert f.evidence["max_age_seconds"] == 2592000


async def test_jwt_session_without_exp_flagged_for_expiry() -> None:
    def _jwt(n):
        h = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(json.dumps({"sub": n}).encode()).rstrip(b"=").decode()
        return f"{h}.{p}.{'s' * 24}"

    findings = _by_id(
        await _run(lambda n: f"sessionid={_jwt(n)}; Path=/"), "session-token-expiry"
    )
    assert findings and findings[0].evidence["jwt_without_exp"] is True


async def test_no_session_cookie_is_quiet() -> None:
    assert await _run(lambda _n: None) == []


async def test_short_tokens_judged_on_intrinsic_entropy() -> None:
    # Distinct but short identifiers (not a reused or numeric-sequential generator):
    # judged on intrinsic entropy, reported inferentially.
    findings = _by_id(await _run(lambda n: f"sessionid=ab{n}; Path=/"),
                      "session-token-entropy")
    assert findings and findings[0].evidence["issue"] == "low-entropy"
    assert findings[0].verified is False


async def test_reused_id_in_one_session_is_not_predictability() -> None:
    # The shaheenom.com false positive: without a fresh-session prober the scan reads
    # its own single session, which returns the same (strong, 40-char) identifier on
    # every request. That is not reuse across sessions, so nothing is reported.
    laravel = "Zk7Qw3Vx9Lp2Rn8Ty4Bc6Df0Gh1Jm5NsAb3Cd4E"  # 40 random chars, like Laravel
    findings = _by_id(
        await _run(lambda _n: f"laravel_session={laravel}; Path=/", fresh=False),
        "session-token-entropy",
    )
    assert findings == []


async def test_same_set_cookie_twice_in_one_response_is_not_reuse() -> None:
    # PHP often sends one session's Set-Cookie twice in the same response (DVWA does:
    # httpx joins them with ", "). Counted twice, each fresh session looked like an id
    # "reused across sessions" — a verified Medium on unique 128-bit ids (recall scan of
    # DVWA, 2026-11-28). One identifier per session.
    import secrets

    def doubled(_n: int) -> str:
        sid = secrets.token_hex(13)
        return f"PHPSESSID={sid}; path=/, PHPSESSID={sid}; path=/"

    assert _by_id(await _run(doubled), "session-token-entropy") == []


async def test_reuse_across_sessions_still_proven_when_doubled() -> None:
    same = "PHPSESSID=ab12cd34ef56ab12cd34ef56; path=/"
    findings = _by_id(await _run(lambda _n: f"{same}, {same}"), "session-token-entropy")
    assert findings and findings[0].evidence["issue"] == "reused"


# ---------------------------------------------------- ids issued while the app is used
def test_a_session_id_that_counts_up_is_predictable() -> None:
    # DVWA's dvwaSession: issued by a form POST, 1, 2, 3 … (recall suite, 2026-11-28).
    from detection.checks.session_token_quality import counting_session_ids

    found = counting_session_ids({"dvwaSession": ["1", "2", "3", "4"]}, _BASE)
    assert len(found) == 1
    f = found[0]
    assert f.param == "dvwaSession" and f.evidence["issue"] == "sequential"
    assert f.verified is True and f.severity.value == "high"


@pytest.mark.parametrize("values", [
    ["7"],                                    # one id, seen once
    ["7", "7", "7"],                          # one session's id, re-observed
    ["12", "40000"],                          # two values prove no pattern
    ["Zk7Qw3Vx9Lp2Rn8T", "Ab1Cd2Ef3Gh4Ij5K", "Wx2Yz3A4b5C6d7E8"],  # random
    ["100", "90", "80"],                      # not rising
    ["1000", "50000", "900000"],              # large jumps: not a counter
])
def test_no_counter_no_finding(values) -> None:  # type: ignore[no-untyped-def]
    from detection.checks.session_token_quality import counting_session_ids

    assert counting_session_ids({"sid": values}, _BASE) == []


def test_the_engine_keeps_issued_session_ids_in_order() -> None:
    import httpx

    from scanner.http_engine.engine import GuardedHttpEngine
    from scanner.scope import ScopeConfig, ScopeManager

    engine = GuardedHttpEngine(ScopeManager(ScopeConfig(rules=())))
    for n in ("1", "1", "2", "3"):
        engine._record_issued_cookies(httpx.Response(200, headers=[
            ("set-cookie", f"dvwaSession={n}; path=/"), ("set-cookie", "security=low")]))
    assert engine.issued_session_cookies == {"dvwaSession": ["1", "2", "3"]}
