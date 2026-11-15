"""Password-reset timing enumeration + reset-token quality sub-checks (CWE-640)."""

from __future__ import annotations

import base64
import json

from detection.checks.password_reset import PasswordResetAbuseCheck
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

_BASE = "https://app.example.com/"
_FORM = (
    "<html><body><form method='post' action='/password/reset'>"
    "<input type='email' name='email'><button>Send reset link</button></form></body></html>"
)


class _ResetServer:
    """Serves the reset form on GET and a configurable POST response.

    ``responder(email, headers) -> (status, body, response_headers, elapsed_ms)``.
    """

    def __init__(self, responder) -> None:
        self._responder = responder

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        if probe.method == "GET":
            return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, {}, _FORM, 1.0))
        status, body, headers, elapsed = self._responder(
            probe.data.get("email", ""), probe.headers
        )
        tx = HttpTransaction("POST", probe.url, status, headers, body, elapsed)
        return ProbeResult(probe, tx)


async def _run(responder) -> list:
    return await PasswordResetAbuseCheck().scan(_BASE, [], _ResetServer(responder))


def _by_subtype(findings, subtype):
    return [f for f in findings if f.evidence.get("subtype") == subtype]


# --------------------------------------------------------------------- timing
async def test_timing_enumeration_flagged_on_clean_separation() -> None:
    # Existing account is consistently slower (sends the real email); identical bodies
    # so only the *timing* differential distinguishes them.
    def responder(email, _headers):
        elapsed = 320.0 if email.lower().startswith("admin@") else 15.0
        return 200, "If an account exists, a reset link has been sent.", {}, elapsed

    findings = _by_subtype(await _run(responder), "timing")
    assert findings, "expected a timing enumeration finding"
    f = findings[0]
    assert f.check_id == "password-reset-timing"
    assert f.cwe == "CWE-640"
    # Timing is an inference, never a single response that shows it.
    assert f.verified is False and f.provenance == "inferred"
    assert f.evidence["existing_email_probed"] == "admin@app.example.com"
    assert f.evidence["delta_ms"] >= 120.0


async def test_timing_not_flagged_when_uniform() -> None:
    # Every response takes the same time → no timing signal.
    def responder(_email, _headers):
        return 200, "If an account exists, a reset link has been sent.", {}, 30.0

    assert _by_subtype(await _run(responder), "timing") == []


async def test_timing_not_flagged_on_overlapping_jitter() -> None:
    # Existing is slower on average but the ranges overlap → not a clean signal.
    calls = {"n": 0}

    def responder(email, _headers):
        calls["n"] += 1
        if email.lower().startswith("admin@"):
            return 200, "sent", {}, 100.0 + (calls["n"] % 3) * 50  # 100..200
        return 200, "sent", {}, 90.0 + (calls["n"] % 3) * 50  # 90..190 — overlaps

    assert _by_subtype(await _run(responder), "timing") == []


async def test_latency_that_rises_during_the_run_is_not_an_account_signal() -> None:
    # Every request is 100 ms slower than the last, whatever the address: the
    # engine's backoff or a tiring target. Sampled one group after the other, the
    # groups never overlapped and this was reported, verified (checks-auth-session.md).
    calls = {"n": 0}

    def responder(_email, _headers):
        calls["n"] += 1
        return 200, "sent", {}, 20.0 + 100.0 * calls["n"]

    assert _by_subtype(await _run(responder), "timing") == []


async def test_the_two_groups_are_sampled_alternately_in_swapped_order() -> None:
    import detection.checks._timing as timing

    order: list[str] = []

    def sampler(name: str, ms: float):  # type: ignore[no-untyped-def]
        async def take() -> float:
            order.append(name)
            return ms
        return take

    a, b = await timing.interleaved(sampler("a", 300.0), sampler("b", 20.0), 4)
    assert order == ["a", "b", "b", "a", "a", "b", "b", "a"]
    assert (a, b) == ([300.0] * 4, [20.0] * 4)
    assert timing.separated(a, b, 120.0)
    # A ramp that shifts both members of each pair together is no separation.
    assert not timing.separated([0, 300, 400, 700], [100, 200, 500, 600], 120.0)


# -------------------------------------------------------------- token quality
def _reflect(token: str) -> str:
    return f"A reset link was emailed: https://app.example.com/reset?token={token}"


async def test_reused_token_is_proven_predictable() -> None:
    def responder(_email, _headers):
        return 200, _reflect("STATIC_TOKEN_1234567890abcdef"), {}, 1.0

    f = _by_subtype(await _run(responder), "token-quality")[0]
    assert f.check_id == "password-reset-token-quality"
    assert f.evidence["issue"] == "static"
    assert f.verified is True
    assert f.severity.value == "high"


async def test_sequential_token_is_proven_predictable() -> None:
    seq = {"n": 1000}

    def responder(_email, _headers):
        seq["n"] += 1
        return 200, _reflect(str(seq["n"])), {}, 1.0

    f = _by_subtype(await _run(responder), "token-quality")[0]
    assert f.evidence["issue"] == "sequential"
    assert f.verified is True


async def test_low_entropy_token_reported_inferentially() -> None:
    short = {"n": 0}

    def responder(_email, _headers):
        short["n"] += 1
        return 200, _reflect(f"ab{short['n']:02d}"), {}, 1.0  # 4 chars, distinct

    f = _by_subtype(await _run(responder), "token-quality")[0]
    assert f.evidence["issue"] == "low-entropy"
    assert f.verified is False
    assert "verification" in f.evidence


async def test_jwt_reset_token_without_exp_flagged() -> None:
    def _jwt(n):
        h = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(json.dumps({"sub": n}).encode()).rstrip(b"=").decode()
        return f"{h}.{p}.{'s' * 20}"

    seq = {"n": 0}

    def responder(_email, _headers):
        seq["n"] += 1
        return 200, _reflect(_jwt(seq["n"])), {}, 1.0

    f = _by_subtype(await _run(responder), "token-quality")[0]
    assert f.evidence["issue"] == "no-expiry"
    assert f.verified is False


async def test_strong_token_yields_no_token_finding() -> None:
    seq = {"n": 0}

    def responder(_email, _headers):
        seq["n"] += 1
        # Long, high-entropy, unique per request.
        return 200, _reflect(f"{seq['n']}Zk7Qw3Vx9Lp2Rn8Ty4Bc6Df0Gh1Jm5"), {}, 1.0

    assert _by_subtype(await _run(responder), "token-quality") == []


async def test_no_reflected_token_is_quiet() -> None:
    def responder(_email, _headers):
        return 200, "If an account exists, a reset link has been sent.", {}, 1.0

    assert _by_subtype(await _run(responder), "token-quality") == []
