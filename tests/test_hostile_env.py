"""Layer-1 of the testing plan: no false positives when something other than the
application answers (a CDN error page, a rate limiter, a WAF block, a bot challenge, a
catch-all SPA shell). A finding on any of these is a false positive by construction —
the app underneath is hardened and clean, and the intermediary is not the app.

Paired with a sanity check that the clean app, probed directly, is genuinely clean, so
"zero findings" means the checks ran and found nothing, not that nothing ran.
"""

from __future__ import annotations

import pytest

from detection.orchestrator import build_default_engine
from scanner.transport import ProbeRequest
from tests.hostile_env import (
    _HARDENED_HEADERS,
    ENDPOINTS,
    ENVIRONMENTS,
    INPUTS,
    THROTTLE_ABSENCE_FINDINGS,
    AuthApp,
    CdnEdgeErrors,
    CleanApp,
    RateLimited,
    RefusesFirstAttempt,
    WafBlocks,
    _tx,
    destructive_findings,
    findings_in,
)

#: Environments with a limiter that refuses bursts. Behind these, nothing may say the
#: app is unthrottled.
_THROTTLING_ENVIRONMENTS = {"rate-limited", "rate-limited-alternate", "rate-limited-always"}
#: True of the clean app once destructive checks run: it really does not rate-limit
#: its API, and the login wall really has no lockout. Not false positives.
_TRUE_WITHOUT_A_LIMITER = {"missing-rate-limiting", "weak-lockout"}


@pytest.mark.parametrize("destructive", [False, True], ids=["default", "destructive"])
@pytest.mark.parametrize("environment", sorted(ENVIRONMENTS))
async def test_no_false_positives(environment: str, destructive: bool) -> None:
    findings = await findings_in(environment, destructive=destructive)
    if destructive and environment not in _THROTTLING_ENVIRONMENTS:
        findings = [f for f in findings if f.check_id not in _TRUE_WITHOUT_A_LIMITER]
    assert findings == [], (
        f"{environment}: {len(findings)} false positive(s): "
        + ", ".join(sorted({f"{f.check_id}({f.severity})" for f in findings}))
    )


class _LeaksEnvFile(CleanApp):
    """The clean app with one real mistake: its .env file is served from the web root."""

    def respond(self, probe: ProbeRequest):  # type: ignore[no-untyped-def]
        from urllib.parse import urlsplit

        if (urlsplit(probe.url).path or "/") == "/.env":
            return _tx("GET", probe.url, 200,
                       {**_HARDENED_HEADERS, "content-type": "text/plain"},
                       "APP_ENV=production\nDB_HOST=db.internal\nDB_PASSWORD=s3cr3t-value\n"
                       "SECRET_KEY=9f8e7d6c5b4a\n")
        return super().respond(probe)


@pytest.mark.parametrize("wrap", ["plain", "behind-cloudflare", "behind-waf"])
async def test_real_exposure_still_found_behind_intermediaries(wrap: str) -> None:
    """The gates must only silence intermediaries, never the application. A genuinely
    exposed .env is reported whether the app is reached directly or through a CDN/WAF
    that lets the request through."""
    app = _LeaksEnvFile()
    prober = {"plain": app, "behind-cloudflare": CdnEdgeErrors(app),
              "behind-waf": WafBlocks(app)}[wrap]
    findings = await build_default_engine().run(prober, list(INPUTS), list(ENDPOINTS))
    exposed = [f for f in findings if f.check_id == "sensitive-file-exposure"]
    assert exposed, f"{wrap}: the exposed .env was missed"
    assert any(f.target_url.endswith("/.env") for f in exposed)


# ------------------------------------------- rate limiting: the false-negative side
async def test_refused_probes_are_retried_and_the_exposure_found() -> None:
    """A limiter that refuses each request's first attempt: without a retry every probe
    is lost and the exposed .env is missed. With one retry it is found, and the scan
    can say that nothing was lost."""
    limiter = RefusesFirstAttempt(_LeaksEnvFile())
    engine = build_default_engine()
    findings = await engine.run(limiter, list(INPUTS), list(ENDPOINTS))
    assert any(f.check_id == "sensitive-file-exposure" and f.target_url.endswith("/.env")
               for f in findings), "the exposed .env was missed behind the limiter"
    stats = engine.throttle_stats
    assert stats.retried == limiter.refused > 0
    assert stats.recovered == stats.retried and stats.lost == 0


async def test_without_the_retry_that_exposure_is_lost(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Proves the retry is what recovered it, so the test above has teeth."""
    import detection.retry as retry

    monkeypatch.setattr(retry, "RETRY_STATUSES", frozenset())
    findings = await build_default_engine().run(
        RefusesFirstAttempt(_LeaksEnvFile()), list(INPUTS), list(ENDPOINTS)
    )
    assert not any(f.check_id == "sensitive-file-exposure" for f in findings)


async def test_probes_still_refused_are_counted_per_check() -> None:
    """A limiter that refuses everything: nothing is recoverable, every loss is counted
    against the check that lost it, and the circuit breaker stops the doubled requests."""
    from detection.retry import GIVE_UP_AFTER

    limiter = RateLimited(every=1)
    engine = build_default_engine()
    assert await engine.run(limiter, list(INPUTS), list(ENDPOINTS)) == []
    stats = engine.throttle_stats
    assert stats.recovered == 0 and stats.lost > 0
    assert stats.retried == GIVE_UP_AFTER  # then it stopped resending
    assert sum(stats.lost_by_check.values()) == stats.lost
    assert "passive" in stats.lost_by_check and "sensitive-file-exposure" in stats.lost_by_check


# ------------------------------ rate limiting: checks that look for the limiter itself
async def test_throttling_checks_report_an_unthrottled_app() -> None:
    """Positive control: with nothing in front of it, the auth app's missing lockout
    and rate limits are reported. Without this the test below could pass by the
    checks never finding the forms."""
    found = {f.check_id for f in await destructive_findings(AuthApp())}
    assert {"weak-lockout", "missing-rate-limiting", "password-reset-rate-limit"} <= found
    assert found <= THROTTLE_ABSENCE_FINDINGS, found - THROTTLE_ABSENCE_FINDINGS


@pytest.mark.parametrize("every", [2, 3])
async def test_retries_never_hide_a_rate_limiter_from_the_checks_looking_for_it(
    every: int,
) -> None:
    """The same app behind a limiter. A check that reports the *absence* of throttling
    must see the 429s. If one of them were handed the retrying prober, the retry would
    turn every refusal into a success and it would report "no rate limiting" here."""
    findings = await destructive_findings(RateLimited(AuthApp(), every=every))
    assert findings == [], sorted({f.check_id for f in findings})


async def test_guardrail_fails_when_a_check_forgets_to_opt_out(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from detection.checks.rate_limit import ApiRateLimitCheck

    monkeypatch.setattr(ApiRateLimitCheck, "observes_throttling", False)
    findings = await destructive_findings(RateLimited(AuthApp(), every=2))
    assert "missing-rate-limiting" in {f.check_id for f in findings}
