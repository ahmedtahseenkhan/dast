"""Site check: missing API rate limiting / throttling (CWE-770).

DESTRUCTIVE — sends a bounded burst of requests, which increases load and (for a login
or OTP endpoint) counts as attempts, so it runs only when a scan opts into destructive
checks. Fires a short sequential burst at a representative endpoint and reports when
none of the responses were throttled (no 429, no Retry-After / rate-limit headers) —
evidence that automation and brute-force are unimpeded.

Complements the login-specific :class:`WeakLockoutCheck`; this covers general API
endpoints.

A limit that *is* there is then asked whom it counts: a limiter keyed on the client's
own ``X-Forwarded-For`` lets every request claim a new address. A contracts API took
the first value a client sent as its IP, so every rate limit could be bypassed and the
faked address went into its audit log (owner review, 2026-11-23). Proven with controls:
without the header the endpoint stays throttled before and after; with a different
spoofed address each time, the requests go through.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from scanner.transport import Prober, ProbeRequest

from ..cvss import CREDENTIAL_ATTACK_ENABLER, MISSING_RATE_LIMIT
from ..engine import Finding, Severity
from .base import SiteCheck

_BURST = 15
#: Addresses from the documentation ranges (RFC 5737), so a target's logs show plainly
#: that the values were invented by a test.
_SPOOFED = tuple(f"203.0.113.{n}" for n in range(10, 15))
_THROTTLE_HEADERS = ("retry-after", "x-ratelimit-remaining", "x-rate-limit-remaining",
                     "ratelimit-remaining", "x-ratelimit-limit")


class ApiRateLimitCheck(SiteCheck):
    check_id = "missing-rate-limiting"
    name = "Missing API rate limiting"
    cwe = "CWE-770"
    owasp = "API4:2023 Unrestricted Resource Consumption"
    severity = Severity.LOW
    cvss = MISSING_RATE_LIMIT
    observes_throttling = True  # its finding is that a burst drew no 429

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        target = self._pick_endpoint(base_url, endpoints)
        statuses: list[int] = []
        throttled = False
        for _ in range(_BURST):
            res = await prober.send(ProbeRequest("GET", target))
            if not res.ok or res.transaction is None:
                continue
            tx = res.transaction
            statuses.append(tx.status_code)
            if tx.status_code == 429 or any(h in tx.response_headers for h in _THROTTLE_HEADERS):
                throttled = True
                break
        if throttled:
            bypass = await self._spoofed_client_bypass(target, prober)
            return [bypass] if bypass is not None else []
        # Report only if we actually got a burst of successful, unthrottled responses.
        ok = [s for s in statuses if s < 400]
        if len(ok) < _BURST:
            return []
        return [
            Finding(
                check_id=self.check_id,
                title="No rate limiting observed on repeated requests",
                severity=Severity.LOW,
                confidence=0.6,
                cwe=self.cwe,
                cvss=MISSING_RATE_LIMIT,
                target_url=target,
                location="endpoint",
                method="GET",
                owasp=self.owasp,
                evidence={
                    "requests_sent": len(statuses),
                    "all_succeeded": len(ok),
                    "throttled": throttled,
                    "note": f"{len(ok)} rapid requests all succeeded with no 429 or "
                    "rate-limit headers; brute-force and scraping are unthrottled.",
                    "verification": "A bounded burst drew no throttle; confirm no limit "
                    "sits above it (longer burst, or the operator's gateway config).",
                },
                remediation=(
                    "Apply per-client rate limiting and quotas at the edge/gateway, return "
                    "429 with Retry-After when exceeded, and add stricter limits on "
                    "authentication and OTP endpoints."
                ),
                verified=False,
            )
        ]

    async def _spoofed_client_bypass(self, target: str, prober: Prober) -> Finding | None:
        """The throttle lifted for requests that each claim a new X-Forwarded-For,
        while the same endpoint stays throttled without it, before and after."""

        async def status(headers: dict[str, str] | None = None) -> int | None:
            res = await prober.send(ProbeRequest("GET", target, headers=headers or {}))
            return res.transaction.status_code if res.ok and res.transaction else None

        if await status() != 429:
            return None  # the limiter is not holding: nothing to bypass
        spoofed = [await status({"X-Forwarded-For": ip}) for ip in _SPOOFED]
        through = [s for s in spoofed if s is not None and s < 400]
        if len(through) < len(_SPOOFED) - 1 or await status() != 429:
            return None  # still limited, or the window simply expired
        return Finding(
            check_id=self.check_id,
            title="Rate limit bypassed with a client-supplied X-Forwarded-For",
            severity=Severity.MEDIUM,
            confidence=0.85,
            cwe=self.cwe,
            cvss=CREDENTIAL_ATTACK_ENABLER,
            target_url=target,
            location="header",
            method="GET",
            owasp=self.owasp,
            param="X-Forwarded-For",
            subject="x-forwarded-for",
            evidence={
                "throttled_status": 429,
                "spoofed_addresses": list(_SPOOFED),
                "spoofed_statuses": spoofed,
                "note": "Throttled with 429, the endpoint served each request that claimed "
                "a different X-Forwarded-For, and was still throttled without the header "
                "before and after. The limiter counts the address the client states, so "
                "any client can reset it — and the same value is likely what the "
                "application logs as the caller's IP.",
            },
            remediation=(
                "Key rate limits on the connection's peer address, or on X-Forwarded-For "
                "only as rewritten by your own proxy (trust exactly the hops you run, "
                "and take the address they appended, not the first one). Never use a "
                "client-supplied address for limits, audit logs or signatures."
            ),
            verified=True,  # demonstrated with controls on both sides
        )

    @staticmethod
    def _pick_endpoint(base_url: str, endpoints: list[str]) -> str:
        # Prefer a non-root endpoint (more likely a dynamic handler than a static index).
        for url in endpoints:
            if urlsplit(url).path not in ("", "/"):
                return url
        return base_url
