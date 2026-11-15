"""Site check: missing API rate limiting / throttling (CWE-770).

DESTRUCTIVE — sends a bounded burst of requests, which increases load and (for a login
or OTP endpoint) counts as attempts, so it runs only when a scan opts into destructive
checks. Fires a short sequential burst at a representative endpoint and reports when
none of the responses were throttled (no 429, no Retry-After / rate-limit headers) —
evidence that automation and brute-force are unimpeded.

Complements the login-specific :class:`WeakLockoutCheck`; this covers general API
endpoints.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from scanner.transport import Prober, ProbeRequest

from ..cvss import MISSING_RATE_LIMIT
from ..engine import Finding, Severity
from .base import SiteCheck

_BURST = 15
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
        # Report only if we actually got a burst of successful, unthrottled responses.
        ok = [s for s in statuses if s < 400]
        if throttled or len(ok) < _BURST:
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

    @staticmethod
    def _pick_endpoint(base_url: str, endpoints: list[str]) -> str:
        # Prefer a non-root endpoint (more likely a dynamic handler than a static index).
        for url in endpoints:
            if urlsplit(url).path not in ("", "/"):
                return url
        return base_url
