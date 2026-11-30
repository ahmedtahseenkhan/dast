"""Flow checks: client-side storage secrets (#74) and postMessage origin validation
(#76). Both need a real browser, so they drive the injected :class:`ClientRenderer`
(the Playwright renderer in dynamic mode) and are no-ops without one — exactly like
the DOM-XSS check.

  * **#74 Sensitive data in client storage (WSTG-CLNT-12, CWE-922)** — after the page
    loads (authenticated, if the scan is), read ``localStorage``/``sessionStorage`` and
    run the *existing* secret/PII patterns over the values. Reusing
    ``SensitiveDataExposureCheck`` means the same precise, low-false-positive matchers
    (provider-prefixed keys, PEM armour, JWTs, Luhn-valid PANs) rather than new ones.

  * **#76 postMessage without origin validation (WSTG-CLNT-13, CWE-345)** — the
    renderer dispatches a ``postMessage`` from a foreign origin carrying a payload that
    calls a unique sentinel if the page's handler acts on it (writes to a sink) without
    checking ``event.origin``. A fired sentinel is browser-confirmed proof.
"""

from __future__ import annotations

import uuid
from typing import Protocol, runtime_checkable

from scanner.crawler.dom_probe import FOREIGN_ORIGIN
from scanner.inputs import canonical_endpoint
from scanner.transport import HttpTransaction, Prober

from ..cvss import SCRIPT_READABLE_SECRET, CvssMetrics, Impact, Scope, UserInteraction
from ..engine import Finding, Severity
from ._browser import TargetMemo, run_targets
from .base import FlowCheck
from .dom_xss import renders_page
from .info_disclosure import SensitiveDataExposureCheck

_MAX_TARGETS = 30

# postMessage abuse: cross-origin, needs the victim to have the page open.
_POSTMESSAGE_CVSS = CvssMetrics(
    user_interaction=UserInteraction.REQUIRED,
    scope=Scope.CHANGED,
    confidentiality=Impact.LOW,
    integrity=Impact.LOW,
)


@runtime_checkable
class ClientRenderer(Protocol):
    async def read_storage(self, url: str) -> dict[str, str]:
        """Load ``url`` in a browser and return a flat map of local/sessionStorage
        entries (``"local:key"`` / ``"session:key"`` → value)."""
        ...

    async def probe_postmessage(self, url: str, sentinel: str) -> bool:
        """Load ``url``, dispatch a cross-origin postMessage whose payload calls the
        sentinel binding, and return True iff the page's handler fired it."""
        ...


def _endpoints(endpoints: list[str], renderer: object = None) -> list[str]:
    seen: list[str] = []
    for url in endpoints:
        if not renders_page(renderer, url):
            continue
        canon = canonical_endpoint(url)
        if canon not in seen:
            seen.append(canon)
        if len(seen) >= _MAX_TARGETS:
            break
    return seen


class ClientStorageCheck(FlowCheck):
    check_id = "sensitive-data-in-client-storage"
    name = "Sensitive data in client-side storage"
    cwe = "CWE-922"
    owasp = "A04:2021 Insecure Design"
    severity = Severity.MEDIUM
    cvss = SCRIPT_READABLE_SECRET

    def __init__(self, renderer: ClientRenderer | None = None) -> None:
        self._renderer = renderer
        self._secrets = SensitiveDataExposureCheck()
        self._memo = TargetMemo()

    async def run(
        self, inputs: list, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del inputs
        if self._renderer is None or not hasattr(self._renderer, "read_storage"):
            return []
        renderer = self._renderer
        findings: list[Finding] = []
        # A few pages at a time, within the scan's limits (detection/checks/_browser.py).
        results, _ = await run_targets(
            [(url, lambda u=url: renderer.read_storage(u))
             for url in _endpoints(endpoints, renderer)],
            prober, self._memo)
        for url, storage in results:
            if not storage:  # None: a render error is just "no data"
                continue
            # Reuse the proven secret/PII matchers by scanning the stored values as if
            # they were a response body.
            blob = "\n".join(f"{k}={v}" for k, v in storage.items())
            synthetic = HttpTransaction("GET", url, 200, {}, blob, 0.0)
            for hit in self._secrets.inspect(synthetic):
                findings.append(
                    Finding(
                        check_id=self.check_id,
                        title="Secret or PII stored in client-side storage",
                        severity=hit.severity,
                        confidence=hit.confidence,
                        cwe=self.cwe,
                        cvss=self.cvss,
                        target_url=url,
                        location="client-storage",
                        method="GET",
                        owasp=self.owasp,
                        evidence={
                            # Which matcher fired: two kinds of secret in one page's
                            # storage are two findings, not one (aggregation subject).
                            "matched": hit.title,
                            "storage_finding": hit.evidence,
                            "note": "A secret/PII pattern matched a value in "
                            "localStorage/sessionStorage. Client storage is readable by "
                            "any script on the origin (including XSS) and persists on "
                            "the device.",
                        },
                        remediation=(
                            "Do not keep secrets, tokens, or PII in localStorage/"
                            "sessionStorage. Hold session tokens in HttpOnly cookies and "
                            "keep sensitive data server-side."
                        ),
                        verified=hit.verified,  # same rule as the pattern that matched
                    )
                )
        return findings


class PostMessageCheck(FlowCheck):
    check_id = "postmessage-no-origin-validation"
    name = "postMessage handler without origin validation"
    cwe = "CWE-345"
    owasp = "A08:2021 Software and Data Integrity Failures"
    severity = Severity.MEDIUM
    cvss = _POSTMESSAGE_CVSS

    def __init__(self, renderer: ClientRenderer | None = None) -> None:
        self._renderer = renderer
        self._memo = TargetMemo()

    async def run(
        self, inputs: list, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del inputs
        if self._renderer is None or not hasattr(self._renderer, "probe_postmessage"):
            return []
        renderer = self._renderer
        findings: list[Finding] = []
        # A few pages at a time, within the scan's limits (detection/checks/_browser.py).
        results, _ = await run_targets(
            [(url, lambda u=url: renderer.probe_postmessage(
                u, "dastpm" + uuid.uuid4().hex[:10]))
             for url in _endpoints(endpoints, renderer)],
            prober, self._memo)
        for url, fired in results:
            if not fired:  # None: a render error is "not fired"
                continue
            findings.append(
                Finding(
                    check_id=self.check_id,
                    title="postMessage handler acts on messages without validating origin",
                    severity=self.severity,
                    confidence=0.9,
                    cwe=self.cwe,
                    cvss=self.cvss,
                    target_url=url,
                    location="dom",
                    method="GET",
                    owasp=self.owasp,
                    evidence={
                        "note": "A message posted from another origin (a frame on "
                        f"{FOREIGN_ORIGIN}) was written into the page by its message "
                        "handler, which ran the scanner's sentinel in the browser: the "
                        "handler does not check event.origin, so any page that frames or "
                        "opens this one can drive it.",
                    },
                    remediation=(
                        "Validate event.origin against an allowlist at the top of every "
                        "message handler, and validate the message shape before acting "
                        "on it."
                    ),
                    verified=True,  # the browser fired our sentinel
                )
            )
        return findings
