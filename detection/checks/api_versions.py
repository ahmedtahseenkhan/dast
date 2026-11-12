"""Site check: an older or unlisted version of the API still answering
(CWE-1059 / OWASP API9 — Improper Inventory Management).

An API at ``/api/v2`` very often still serves ``/api/v1``, because switching the
clients over is easy and deleting the old routes is not. The old version is the one
that stopped getting reviewed: it predates the authorization refactor, it still has
the endpoint that was removed for a reason, and nobody is watching it. The same goes
for the ``/internal`` and ``/staging`` prefixes that were meant to be unreachable.

None of this is visible to a scan of ``/api/v2``: the crawler follows links the
application emits, and the application does not link to its own retired version. The
definition names one version; this asks about its siblings.

Read-only by construction — it sends a ``GET`` to each candidate prefix and compares
what comes back against the version we were pointed at. A sibling is reported only
when it answers substantively *and* differently from an unrelated path on the same
host, so a catch-all that returns the SPA shell for everything is not mistaken for a
live v1.
"""

from __future__ import annotations

import re

from scanner.transport import Prober, ProbeRequest

from ..cvss import INFO_DISCLOSURE
from ..engine import Finding, Severity
from ..responder import is_application, same_page
from .base import SiteCheck

#: A version segment in a base path: /v2, /api/v2, /2.0.
_VERSION_SEGMENT = re.compile(r"/v(?:er(?:sion)?)?[._-]?(\d+)(?:\.\d+)?(?=/|$)", re.IGNORECASE)

#: Non-numeric prefixes that are routinely deployed and routinely forgotten.
_UNLISTED_PREFIXES = ("internal", "private", "staging", "test", "beta", "legacy", "old")

#: Below this a 200 is a stub — an empty object, a health string — not an API.
_MIN_BODY = 40

_REMEDIATION = (
    "Retire old API versions rather than leaving them deployed: they do not receive "
    "the authorization, validation and dependency fixes the current version does. If a "
    "version must stay up, put it in the inventory, scan it, and give it an end date. "
    "Unlisted prefixes (internal, staging) should be unreachable from the internet, not "
    "merely undocumented."
)


def _candidates(base_path: str) -> list[tuple[str, str]]:
    """Sibling paths worth asking about, as ``(path, why)``.

    Derived from the path we were actually given, so a scan of ``/api/v3`` asks about
    v1 and v2 rather than a fixed list that may be wrong for this API.
    """
    match = _VERSION_SEGMENT.search(base_path)
    out: list[tuple[str, str]] = []
    if match:
        current = int(match.group(1))
        for other in range(1, current):
            out.append((
                base_path[: match.start()] + f"/v{other}" + base_path[match.end():],
                f"v{other} predates the version this scan was pointed at (v{current})",
            ))
        # The next version up is frequently deployed before it is announced.
        out.append((
            base_path[: match.start()] + f"/v{current + 1}" + base_path[match.end():],
            f"v{current + 1} is deployed but was not in the definition",
        ))
        for prefix in _UNLISTED_PREFIXES:
            out.append((
                base_path[: match.start()] + f"/{prefix}" + base_path[match.end():],
                f"an unlisted '{prefix}' prefix answers alongside the documented API",
            ))
    else:
        root = base_path.rstrip("/")
        for prefix in _UNLISTED_PREFIXES:
            out.append((f"{root}/{prefix}", f"an unlisted '{prefix}' path answers"))
    return out[:12]


class ApiVersionSiblingCheck(SiteCheck):
    """Probes version siblings of the base path the scan was given."""

    check_id = "api-version-sibling-reachable"
    name = "Another version of the API is still reachable"
    cwe = "CWE-1059"
    owasp = "API9:2023 Improper Inventory Management"
    severity = Severity.MEDIUM
    cvss = INFO_DISCLOSURE

    async def scan(
        self, base_url: str, endpoints: list[str], prober: Prober
    ) -> list[Finding]:
        del endpoints
        from urllib.parse import urlsplit, urlunsplit

        parts = urlsplit(base_url)
        base_path = parts.path or "/"
        candidates = _candidates(base_path)
        if not candidates:
            return []

        def at(path: str) -> str:
            return urlunsplit((parts.scheme, parts.netloc, path, "", ""))

        # A control: a path that certainly does not exist. A host that answers 200
        # for everything (an SPA catch-all, a friendly 404 page) would otherwise make
        # every sibling look alive.
        control = await prober.send(
            ProbeRequest("GET", at(f"{base_path.rstrip('/')}/dast-absent-9f2a1c"))
        )
        control_tx = control.transaction if control.ok else None
        control_ok = (
            control_tx is not None
            and is_application(control_tx)
            and 200 <= control_tx.status_code < 300
        )

        findings: list[Finding] = []
        for path, why in candidates:
            result = await prober.send(ProbeRequest("GET", at(path), marker="api-version"))
            if not result.ok or result.transaction is None:
                continue
            tx = result.transaction
            if not is_application(tx):
                continue  # a limiter's, CDN's or WAF's page is not another version
            if not (200 <= tx.status_code < 300) or len(tx.text) < _MIN_BODY:
                continue
            if control_ok and control_tx is not None and same_page(tx, control_tx):
                # The host answers the same page for anything. Compared by status and
                # size, not bytes: a shell that embeds a per-request nonce or CSRF token
                # differs byte-for-byte from the control and is still that page.
                continue
            findings.append(Finding(
                check_id=self.check_id,
                title=f"Another API version is reachable at {path}",
                severity=self.severity,
                confidence=0.6 if control_ok else 0.8,
                cwe=self.cwe,
                owasp=self.owasp,
                target_url=at(path),
                method="GET",
                evidence={
                    "path": path,
                    "documented_base_path": base_path,
                    "status": tx.status_code,
                    "bytes": len(tx.text),
                    "note": (
                        f"{why}. It answered {tx.status_code} with {len(tx.text)} bytes. "
                        "This scan tested the documented version only, so nothing here "
                        "says whether that one is sound — an older version is usually "
                        "the one that missed the last authorization fix."
                    ),
                    "verification": (
                        "Confirm the path serves the API rather than a catch-all, then "
                        "scan it as a target in its own right."
                    ),
                },
                remediation=_REMEDIATION,
                transaction=tx,
                # Reachability is observed, but "this is a real other version" is an
                # inference from the response differing from a control.
                verified=False,
            ))
            if len(findings) >= 4:
                break
        return findings
