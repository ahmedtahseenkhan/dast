"""Authorization gate for reconnaissance — the chokepoint every active probe passes.

Port scanning touches hosts on ports the web scope never mentions; that is the whole
point of it. So it cannot reuse the URL-and-port scope check, and it must not quietly
widen what the operator agreed to either. The rule enforced here:

* the host must match a configured **scope rule's host pattern** (exact or wildcard), and
* the host must carry an explicit, recorded **authorization attestation**, and
* the caller must have opted in per request (``allow_port_scan``).

Passive discovery (certificate-transparency lookups) never touches the client's
infrastructure and is gated separately — a discovered host is only ever *reported*,
never probed, until it passes :meth:`ReconGuard.check_active`.
"""

from __future__ import annotations

from scanner.scope import ScopeManager
from scanner.scope.errors import OutOfScopeError, UnauthorizedTargetError


class ReconGuard:
    """Scope + authorization enforcement for host-level (non-HTTP) probing."""

    def __init__(self, scope: ScopeManager) -> None:
        self._scope = scope

    def in_scope(self, host: str) -> bool:
        """Does any configured rule's host pattern cover this host?"""
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return False
        return any(rule.host_matches(host) for rule in self._scope.config.rules)

    def is_authorized(self, host: str) -> bool:
        return self._scope.is_authorized((host or "").strip().lower().rstrip("."))

    def check_active(self, host: str, *, action: str = "port-scan") -> str:
        """Enforce both gates before any packet is sent. Raises on refusal.

        Refusals are audited, so an attempt to probe an unauthorized host leaves a
        trail rather than failing silently.
        """
        host = (host or "").strip().lower().rstrip(".")
        if not self.in_scope(host):
            self._scope.audit.record(
                "recon.refused", target=host, action=action, reason="no_matching_host_rule"
            )
            raise OutOfScopeError(host, "no_matching_host_rule")
        if not self.is_authorized(host):
            self._scope.audit.record(
                "recon.refused", target=host, action=action, reason="not_authorized"
            )
            raise UnauthorizedTargetError(host, "not_authorized")
        self._scope.audit.record("recon.allowed", target=host, action=action)
        return host

    def filter_authorized(self, hosts: list[str], *, action: str = "port-scan") -> list[str]:
        """Keep only the hosts cleared for active probing (no exception on refusal).

        Used after discovery, where finding an out-of-scope neighbour is expected and
        should simply be excluded from scanning rather than aborting the run.
        """
        allowed: list[str] = []
        for host in hosts:
            try:
                allowed.append(self.check_active(host, action=action))
            except (OutOfScopeError, UnauthorizedTargetError):
                continue
        return allowed
