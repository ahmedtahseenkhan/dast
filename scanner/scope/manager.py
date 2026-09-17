"""ScopeManager: the single authority that decides whether a request may be sent.

This is the most important object in Phase 1. The HTTP engine calls
:meth:`ScopeManager.guard` before *every* outbound request, including redirects.
There is intentionally no other approved path to the network.

Two independent gates, both must pass:

1. **Scope** — the URL must match the configured allow rules (host/scheme/port/path).
2. **Authorization** — the target host must have a confirmed :class:`Authorization`.
   A URL can be perfectly in scope and still be refused because no human has
   attested that we may test it.

Every allowed contact and every refusal is written to the audit log.
"""

from __future__ import annotations

from datetime import UTC, datetime

from .audit import AuditLog
from .egress import egress_refusal, egress_refusal_resolved
from .errors import (
    BlockedEgressError,
    MalformedTargetError,
    OutOfScopeError,
    UnauthorizedTargetError,
)
from .models import Authorization, ScopeConfig, ScopeDecision, host_of


class ScopeManager:
    def __init__(self, config: ScopeConfig, audit: AuditLog | None = None) -> None:
        self._config = config
        self._audit = audit or AuditLog()
        self._authorizations: dict[str, Authorization] = {}

    # ------------------------------------------------------------------ config
    @property
    def config(self) -> ScopeConfig:
        return self._config

    @property
    def audit(self) -> AuditLog:
        return self._audit

    def set_config(self, config: ScopeConfig) -> None:
        """Replace the scope config wholesale (rules are never mutated in place)."""
        self._config = config
        self._audit.record("scope.configured", detail_rules=len(config.rules))

    # ----------------------------------------------------------- authorization
    def authorize(
        self,
        target: str,
        authorized_by: str,
        method: str = "manual-attestation",
        note: str = "",
    ) -> Authorization:
        """Record explicit human authorization to test ``target`` (the visible gate).

        ``target`` may be a bare host or any URL; only the host is stored.
        """
        host = host_of(target) or target.strip().lower().rstrip(".")
        auth = Authorization(
            target=host,
            authorized_by=authorized_by,
            authorized_at=datetime.now(UTC),
            method=method,
            note=note,
        )
        self._authorizations[auth.target] = auth
        self._audit.record(
            "authorization.granted",
            target=auth.target,
            authorized_by=authorized_by,
            method=method,
            note=note,
        )
        return auth

    def restore_authorization(self, auth: Authorization) -> None:
        """Insert a previously-granted authorization without re-auditing it.

        Used to rehydrate state from persistence on startup — the grant was already
        audited when it originally happened.
        """
        self._authorizations[auth.target] = auth

    def is_authorized(self, host: str) -> bool:
        return (host or "").strip().lower().rstrip(".") in self._authorizations

    def authorizations(self) -> list[Authorization]:
        return list(self._authorizations.values())

    # ------------------------------------------------------------- evaluation
    def evaluate(self, url: str) -> ScopeDecision:
        """Pure scope decision (no authorization, no audit). Useful for previews."""
        return self._config.evaluate(url)

    def guard(self, url: str) -> ScopeDecision:
        """Enforce both gates or raise. Call before sending anything.

        Returns the (allowed) :class:`ScopeDecision` on success. Raises
        :class:`ScopeError` subclasses on refusal, after auditing the refusal.
        """
        host = host_of(url)
        decision = self._config.evaluate(url)

        if not decision.allowed:
            self._audit.record(
                "request.blocked", target=host, url=url, reason=decision.reason
            )
            if decision.reason == "malformed_url":
                raise MalformedTargetError(url, decision.reason)
            raise OutOfScopeError(url, decision.reason)

        if not self.is_authorized(host or ""):
            self._audit.record(
                "request.blocked", target=host, url=url, reason="target_not_authorized"
            )
            raise UnauthorizedTargetError(url, "target_not_authorized")

        # Third gate: never an SSRF pivot. Authorization covers the application, not
        # the scanner's own host or its cloud metadata service.
        egress = egress_refusal(host or "")
        if egress is not None:
            self._audit.record("request.blocked", target=host, url=url, reason=egress)
            raise BlockedEgressError(url, egress)

        self._audit.record("request.allowed", target=host, url=url)
        return decision

    async def guard_resolved(self, url: str) -> ScopeDecision:
        """:meth:`guard`, plus the egress judgement on what the hostname resolves
        to — the wire-level form used by the HTTP engine, so a public name pointing
        at a metadata address is refused before connecting."""
        decision = self.guard(url)
        host = host_of(url) or ""
        egress = await egress_refusal_resolved(host)
        if egress is not None:
            self._audit.record("request.blocked", target=host, url=url, reason=egress)
            raise BlockedEgressError(url, egress)
        return decision
