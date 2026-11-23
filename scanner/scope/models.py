"""Immutable value objects for scope rules, authorizations, and decisions.

Design notes
------------
* Everything here is frozen/immutable. Scope must not be mutable from under a
  running scan — you replace the whole config, you don't tweak a live rule.
* A ``ScopeRule`` is deliberately explicit: host, allowed schemes, allowed ports,
  and path include/exclude regexes. There is no implicit "allow everything".
* ``ScopeConfig.evaluate`` is pure (no I/O, no clock) so it is trivially testable
  and the same logic can later run in the cloud brain or the local agent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from urllib.parse import urlsplit

DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})


class Decision(StrEnum):
    """Why a URL was allowed or refused. Stored verbatim in the audit log."""

    ALLOWED = "allowed"
    MALFORMED = "malformed_url"
    SCHEME_NOT_ALLOWED = "scheme_not_allowed"
    NO_MATCHING_HOST = "no_matching_host_rule"
    PORT_NOT_ALLOWED = "port_not_allowed"
    PATH_EXCLUDED = "path_excluded"
    PATH_NOT_INCLUDED = "path_not_included"
    #: In global scope, but not one of the origins this scan was started with.
    NOT_IN_SCAN = "not_in_this_scan"


@dataclass(frozen=True)
class ScopeDecision:
    """Result of evaluating a single URL against the scope config."""

    url: str
    allowed: bool
    decision: Decision
    matched_host: str | None = None

    @property
    def reason(self) -> str:
        return self.decision.value


@dataclass(frozen=True)
class ScopeRule:
    """One allowed host and the constraints on how it may be reached.

    Parameters
    ----------
    host:
        Exact host (``app.example.com``) or a single-level-and-deeper wildcard
        (``*.example.com`` matches ``a.example.com`` and ``a.b.example.com`` but
        NOT the bare ``example.com``). Case-insensitive.
    schemes:
        Allowed URL schemes. Defaults to https-only — http must be opted into.
    ports:
        Allowed ports. ``None`` means "the default port(s) for the allowed
        scheme(s)" (80 for http, 443 for https).
    include_paths:
        Regexes (``re.search``); if non-empty a URL's path must match at least one.
        Empty means all paths are in scope (subject to ``exclude_paths``).
    exclude_paths:
        Regexes (``re.search``); a match denies the URL. Exclusions win over
        inclusions (e.g. never touch ``/logout`` or ``/admin/delete``).
    """

    host: str
    schemes: frozenset[str] = field(default_factory=lambda: frozenset({"https"}))
    ports: frozenset[int] | None = None
    include_paths: tuple[str, ...] = ()
    exclude_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "host", self.host.strip().lower().rstrip("."))
        bad = {s for s in self.schemes if s not in ALLOWED_SCHEMES}
        if bad:
            raise ValueError(f"Unsupported scheme(s) in rule for {self.host!r}: {sorted(bad)}")
        # Compile eagerly so a bad regex fails at config time, not mid-scan.
        for pat in (*self.include_paths, *self.exclude_paths):
            re.compile(pat)

    def host_matches(self, host: str) -> bool:
        host = host.strip().lower().rstrip(".")
        if self.host.startswith("*."):
            suffix = self.host[1:]  # ".example.com"
            return host.endswith(suffix) and len(host) > len(suffix)
        return host == self.host

    def effective_ports(self) -> frozenset[int]:
        if self.ports is not None:
            return self.ports
        return frozenset(DEFAULT_PORTS[s] for s in self.schemes)


@dataclass(frozen=True)
class ScopeConfig:
    """The full allowed surface for a target: a set of rules, evaluated in order."""

    rules: tuple[ScopeRule, ...]

    def evaluate(self, url: str) -> ScopeDecision:
        """Pure scope check. Never performs I/O. Deny-by-default."""
        try:
            parts = urlsplit(url)
        except ValueError:
            return ScopeDecision(url, False, Decision.MALFORMED)

        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower().rstrip(".")
        if scheme not in ALLOWED_SCHEMES or not host:
            return ScopeDecision(url, False, Decision.MALFORMED)

        try:
            port = parts.port if parts.port is not None else DEFAULT_PORTS[scheme]
        except ValueError:
            return ScopeDecision(url, False, Decision.MALFORMED)

        path = parts.path or "/"

        matched_host_rule = False
        for rule in self.rules:
            if not rule.host_matches(host):
                continue
            matched_host_rule = True
            if scheme not in rule.schemes:
                continue
            if port not in rule.effective_ports():
                # Keep scanning other rules; another may allow this port.
                continue
            if any(re.search(p, path) for p in rule.exclude_paths):
                return ScopeDecision(url, False, Decision.PATH_EXCLUDED, rule.host)
            if rule.include_paths and not any(re.search(p, path) for p in rule.include_paths):
                return ScopeDecision(url, False, Decision.PATH_NOT_INCLUDED, rule.host)
            return ScopeDecision(url, True, Decision.ALLOWED, rule.host)

        if not matched_host_rule:
            return ScopeDecision(url, False, Decision.NO_MATCHING_HOST)
        # A host rule existed but scheme/port never lined up.
        return ScopeDecision(url, False, Decision.PORT_NOT_ALLOWED)


@dataclass(frozen=True)
class Authorization:
    """A human attestation that testing a target is permitted. The legal gate.

    ``target`` is the canonical host (lowercased). One authorization covers a host;
    scope rules still constrain scheme/port/path within it.
    """

    target: str
    authorized_by: str
    authorized_at: datetime
    method: str = "manual-attestation"
    note: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "target", self.target.strip().lower().rstrip("."))


def host_of(url: str) -> str | None:
    """Extract the lowercased hostname from a URL, or None if unparseable."""
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    return host or None
