"""Exceptions raised by the scope manager and authorization gate.

These are the *hard stops* of the scanner. If any of them is raised, no request
reaches the target. They exist as distinct types so the HTTP engine, API, and
audit log can react precisely (and so tests can assert the exact reason).
"""

from __future__ import annotations


class ScopeError(Exception):
    """Base class for every scope/authorization refusal."""

    def __init__(self, url: str, reason: str) -> None:
        self.url = url
        self.reason = reason
        super().__init__(f"{reason}: {url}")


class OutOfScopeError(ScopeError):
    """The URL is not covered by any allow rule (wrong host/scheme/port/path)."""


class UnauthorizedTargetError(ScopeError):
    """The target host has no confirmed authorization record.

    Raised even when the URL is technically in scope: a scan may not touch a
    target until a human has explicitly attested authorization for it.
    """


class MalformedTargetError(ScopeError):
    """The URL could not be parsed into a scheme/host we are willing to reason about."""
