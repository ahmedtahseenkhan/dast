"""Scope manager and authorization gate — the scanner's safety core.

Public surface. Import from here rather than reaching into submodules.
"""

from __future__ import annotations

from .audit import AuditEvent, AuditLog
from .errors import (
    MalformedTargetError,
    OutOfScopeError,
    ScopeError,
    UnauthorizedTargetError,
)
from .manager import ScopeManager
from .models import (
    Authorization,
    Decision,
    ScopeConfig,
    ScopeDecision,
    ScopeRule,
    host_of,
)

__all__ = [
    "AuditEvent",
    "AuditLog",
    "Authorization",
    "Decision",
    "MalformedTargetError",
    "OutOfScopeError",
    "ScopeConfig",
    "ScopeDecision",
    "ScopeError",
    "ScopeManager",
    "ScopeRule",
    "UnauthorizedTargetError",
    "host_of",
]
