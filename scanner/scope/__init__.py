"""Scope manager and authorization gate — the scanner's safety core.

Public surface. Import from here rather than reaching into submodules.
"""

from __future__ import annotations

from .audit import AuditEvent, AuditLog
from .blocked import ORIGINS_FIELD, origin_of
from .egress import egress_refusal, egress_refusal_resolved
from .errors import (
    BlockedEgressError,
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
from .scan_scope import ScanScope, scan_origins

__all__ = [
    "AuditEvent",
    "AuditLog",
    "Authorization",
    "BlockedEgressError",
    "Decision",
    "MalformedTargetError",
    "ORIGINS_FIELD",
    "OutOfScopeError",
    "ScopeConfig",
    "ScopeDecision",
    "ScopeError",
    "ScanScope",
    "ScopeManager",
    "ScopeRule",
    "UnauthorizedTargetError",
    "egress_refusal",
    "egress_refusal_resolved",
    "host_of",
    "origin_of",
    "scan_origins",
]
