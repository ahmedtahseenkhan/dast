"""HTTP engine — scope-guarded async request sender + authenticated login."""

from __future__ import annotations

from .auth import (
    AuthResult,
    FormLoginAuthenticator,
    FormLoginConfig,
    basic_auth_header,
    bearer_auth_header,
)
from .engine import GuardedHttpEngine
from .session import SessionKeeper

__all__ = [
    "AuthResult",
    "FormLoginAuthenticator",
    "FormLoginConfig",
    "GuardedHttpEngine",
    "SessionKeeper",
    "basic_auth_header",
    "bearer_auth_header",
]
