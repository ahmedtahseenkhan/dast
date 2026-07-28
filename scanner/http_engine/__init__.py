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
from .oauth import OAuth2Authenticator, OAuth2Config
from .session import FormLoginReauthenticator, Reauthenticator, SessionKeeper

__all__ = [
    "AuthResult",
    "FormLoginAuthenticator",
    "FormLoginConfig",
    "FormLoginReauthenticator",
    "GuardedHttpEngine",
    "OAuth2Authenticator",
    "OAuth2Config",
    "Reauthenticator",
    "SessionKeeper",
    "basic_auth_header",
    "bearer_auth_header",
]
