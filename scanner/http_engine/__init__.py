"""HTTP engine — scope-guarded async request sender + authenticated login."""

from __future__ import annotations

from .auth import (
    AuthResult,
    FormLoginAuthenticator,
    FormLoginConfig,
    basic_auth_header,
    bearer_auth_header,
)
from .dynamic_token import DynamicTokenAuthenticator, DynamicTokenConfig
from .engine import (
    GuardedHttpEngine,
    PinnedTransport,
    host_domain,
    interval_for_rps,
    jar_domain,
    parse_retry_after,
)
from .oauth import OAuth2Authenticator, OAuth2Config
from .session import FormLoginReauthenticator, Reauthenticator, SessionKeeper

__all__ = [
    "AuthResult",
    "DynamicTokenAuthenticator",
    "DynamicTokenConfig",
    "FormLoginAuthenticator",
    "FormLoginConfig",
    "FormLoginReauthenticator",
    "GuardedHttpEngine",
    "OAuth2Authenticator",
    "OAuth2Config",
    "PinnedTransport",
    "Reauthenticator",
    "SessionKeeper",
    "basic_auth_header",
    "bearer_auth_header",
    "interval_for_rps",
    "host_domain",
    "jar_domain",
    "parse_retry_after",
]
