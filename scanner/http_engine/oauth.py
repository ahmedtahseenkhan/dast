"""Authenticated scanning via OAuth2 — the machine-to-machine case.

Modern APIs are rarely behind a form login; they are behind a bearer token minted by
an identity provider. Three of the four OAuth2 grant types need no browser and are
just an HTTP POST to a token endpoint, so they belong here alongside form login:

  * ``client_credentials`` — the service-to-service case, and the one that matters
    for CI: a client id and secret exchange for a token.
  * ``password`` (ROPC) — legacy, but ubiquitous in the test environments customers
    point us at: a username and password exchange directly for a token.
  * ``refresh_token`` — exchange a long-lived refresh token for access tokens, and
    the mechanism that renews any of the above when the access token expires.

The authorization-code flow (with PKCE) needs a real browser and is out of scope
here; the existing ``session_cookie`` paste path already gets an operator through it
manually.

Safety: the token endpoint is reached through the **scope-guarded engine**, exactly
like every other request, so a token endpoint on a host the operator has not
authorized is refused — importing OAuth config cannot widen what the scanner may
touch. The identity provider is frequently a *different* host than the target, so it
must be added to scope and authorized explicitly; :meth:`OAuth2Authenticator.authenticate`
turns that refusal into a clear, actionable message rather than a crash.

``OAuth2Authenticator`` implements the :class:`~scanner.http_engine.session.Reauthenticator`
protocol, so when a probe comes back ``401`` mid-scan (see A1's ``SessionKeeper``) the
token is refreshed and the probe retried — the access token expiring is a recoverable
event, not the end of coverage.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from scanner.scope import ScopeError

from .auth import AuthResult
from .engine import GuardedHttpEngine

_GRANTS = ("client_credentials", "password", "refresh_token")

#: Refresh this many seconds before the token's stated expiry, so a probe is never
#: sent with a token that expires in transit.
_REFRESH_SKEW_SECONDS = 30.0


@dataclass(frozen=True)
class OAuth2Config:
    token_url: str
    client_id: str
    grant: str = "client_credentials"
    client_secret: str = ""
    scope: str | None = None
    username: str | None = None  # password grant
    password: str | None = None  # password grant
    refresh_token: str | None = None  # refresh_token grant (initial)
    #: client_secret_basic sends credentials in an HTTP Basic header instead of the
    #: request body; some providers require it.
    use_basic_auth: bool = False
    extra_params: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.grant not in _GRANTS:
            raise ValueError(f"unsupported OAuth2 grant '{self.grant}'; use one of {_GRANTS}")
        if self.grant == "password" and not (self.username and self.password):
            raise ValueError("the password grant requires username and password")
        if self.grant == "refresh_token" and not self.refresh_token:
            raise ValueError("the refresh_token grant requires a refresh_token")


class OAuth2Authenticator:
    def __init__(self, config: OAuth2Config) -> None:
        self._config = config
        self._refresh_token = config.refresh_token
        self._expires_at: float | None = None

    async def authenticate(self, engine: GuardedHttpEngine) -> AuthResult:
        """Fetch a token with the configured grant and install it on the engine."""
        return await self._fetch(engine, use_refresh=False)

    async def reauthenticate(self, engine: GuardedHttpEngine) -> bool:
        """Renew the token — preferring a refresh_token when one is available, else
        re-running the configured grant. Satisfies the Reauthenticator protocol."""
        result = await self._fetch(engine, use_refresh=self._refresh_token is not None)
        return result.success

    def needs_refresh(self, *, now: float | None = None) -> bool:
        """True when the current token is at or past its refresh horizon."""
        if self._expires_at is None:
            return False
        return (now if now is not None else time.monotonic()) >= self._expires_at

    async def _fetch(self, engine: GuardedHttpEngine, *, use_refresh: bool) -> AuthResult:
        data = self._grant_params(use_refresh)
        headers = {"Accept": "application/json"}
        if self._config.use_basic_auth:
            from .auth import basic_auth_header

            headers["Authorization"] = basic_auth_header(
                self._config.client_id, self._config.client_secret
            )

        try:
            resp = await engine.post(self._config.token_url, data=data, headers=headers)
        except ScopeError as exc:
            # The token endpoint is out of scope / unauthorized. This is
            # misconfiguration, not a vulnerability: the IdP host must be added to
            # scope and authorized just like the target. Say so precisely.
            return AuthResult(
                success=False,
                status_code=None,
                cookies_captured=[],
                detail=(
                    f"OAuth2 token endpoint {self._config.token_url} was refused by the "
                    f"scope gate ({exc.reason}). Add its host to the scan's scope and "
                    "authorize it — the identity provider is a separate host from the "
                    "target and must be permitted explicitly."
                ),
            )
        except Exception as exc:  # noqa: BLE001 — a transport failure is data, not a crash
            return AuthResult(
                success=False, status_code=None, cookies_captured=[],
                detail=f"OAuth2 token request failed: {type(exc).__name__}: {exc}",
            )

        return self._apply(engine, resp)

    def _grant_params(self, use_refresh: bool) -> dict[str, str]:
        cfg = self._config
        params: dict[str, str] = dict(cfg.extra_params)
        if not cfg.use_basic_auth:
            params["client_id"] = cfg.client_id
            if cfg.client_secret:
                params["client_secret"] = cfg.client_secret
        if cfg.scope:
            params["scope"] = cfg.scope

        if use_refresh and self._refresh_token:
            params.update(grant_type="refresh_token", refresh_token=self._refresh_token)
        elif cfg.grant == "client_credentials":
            params["grant_type"] = "client_credentials"
        elif cfg.grant == "password":
            params.update(
                grant_type="password", username=cfg.username or "", password=cfg.password or ""
            )
        else:  # refresh_token grant, initial call
            params.update(grant_type="refresh_token", refresh_token=self._refresh_token or "")
        return params

    def _apply(self, engine: GuardedHttpEngine, resp) -> AuthResult:  # type: ignore[no-untyped-def]
        if resp.status_code >= 400:
            return AuthResult(
                success=False, status_code=resp.status_code, cookies_captured=[],
                detail=f"token endpoint returned {resp.status_code}: {resp.text[:200]}",
            )
        try:
            body = resp.json()
        except Exception:  # noqa: BLE001
            return AuthResult(
                success=False, status_code=resp.status_code, cookies_captured=[],
                detail="token endpoint response was not JSON",
            )

        token = body.get("access_token")
        if not token:
            return AuthResult(
                success=False, status_code=resp.status_code, cookies_captured=[],
                detail="token endpoint response carried no access_token",
            )

        token_type = str(body.get("token_type") or "Bearer").strip() or "Bearer"
        engine.set_default_header("Authorization", f"{token_type} {token}")

        # A refresh_token in the response supersedes any we held, so rotation works.
        if body.get("refresh_token"):
            self._refresh_token = str(body["refresh_token"])

        expires_in = body.get("expires_in")
        if isinstance(expires_in, (int, float)) and expires_in > 0:
            self._expires_at = time.monotonic() + float(expires_in) - _REFRESH_SKEW_SECONDS

        return AuthResult(
            success=True,
            status_code=resp.status_code,
            cookies_captured=[],
            detail=f"acquired {token_type} token via {self._config.grant}",
        )
