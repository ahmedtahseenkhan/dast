"""Identity: sessions, password sign-in with lockout, MFA, SSO user mapping.

``IdentityMixin`` is mixed into ``AppState`` so the rest of the control plane keeps
calling ``state.create_token`` / ``state.verify_token`` / ``state.login`` as before.
It only needs ``self.repo`` and ``self.audit``.

Credentials, in one place:

* **API token** (``kind="api"``) — created by an admin via ``/tokens``; no expiry
  unless ``expires_in_days`` is given. Only its SHA-256 hash is stored.
* **Session** (``kind="session"``) — minted by a password, MFA or SSO sign-in;
  bound to a user (role and disabled state are read live on every request) and
  expires after ``DAST_SESSION_TTL_HOURS``. A session may be narrowed to MFA
  enrollment (``scope="mfa_enroll"``).
* **SCIM token** (``kind="scim"``) — valid only on ``/scim/v2/*``.
* **MFA challenge** and **SSO exchange code** — single-use, minutes-long codes in
  ``sso_exchange_codes``; never usable as a bearer token.

Every outcome is audit-logged with the actor and a reason code, never a secret.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit, urlunsplit

from storage.secrets import decrypt_json, encrypt_json

from . import auth_passwords as pw
from . import auth_totp as totp

ROLES = ("viewer", "operator", "admin")
_ROLE_RANK = {r: i for i, r in enumerate(ROLES)}
MFA_TOKEN_TTL = timedelta(minutes=5)
EXCHANGE_CODE_TTL = timedelta(minutes=2)
SSO_REQUEST_TTL = timedelta(minutes=10)
FAILURE_WINDOW = timedelta(minutes=15)
LAST_USED_RESOLUTION = timedelta(seconds=60)
SCOPE_MFA_ENROLL = "mfa_enroll"
GENERIC_LOGIN_FAILURE = "invalid username or password"
GENERIC_CODE_FAILURE = "invalid verification code"
# Legacy sessions (before kinds existed) were API tokens named "login:<user>".
_LEGACY_SESSION_PREFIX = "login:"


def utcnow() -> datetime:
    """The clock for everything identity-related (tests monkeypatch this)."""
    return datetime.now(UTC)


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def session_ttl() -> timedelta:
    return timedelta(hours=_env_int("DAST_SESSION_TTL_HOURS", 12))


def max_login_failures() -> int:
    return _env_int("DAST_LOGIN_MAX_FAILURES", 5)


def lockout_duration() -> timedelta:
    return timedelta(minutes=_env_int("DAST_LOGIN_LOCKOUT_MINUTES", 15))


def sso_only() -> bool:
    return _env_flag("DAST_SSO_ONLY")


def mfa_required_roles() -> set[str]:
    if _env_flag("DAST_REQUIRE_MFA"):
        return set(ROLES)
    raw = os.environ.get("DAST_REQUIRE_MFA_ROLES", "")
    return {r.strip().lower() for r in raw.split(",") if r.strip().lower() in ROLES}


def scim_default_role() -> str:
    role = os.environ.get("DAST_SCIM_DEFAULT_ROLE", "viewer").strip().lower()
    return role if role in ROLES else "viewer"


def highest_role(roles: list[str]) -> str | None:
    valid = [r for r in roles if r in _ROLE_RANK]
    return max(valid, key=_ROLE_RANK.__getitem__) if valid else None


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


# ------------------------------------------------------------- public URLs
def dashboard_url() -> str:
    return (os.environ.get("DAST_PUBLIC_URL") or "").strip().rstrip("/")


def api_public_url() -> str:
    """Where the IdP sends the browser back to (OIDC callback, SAML ACS). Defaults
    to DAST_PUBLIC_URL for a deployment that serves the API under the same origin."""
    return (os.environ.get("DAST_API_PUBLIC_URL") or dashboard_url()).strip().rstrip("/")


def safe_redirect(target: str | None) -> str:
    """Resolve a post-login redirect against DAST_PUBLIC_URL, refusing anything
    that would leave it (open redirect). Raises ValueError."""
    base = dashboard_url()
    if not base:
        raise ValueError("DAST_PUBLIC_URL is not set")
    target = (target or "").strip()
    if any(ord(c) < 0x20 or c == "\\" for c in target):
        raise ValueError("invalid redirect")
    if not target:
        return base + "/"
    if target.startswith("/") and not target.startswith("//"):
        parts = urlsplit(base + target)
    else:
        parts = urlsplit(target)
        allowed = urlsplit(base)
        if (parts.scheme.lower(), parts.netloc.lower()) != (
            allowed.scheme.lower(), allowed.netloc.lower()
        ) or parts.username or parts.password:
            raise ValueError("redirect must stay on DAST_PUBLIC_URL")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


class AuthError(Exception):
    """An authentication outcome the API turns into a response: ``status`` and a
    generic ``detail``; ``retry_after`` (seconds) adds a Retry-After header."""

    def __init__(
        self, status: int, detail: str, *, retry_after: int | None = None,
        extra: dict | None = None,
    ) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.retry_after = retry_after
        self.extra = extra or {}


class SsoDenied(Exception):
    """An SSO identity that validated but may not sign in (``reason`` code)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class IdentityMixin:
    repo: object  # storage.Repository
    audit: object  # scanner.scope.AuditLog

    # ------------------------------------------------------------ tokens
    @staticmethod
    def _hash_token(secret: str) -> str:
        return hash_secret(secret)

    def create_token(
        self, name: str, role: str = "viewer", secret: str | None = None, *,
        kind: str = "api", expires_at: datetime | None = None, user_id: str | None = None,
        scope: str | None = None,
    ) -> tuple[str, str, str]:
        """Create a bearer credential. Returns (id, plaintext_secret, prefix). The
        secret is returned only here and never stored (only its hash is)."""
        if not secret:
            secret = {"session": "dsess_", "scim": "dscim_"}.get(kind, "dast_") + (
                secrets.token_urlsafe(32)
            )
        token_id = uuid.uuid4().hex
        prefix = secret[:12]
        self.repo.create_token(
            token_id, name, hash_secret(secret), prefix, role, utcnow(),
            kind=kind, expires_at=expires_at, user_id=user_id, scope=scope,
        )
        return token_id, secret, prefix

    def verify_token(self, secret: str) -> dict | None:
        """The token record for a presented secret, or None when unknown, expired,
        a pre-expiry legacy session, or a session whose user is gone or disabled.
        For a session, ``role`` is the user's current role."""
        if not secret:
            return None
        token = self.repo.get_token_by_hash(hash_secret(secret))
        if token is None:
            return None
        now = utcnow()
        if token["expires_at"] is not None and token["expires_at"] <= now:
            return None
        if token["kind"] == "api" and str(token["name"]).startswith(_LEGACY_SESSION_PREFIX) \
                and not token["user_id"]:
            return None
        if token["kind"] == "session" and not token["user_id"]:
            return None
        if token["user_id"]:
            user = self.repo.get_user(token["user_id"])
            if user is None or user["disabled"]:
                return None
            token["role"] = user["role"]
            token["username"] = user["username"]
        last = token["last_used_at"]
        if last is None or now - last >= LAST_USED_RESOLUTION:
            self.repo.touch_token(token["id"], now)
        return token

    def list_tokens(self) -> list[dict]:
        """API and SCIM tokens (sessions are listed per user via /sessions)."""
        return self.repo.list_tokens(kinds=("api", "scim"))

    def revoke_token(self, token_id: str) -> bool:
        return self.repo.delete_token(token_id)

    # ------------------------------------------------------------ sessions
    def create_session(self, user: dict, *, method: str, scope: str | None = None) -> dict:
        expires_at = utcnow() + session_ttl()
        token_id, secret, _ = self.create_token(
            f"session:{user['username']}", role=user["role"], kind="session",
            expires_at=expires_at, user_id=user["id"], scope=scope,
        )
        self.audit.record(
            "session.created", actor=user["id"], username=user["username"], method=method,
            session_id=token_id, restricted=scope,
        )
        return {
            "token": secret,
            "role": user["role"],
            "username": user["username"],
            "expires_at": expires_at,
            "session_id": token_id,
            "mfa_required": False,
            "mfa_enrollment_required": scope == SCOPE_MFA_ENROLL,
        }

    def list_sessions(self, user_id: str) -> list[dict]:
        now = utcnow()
        return [
            s for s in self.repo.list_sessions(user_id)
            if s["expires_at"] is None or s["expires_at"] > now
        ]

    def revoke_user_sessions(self, user_id: str, *, actor: str, reason: str,
                             except_id: str | None = None) -> int:
        count = self.repo.delete_user_sessions(user_id, except_id=except_id)
        if count:
            self.audit.record(
                "session.revoked_all", actor=actor, user_id=user_id, count=count, reason=reason
            )
        return count

    # --------------------------------------------------------------- users
    def create_user(
        self, username: str, password: str, role: str = "operator", *,
        enforce_policy: bool = True, auth_source: str = "local", email: str | None = None,
        external_id: str | None = None, profile: dict | None = None, disabled: bool = False,
    ) -> str:
        """Create an account (username unique). Local accounts need a password that
        meets the policy; SSO/SCIM accounts have none and can never use one."""
        username = username.strip().lower()
        if not username:
            raise ValueError("username is required")
        if role not in ROLES:
            raise ValueError(f"invalid role {role!r}")
        if auth_source == "local" and not password:
            raise ValueError("username and password are required")
        if self.repo.get_user_by_username(username) is not None:
            raise ValueError("username already exists")
        if auth_source == "local" and enforce_policy:
            pw.check_policy(password, username)
        if auth_source == "local":
            salt = pw.new_salt()
            password_hash = pw.hash_password(password, salt)
        else:
            salt, password_hash = "", ""
        user_id = uuid.uuid4().hex
        now = utcnow()
        self.repo.create_user(
            user_id, username, password_hash, salt, role, now, auth_source=auth_source,
            email=email, external_id=external_id, profile=profile, disabled=disabled,
            password_changed_at=now if auth_source == "local" else None,
        )
        return user_id

    def list_users(self) -> list[dict]:
        return self.repo.list_users()

    def delete_user(self, user_id: str, actor: str = "system") -> bool:
        user = self.repo.get_user(user_id)
        if user is None or not self.repo.delete_user(user_id):
            return False
        self.repo.clear_login_failures(user["username"])
        self.audit.record("user.deleted", actor=actor, user_id=user_id,
                          username=user["username"])
        return True

    def ensure_seed_user(self) -> tuple[str, str] | None:
        """Guarantee at least one admin login exists when auth is on. Uses
        DAST_ADMIN_USER / DAST_ADMIN_PASSWORD if set, else creates 'admin' with a
        generated password returned (username, password) for the operator to see.
        The seed admin is break-glass, so DAST_SSO_ONLY never locks everyone out."""
        if not self.auth_enabled or self.repo.count_users() > 0:  # type: ignore[attr-defined]
            return None
        username = os.environ.get("DAST_ADMIN_USER", "admin").strip().lower() or "admin"
        password = os.environ.get("DAST_ADMIN_PASSWORD", "")
        generated = not password
        if generated:
            password = pw.generate_password()
        elif pw.policy_problems(password, username):
            print(
                "[dast] WARNING: DAST_ADMIN_PASSWORD does not meet the password policy; "
                "change it after signing in (POST /me/password).",
                flush=True,
            )
        user_id = self.create_user(username, password, role="admin", enforce_policy=False)
        self.repo.update_user(user_id, break_glass=True)
        return (username, password) if generated else None

    def bootstrap_token(self) -> str | None:
        """Ensure at least one token exists when auth is on. Returns a generated
        secret to be logged, or None if none was generated (auth off, tokens exist,
        or the operator supplied DAST_BOOTSTRAP_TOKEN)."""
        if not self.auth_enabled or self.repo.count_tokens() > 0:  # type: ignore[attr-defined]
            return None
        env_secret = os.environ.get("DAST_BOOTSTRAP_TOKEN")
        if env_secret:
            self.create_token("bootstrap", role="admin", secret=env_secret)
            return None
        _, secret, _ = self.create_token("bootstrap", role="admin")
        return secret

    @staticmethod
    def has_local_password(user: dict) -> bool:
        return bool(user.get("password_hash")) and bool(user.get("salt"))

    def user_sso_only(self, user: dict) -> bool:
        return not self.has_local_password(user) or (sso_only() and not user["break_glass"])

    # ---------------------------------------------------------- lockout
    def _locked_for(self, username: str) -> int | None:
        attempt = self.repo.get_login_attempt(username)
        now = utcnow()
        if attempt and attempt["locked_until"] and attempt["locked_until"] > now:
            return max(1, int((attempt["locked_until"] - now).total_seconds() + 0.999))
        return None

    def _record_failure(self, username: str, *, stage: str, reason: str,
                        client: str | None) -> int | None:
        """Count a failed attempt; returns Retry-After seconds when now locked."""
        row = self.repo.record_login_failure(
            username, utcnow(), FAILURE_WINDOW, max_login_failures(), lockout_duration()
        )
        self.audit.record(
            "login.failed", username=username, stage=stage, reason=reason,
            failures=row["failures"], client=client,
        )
        if row["newly_locked"]:
            self.audit.record(
                "login.locked_out", username=username, failures=row["failures"],
                locked_until=row["locked_until"].isoformat(), client=client,
            )
        return self._locked_for(username)

    def unlock_user(self, user_id: str, actor: str) -> bool:
        user = self.repo.get_user(user_id)
        if user is None:
            return False
        self.repo.clear_login_failures(user["username"])
        self.audit.record("user.unlocked", actor=actor, user_id=user_id,
                          username=user["username"])
        return True

    # ------------------------------------------------------ password login
    def authenticate_password(
        self, username: str, password: str, client: str | None = None
    ) -> dict:
        """Password sign-in. Returns a session response, or ``{"mfa_required": True,
        "mfa_token": ...}`` for an MFA user. Raises AuthError; every failure mode an
        outsider can reach (unknown user, wrong password, disabled, SSO-provisioned,
        locked) answers with the same generic 401."""
        username = (username or "").strip().lower()
        password = password or ""
        user = self.repo.get_user_by_username(username) if username else None
        if sso_only() and not (user is not None and user["break_glass"]):
            pw.burn_dummy_hash(password)
            self.audit.record("login.refused", username=username, reason="sso_only",
                              client=client)
            raise AuthError(403, "password sign-in is disabled; use single sign-on")
        locked = self._locked_for(username)
        if locked is not None:
            pw.burn_dummy_hash(password)
            self.audit.record("login.refused", username=username, reason="locked",
                              client=client)
            raise AuthError(401, GENERIC_LOGIN_FAILURE, retry_after=locked)
        ok = False
        if user is None:
            pw.burn_dummy_hash(password)
            reason = "unknown_user"
        else:
            ok = pw.verify_password(password, user["password_hash"], user["salt"])
            reason = "bad_password"
            if ok and user["disabled"]:
                ok, reason = False, "disabled"
        if not ok:
            retry = self._record_failure(username, stage="password", reason=reason,
                                         client=client)
            raise AuthError(401, GENERIC_LOGIN_FAILURE, retry_after=retry)
        self.repo.clear_login_failures(username)
        if user["mfa_enabled"]:
            code = self._issue_code("mfa", user["id"], "local", MFA_TOKEN_TTL)
            self.audit.record("login.mfa_challenge", actor=user["id"], username=username,
                              client=client)
            return {"mfa_required": True, "mfa_token": code, "username": user["username"],
                    "mfa_enrollment_required": False}
        return self._password_session(user, method="password", client=client)

    def _password_session(self, user: dict, *, method: str, client: str | None) -> dict:
        scope = None
        if user["role"] in mfa_required_roles() and not user["mfa_enabled"]:
            scope = SCOPE_MFA_ENROLL
        self.audit.record("login.succeeded", actor=user["id"], username=user["username"],
                          method=method, client=client, mfa_enrollment_required=bool(scope))
        return self.create_session(user, method=method, scope=scope)

    def login(self, username: str, password: str) -> dict | None:
        """Back-compatible wrapper: the sign-in response, or None on failure."""
        try:
            return self.authenticate_password(username, password)
        except AuthError:
            return None

    def complete_mfa_login(
        self, mfa_token: str, code: str | None, recovery_code: str | None,
        client: str | None = None,
    ) -> dict:
        now = utcnow()
        challenge = self.repo.peek_exchange_code(hash_secret(mfa_token or ""), "mfa", now)
        user = self.repo.get_user(challenge["user_id"]) if challenge else None
        if challenge is None or user is None or user["disabled"] or not user["mfa_enabled"]:
            self.audit.record("login.mfa_failed", reason="invalid_challenge", client=client)
            raise AuthError(401, "sign-in expired; start again")
        locked = self._locked_for(user["username"])
        if locked is not None:
            self.repo.consume_exchange_code(hash_secret(mfa_token), "mfa", now)
            self.audit.record("login.refused", username=user["username"], reason="locked",
                              client=client)
            raise AuthError(401, GENERIC_CODE_FAILURE, retry_after=locked)
        method = self._verify_second_factor(user, code, recovery_code)
        if method is None:
            retry = self._record_failure(user["username"], stage="mfa", reason="bad_code",
                                         client=client)
            if retry is not None:  # locked: the challenge dies with the attempt
                self.repo.consume_exchange_code(hash_secret(mfa_token), "mfa", now)
            raise AuthError(401, GENERIC_CODE_FAILURE, retry_after=retry)
        if self.repo.consume_exchange_code(hash_secret(mfa_token), "mfa", utcnow()) is None:
            raise AuthError(401, "sign-in expired; start again")
        self.repo.clear_login_failures(user["username"])
        self.audit.record("login.mfa_succeeded", actor=user["id"], username=user["username"],
                          factor=method, client=client)
        return self._password_session(user, method=f"password+{method}", client=client)

    def _verify_second_factor(
        self, user: dict, code: str | None, recovery_code: str | None
    ) -> str | None:
        """"totp" or "recovery" when a factor checks out (and is now spent)."""
        if code:
            secret = self._mfa_secret(user)
            if secret is None:
                return None
            step = totp.match_step(secret, code, at=utcnow().timestamp(),
                                   last_step=user["mfa_last_step"])
            if step is not None and self.repo.advance_mfa_step(user["id"], step):
                return "totp"
            return None
        if recovery_code:
            if self.repo.use_recovery_code(
                user["id"], totp.hash_recovery_code(recovery_code), utcnow()
            ):
                self.audit.record(
                    "mfa.recovery_code_used", actor=user["id"], username=user["username"],
                    remaining=self.repo.count_unused_recovery_codes(user["id"]),
                )
                return "recovery"
        return None

    @staticmethod
    def _mfa_secret(user: dict) -> str | None:
        if not user.get("mfa_secret_ciphertext"):
            return None
        data = decrypt_json(user["mfa_secret_ciphertext"])
        return data.get("secret") if data else None

    # ------------------------------------------------------ password change
    def change_password(
        self, user_id: str, current: str, new: str, *, keep_session: str | None,
        client: str | None = None,
    ) -> None:
        user = self.repo.get_user(user_id)
        if user is None:
            raise AuthError(404, "user not found")
        if not self.has_local_password(user):
            raise AuthError(400, "this account signs in with single sign-on")
        if sso_only() and not user["break_glass"]:
            raise AuthError(403, "password sign-in is disabled; use single sign-on")
        locked = self._locked_for(user["username"])
        if locked is not None:
            pw.burn_dummy_hash(current)
            raise AuthError(401, "current password is incorrect", retry_after=locked)
        if not pw.verify_password(current, user["password_hash"], user["salt"]):
            retry = self._record_failure(user["username"], stage="password_change",
                                         reason="bad_password", client=client)
            raise AuthError(401, "current password is incorrect", retry_after=retry)
        pw.check_policy(new, user["username"])
        if pw.verify_password(new, user["password_hash"], user["salt"]):
            raise pw.PasswordPolicyError(["must differ from the current password"])
        salt = pw.new_salt()
        self.repo.set_user_password(user["username"], pw.hash_password(new, salt), salt,
                                    at=utcnow())
        self.repo.clear_login_failures(user["username"])
        self.revoke_user_sessions(user_id, actor=user_id, reason="password_changed",
                                  except_id=keep_session)
        self.audit.record("user.password_changed", actor=user_id, username=user["username"])

    # ------------------------------------------------------------------ MFA
    def mfa_enroll(self, user_id: str) -> dict:
        user = self.repo.get_user(user_id)
        if user is None:
            raise AuthError(404, "user not found")
        if user["mfa_enabled"]:
            raise AuthError(409, "multi-factor authentication is already enabled")
        if not self.has_local_password(user):
            raise AuthError(400, "this account signs in with single sign-on; "
                                 "its identity provider enforces MFA")
        secret = totp.new_secret()
        self.repo.update_user(
            user_id, mfa_secret_ciphertext=encrypt_json({"secret": secret}),
            mfa_enabled=False, mfa_last_step=None,
        )
        self.audit.record("mfa.enroll_started", actor=user_id, username=user["username"])
        return {"secret": secret, "otpauth_uri": totp.otpauth_uri(secret, user["username"])}

    def mfa_confirm(self, user_id: str, code: str) -> list[str]:
        user = self.repo.get_user(user_id)
        if user is None:
            raise AuthError(404, "user not found")
        if user["mfa_enabled"]:
            raise AuthError(409, "multi-factor authentication is already enabled")
        secret = self._mfa_secret(user)
        if secret is None:
            raise AuthError(400, "start enrollment first (POST /me/mfa/enroll)")
        step = totp.match_step(secret, code, at=utcnow().timestamp(),
                               last_step=user["mfa_last_step"])
        if step is None or not self.repo.advance_mfa_step(user_id, step):
            self.audit.record("mfa.confirm_failed", actor=user_id, username=user["username"])
            raise AuthError(400, GENERIC_CODE_FAILURE)
        codes = totp.new_recovery_codes()
        self.repo.replace_recovery_codes(
            user_id, [totp.hash_recovery_code(c) for c in codes], utcnow()
        )
        self.repo.update_user(user_id, mfa_enabled=True)
        self.repo.clear_session_scopes(user_id)
        self.audit.record("mfa.enabled", actor=user_id, username=user["username"])
        return codes

    def mfa_disable(self, user_id: str, password: str, code: str,
                    client: str | None = None) -> None:
        user = self.repo.get_user(user_id)
        if user is None:
            raise AuthError(404, "user not found")
        if not user["mfa_enabled"]:
            raise AuthError(409, "multi-factor authentication is not enabled")
        locked = self._locked_for(user["username"])
        if locked is not None:
            raise AuthError(401, GENERIC_CODE_FAILURE, retry_after=locked)
        password_ok = pw.verify_password(password, user["password_hash"], user["salt"])
        factor = self._verify_second_factor(user, code, None) if password_ok else None
        if not password_ok or factor is None:
            retry = self._record_failure(user["username"], stage="mfa_disable",
                                         reason="bad_password" if not password_ok
                                         else "bad_code", client=client)
            raise AuthError(401, "password or verification code is incorrect",
                            retry_after=retry)
        self._clear_mfa(user_id)
        self.audit.record("mfa.disabled", actor=user_id, username=user["username"])

    def mfa_regenerate_recovery_codes(
        self, user_id: str, password: str, code: str, client: str | None = None
    ) -> list[str]:
        """Replace every recovery code with 10 new ones, after re-checking the
        password and a current TOTP code. Failures count toward the lockout."""
        user = self.repo.get_user(user_id)
        if user is None:
            raise AuthError(404, "user not found")
        if not user["mfa_enabled"]:
            raise AuthError(409, "multi-factor authentication is not enabled")
        locked = self._locked_for(user["username"])
        if locked is not None:
            raise AuthError(401, GENERIC_CODE_FAILURE, retry_after=locked)
        password_ok = pw.verify_password(password, user["password_hash"], user["salt"])
        factor = self._verify_second_factor(user, code, None) if password_ok else None
        if not password_ok or factor is None:
            retry = self._record_failure(user["username"], stage="mfa_recovery_codes",
                                         reason="bad_password" if not password_ok
                                         else "bad_code", client=client)
            raise AuthError(401, "password or verification code is incorrect",
                            retry_after=retry)
        codes = totp.new_recovery_codes()
        self.repo.replace_recovery_codes(
            user_id, [totp.hash_recovery_code(c) for c in codes], utcnow()
        )
        self.audit.record("mfa.recovery_codes_regenerated", actor=user_id,
                          username=user["username"])
        return codes

    def _clear_mfa(self, user_id: str) -> None:
        self.repo.update_user(user_id, mfa_secret_ciphertext=None, mfa_enabled=False,
                              mfa_last_step=None)
        self.repo.delete_recovery_codes(user_id)

    def mfa_reset(self, user_id: str, actor: str) -> bool:
        user = self.repo.get_user(user_id)
        if user is None:
            return False
        self._clear_mfa(user_id)
        self.revoke_user_sessions(user_id, actor=actor, reason="mfa_reset")
        self.audit.record("mfa.reset", actor=actor, user_id=user_id, username=user["username"])
        return True

    # --------------------------------------------------- one-time codes
    def _issue_code(self, purpose: str, user_id: str, auth_source: str,
                    ttl: timedelta) -> str:
        code = secrets.token_urlsafe(32)
        now = utcnow()
        self.repo.create_exchange_code(hash_secret(code), purpose, user_id, auth_source,
                                       now, now + ttl)
        return code

    def issue_sso_exchange_code(self, user: dict, auth_source: str) -> str:
        return self._issue_code("sso", user["id"], auth_source, EXCHANGE_CODE_TTL)

    def redeem_sso_exchange_code(self, code: str, client: str | None = None) -> dict:
        row = self.repo.consume_exchange_code(hash_secret(code or ""), "sso", utcnow())
        user = self.repo.get_user(row["user_id"]) if row else None
        if row is None or user is None or user["disabled"]:
            self.audit.record("sso.exchange_failed", client=client)
            raise AuthError(401, "invalid or expired sign-in code")
        self.audit.record("login.succeeded", actor=user["id"], username=user["username"],
                          method=row["auth_source"], client=client,
                          mfa_enrollment_required=False)
        # The IdP is responsible for the second factor of an SSO sign-in.
        return self.create_session(user, method=row["auth_source"])

    # ------------------------------------------------------- SSO mapping
    def map_sso_user(
        self, *, source: str, config: dict, external_id: str, email: str | None,
        email_verified: bool, username_hint: str | None, display_name: str | None,
        claimed_roles: list[str] | None, groups: list[str],
    ) -> dict:
        """Find, link or provision the account for a validated SSO identity, then
        apply role and workspace mapping. Raises SsoDenied.

        Linking by e-mail only ever targets accounts without a local password (SCIM
        or SSO provisioned): a local account — in particular a break-glass admin —
        can never be taken over by an IdP identity that happens to share its e-mail.
        """
        email = email.strip().lower() if email else None
        allowed = [d.strip().lower().lstrip("@") for d in config.get("allowed_domains") or []
                   if d.strip()]
        if allowed:
            domain = email.rsplit("@", 1)[-1] if email and "@" in email else ""
            if not (email_verified and domain in allowed):
                raise SsoDenied("domain_not_allowed")

        user = next(iter(self.repo.find_users(external_id=external_id, auth_source=source)),
                    None)
        if user is None and email and email_verified:
            candidates = {u["id"]: u for u in self.repo.find_users(email=email)}
            by_name = self.repo.get_user_by_username(email)
            if by_name is not None:
                candidates[by_name["id"]] = by_name
            if any(self.has_local_password(u) or u["break_glass"]
                   for u in candidates.values()):
                raise SsoDenied("local_account_conflict")
            if len(candidates) > 1:
                raise SsoDenied("ambiguous_account")
            if candidates:
                user = next(iter(candidates.values()))
                if user["auth_source"] == source and not user["external_id"]:
                    self.repo.update_user(user["id"], external_id=external_id)
        role_mapping = {str(k): v for k, v in (config.get("role_mapping") or {}).items()}
        default_role = config.get("default_role") or "viewer"
        mapped = highest_role([role_mapping[r] for r in claimed_roles or []
                               if r in role_mapping])
        created = False
        if user is None:
            if not config.get("auto_provision"):
                raise SsoDenied("not_provisioned")
            username = email if email and email_verified else None
            if username is None:
                hint = (username_hint or "").strip().lower()
                username = f"{source}-{hint or external_id}"[:255]
            if self.repo.get_user_by_username(username) is not None:
                raise SsoDenied("username_conflict")
            user_id = self.create_user(
                username, "", role=mapped or default_role, auth_source=source,
                email=email if email_verified else None, external_id=external_id,
                profile={"displayName": display_name} if display_name else None,
            )
            user = self.repo.get_user(user_id)
            created = True
            self.audit.record("sso.user_provisioned", actor=f"sso:{source}", user_id=user_id,
                              username=username, role=user["role"])
        if user["disabled"]:
            raise SsoDenied("account_disabled")
        if not created and claimed_roles is not None:
            # A role claim is configured: the IdP is authoritative for the role.
            new_role = mapped or default_role
            if new_role != user["role"]:
                self.repo.update_user(user["id"], role=new_role)
                self.audit.record("user.updated", actor=f"sso:{source}", user_id=user["id"],
                                  fields=["role"], role=new_role)
                user["role"] = new_role
        self.sync_group_workspaces(user, config.get("group_workspace_mapping") or {}, groups,
                                   actor=f"sso:{source}")
        return user

    def sync_group_workspaces(
        self, user: dict, mapping: dict, groups: list[str], *, actor: str
    ) -> None:
        """Membership of the *mapped* workspaces follows the IdP groups; workspaces
        not named in the mapping are left alone."""
        if not mapping:
            return
        desired = {mapping[g] for g in groups if g in mapping}
        current = {m["workspace_id"]: m for m in self.repo.workspaces_for_user(user["id"])}
        for ws in sorted(desired):
            if ws not in current and self.repo.get_workspace(ws) is not None:
                self.repo.set_workspace_member(ws, user["id"], user["role"])
                self.audit.record("workspace.member_set", workspace_id=ws, user_id=user["id"],
                                  role=user["role"], actor=actor)
        for ws in sorted(set(mapping.values()) - desired):
            if ws in current and self.repo.remove_workspace_member(ws, user["id"]):
                self.audit.record("workspace.member_removed", workspace_id=ws,
                                  user_id=user["id"], actor=actor)
