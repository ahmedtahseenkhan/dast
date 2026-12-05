"""Repository — the only place that talks to the ORM.

Synchronous by design (SQLite/psycopg). Async callers wrap hot-path calls in
``asyncio.to_thread``; single-row writes are sub-millisecond and called directly.
Reads return domain objects (Finding / InjectableInput) or plain dicts for scans,
so nothing above this layer imports the ORM.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from detection import Finding, Severity
from detection.cvss import from_vector as cvss_from_vector
from detection.evidence import from_dict as tx_from_dict
from detection.evidence import to_dict as tx_to_dict
from scanner.inputs import InjectableInput, InputLocation

from .db import Database
from .models import (
    ApiTokenRow,
    AssetRow,
    AuthorizationRow,
    CampaignRow,
    DiscoveredHostRow,
    FindingRow,
    FindingTriageHistoryRow,
    FindingTriageRow,
    InputRow,
    IntegrationSettingRow,
    IntelCveRow,
    IntelFeedMetaRow,
    LoginAttemptRow,
    MfaRecoveryCodeRow,
    OastInteractionRow,
    ReportScheduleRow,
    ReportShareRow,
    RetestOutcomeRow,
    ScanApiDefinitionRow,
    ScanCredentialsRow,
    ScanLoginRow,
    ScanPolicyRow,
    ScanRow,
    ScanTargetRow,
    SchedulerLeaseRow,
    ScheduleRow,
    ScopeConfigRow,
    SettingRow,
    SignInProfileRow,
    SsoConfigRow,
    SsoExchangeCodeRow,
    SsoRequestRow,
    SuppressionRuleRow,
    TargetVerificationRow,
    UserRow,
    WorkspaceMemberRow,
    WorkspaceRow,
)
from .secrets import decrypt_json, encrypt_json

WORKSPACE_ROLES = ("viewer", "operator", "admin")
ASSET_ENVIRONMENTS = ("prod", "staging", "dev", "other")
ASSET_CRITICALITIES = ("low", "medium", "high", "critical")
RETEST_OUTCOMES = ("still_present", "absent", "error")
# "identities": only a second identity (the IDOR check's) is stored for the scan.
SCAN_CREDENTIAL_KINDS = ("auth_headers", "oauth", "dynamic_token", "identities")
INTEGRATION_KINDS = (
    "slack", "webhook", "teams", "email",  # notification channels
    "jira", "github", "gitlab", "linear",  # issue trackers
    "splunk_hec", "syslog", "http_ndjson", "elastic", "sentinel",  # SIEM destinations
)
CHANNEL_INTEGRATION_KINDS = ("slack", "webhook", "teams", "email")
TRACKER_INTEGRATION_KINDS = ("jira", "github", "gitlab", "linear")
SIEM_INTEGRATION_KINDS = ("splunk_hec", "syslog", "http_ndjson", "elastic", "sentinel")
SHARE_FORMATS = ("html", "pdf", "json")
REPORT_SCHEDULE_FORMATS = ("pdf", "html")
VERIFICATION_METHODS = ("dns-txt", "http-file", "manual")
TOKEN_KINDS = ("api", "session", "scim")
AUTH_SOURCES = ("local", "oidc", "saml", "scim")
SSO_KINDS = ("oidc", "saml")
EXCHANGE_PURPOSES = ("sso", "mfa")


def _aware(dt: datetime | None) -> datetime | None:
    """SQLite drops tzinfo; treat stored naive timestamps as UTC on the way out."""
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _check(value: str, allowed: tuple[str, ...], what: str) -> str:
    """Enum-ish string columns are validated here, not by a DB CHECK constraint, so
    the error is a plain ValueError the API can turn into a 4xx — and so the set
    can grow without a migration."""
    if value not in allowed:
        raise ValueError(f"invalid {what} {value!r}; expected one of {', '.join(allowed)}")
    return value


class Repository:
    def __init__(self, db: Database) -> None:
        self._db = db

    # ------------------------------------------------------------------ scope
    def save_scope(self, rules: list[dict]) -> None:
        with self._db.Session() as s, s.begin():
            row = s.get(ScopeConfigRow, 1)
            if row is None:
                s.add(ScopeConfigRow(id=1, rules=rules))
            else:
                row.rules = rules

    def load_scope(self) -> list[dict]:
        with self._db.Session() as s:
            row = s.get(ScopeConfigRow, 1)
            return list(row.rules) if row and row.rules else []

    # ---------------------------------------------------------- authorizations
    def save_authorization(
        self, target: str, authorized_by: str, authorized_at: datetime, method: str, note: str
    ) -> None:
        with self._db.Session() as s, s.begin():
            row = s.get(AuthorizationRow, target)
            if row is None:
                s.add(
                    AuthorizationRow(
                        target=target,
                        authorized_by=authorized_by,
                        authorized_at=authorized_at,
                        method=method,
                        note=note,
                    )
                )
            else:
                row.authorized_by = authorized_by
                row.authorized_at = authorized_at
                row.method = method
                row.note = note

    def load_authorizations(self) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(select(AuthorizationRow)).all()
            return [
                {
                    "target": r.target,
                    "authorized_by": r.authorized_by,
                    "authorized_at": _aware(r.authorized_at),
                    "method": r.method,
                    "note": r.note,
                }
                for r in rows
            ]

    # ------------------------------------------------------------------ scans
    def create_scan(self, scan: dict) -> None:
        with self._db.Session() as s, s.begin():
            s.add(ScanRow(**scan))

    def update_scan(self, scan_id: str, **fields: Any) -> None:
        with self._db.Session() as s, s.begin():
            row = s.get(ScanRow, scan_id)
            if row is None:
                return
            for k, v in fields.items():
                setattr(row, k, v)

    def save_inputs(self, scan_id: str, inputs: list[InjectableInput]) -> None:
        with self._db.Session() as s, s.begin():
            s.execute(delete(InputRow).where(InputRow.scan_id == scan_id))
            s.add_all(
                InputRow(
                    scan_id=scan_id,
                    url=i.url,
                    method=i.method,
                    location=str(i.location),
                    name=i.name,
                    example_value=i.example_value,
                )
                for i in inputs
            )

    def save_findings(
        self, scan_id: str, findings: list[Finding], seen_at: datetime | None = None
    ) -> None:
        """Replace a scan's findings and stamp each fingerprint's lifecycle.

        Besides the ``findings`` rows this touches ``finding_triage``: ``last_seen``
        is set to ``seen_at`` (now) for every fingerprint in the batch and
        ``first_seen`` only where it is still null. A fingerprint with no triage row
        yet gets one with status "new" — that is bookkeeping, not a triage action,
        so it does *not* append to ``finding_triage_history``.
        """
        seen_at = seen_at or _utcnow()
        with self._db.Session() as s, s.begin():
            s.execute(delete(FindingRow).where(FindingRow.scan_id == scan_id))
            s.add_all(
                FindingRow(
                    scan_id=scan_id,
                    check_id=f.check_id,
                    title=f.title,
                    severity=str(f.severity),
                    confidence=f.confidence,
                    cwe=f.cwe,
                    owasp=f.owasp,
                    target_url=f.target_url,
                    param=f.param,
                    location=f.location,
                    method=f.method,
                    evidence=f.evidence,
                    remediation=f.remediation,
                    verified=f.verified,
                    transaction=tx_to_dict(f.transaction),
                    cvss_vector=f.cvss_vector,
                    subject=f.subject,
                )
                for f in findings
            )
            fingerprints = {f.fingerprint for f in findings}
            if not fingerprints:
                return
            # Fingerprints a finding replaces (per-page instances now reported once per
            # host, a key that now carries a subject). See detection/aggregation.py.
            legacy: dict[str, set[str]] = {}
            for f in findings:
                if f.legacy_fingerprints:
                    legacy.setdefault(f.fingerprint, set()).update(f.legacy_fingerprints)
            wanted = fingerprints | {fp for fps in legacy.values() for fp in fps}
            existing = {
                r.fingerprint: r
                for r in s.scalars(
                    select(FindingTriageRow).where(
                        FindingTriageRow.fingerprint.in_(list(wanted))
                    )
                ).all()
            }
            for fp in fingerprints:
                row = existing.get(fp)
                if row is None:
                    s.add(self._carried_triage(
                        fp, [existing[o] for o in legacy.get(fp, ()) if o in existing],
                        seen_at,
                    ))
                    continue
                if row.first_seen is None:
                    row.first_seen = seen_at
                row.last_seen = seen_at

    def list_scans(
        self, workspace_id: str | None = None, owner: str | None = None
    ) -> list[dict]:
        """All scans, oldest first. ``workspace_id``/``owner`` narrow to one tenant
        or one creator; both None (the default) is the pre-tenancy "everything"."""
        with self._db.Session() as s:
            stmt = select(ScanRow).order_by(ScanRow.created_at)
            if workspace_id is not None:
                stmt = stmt.where(ScanRow.workspace_id == workspace_id)
            if owner is not None:
                stmt = stmt.where(ScanRow.owner == owner)
            rows = s.scalars(stmt).all()
            return [self._scan_dict(r) for r in rows]

    def get_scan(self, scan_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(ScanRow, scan_id)
            return self._scan_dict(row) if row else None

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and its findings/inputs/login/credentials. Triage state and
        retest outcomes (keyed by fingerprint, shared across scans) are intentionally
        left intact."""
        with self._db.Session() as s, s.begin():
            row = s.get(ScanRow, scan_id)
            if row is None:
                return False
            s.execute(delete(FindingRow).where(FindingRow.scan_id == scan_id))
            s.execute(delete(InputRow).where(InputRow.scan_id == scan_id))
            s.execute(delete(ScanLoginRow).where(ScanLoginRow.scan_id == scan_id))
            s.execute(delete(ScanCredentialsRow).where(ScanCredentialsRow.scan_id == scan_id))
            s.execute(delete(ScanApiDefinitionRow).where(ScanApiDefinitionRow.scan_id == scan_id))
            # A share link never outlives the report it points at.
            s.execute(delete(ReportShareRow).where(ReportShareRow.scan_id == scan_id))
            s.delete(row)
            return True

    def delete_scans_by_status(self, statuses: list[str]) -> int:
        with self._db.Session() as s, s.begin():
            ids = list(s.scalars(select(ScanRow.id).where(ScanRow.status.in_(statuses))).all())
            if not ids:
                return 0
            s.execute(delete(FindingRow).where(FindingRow.scan_id.in_(ids)))
            s.execute(delete(InputRow).where(InputRow.scan_id.in_(ids)))
            s.execute(delete(ScanLoginRow).where(ScanLoginRow.scan_id.in_(ids)))
            s.execute(delete(ScanCredentialsRow).where(ScanCredentialsRow.scan_id.in_(ids)))
            s.execute(delete(ScanApiDefinitionRow).where(ScanApiDefinitionRow.scan_id.in_(ids)))
            s.execute(delete(ReportShareRow).where(ReportShareRow.scan_id.in_(ids)))
            s.execute(delete(ScanRow).where(ScanRow.id.in_(ids)))
            return len(ids)

    def save_scan_login(self, scan_id: str, login: dict) -> None:
        """Store a scan's login config, encrypted at rest."""
        ct = encrypt_json(login)
        with self._db.Session() as s, s.begin():
            row = s.get(ScanLoginRow, scan_id)
            if row is None:
                s.add(ScanLoginRow(scan_id=scan_id, ciphertext=ct))
            else:
                row.ciphertext = ct

    def get_scan_login(self, scan_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(ScanLoginRow, scan_id)
            return decrypt_json(row.ciphertext) if row else None

    def save_scan_credentials(self, scan_id: str, kind: str, payload: dict) -> None:
        """Store non-form credentials (static auth headers / an OAuth client) for a
        scan, encrypted at rest exactly like the form login. One row per scan: a
        second save replaces the first."""
        _check(kind, SCAN_CREDENTIAL_KINDS, "credential kind")
        ct = encrypt_json(payload)
        with self._db.Session() as s, s.begin():
            row = s.get(ScanCredentialsRow, scan_id)
            if row is None:
                s.add(ScanCredentialsRow(scan_id=scan_id, kind=kind, ciphertext=ct))
            else:
                row.kind = kind
                row.ciphertext = ct

    def get_scan_credentials(self, scan_id: str) -> dict | None:
        """``{"kind": ..., "payload": {...}}`` or None (no row, or undecryptable —
        a rotated key is treated as "no stored credentials", like the login)."""
        with self._db.Session() as s:
            row = s.get(ScanCredentialsRow, scan_id)
            if row is None:
                return None
            payload = decrypt_json(row.ciphertext)
            if payload is None:
                return None
            return {"kind": row.kind, "payload": payload}

    def delete_scan_credentials(self, scan_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(ScanCredentialsRow, scan_id)
            if row is None:
                return False
            s.delete(row)
            return True

    def save_scan_api_definition(self, scan_id: str, fmt: str, definition: dict) -> None:
        """Store the API definition a scan imports (``content`` plus optional
        ``environment`` / ``filename``), encrypted at rest. Replaces any earlier one."""
        ct = encrypt_json(definition)
        with self._db.Session() as s, s.begin():
            row = s.get(ScanApiDefinitionRow, scan_id)
            if row is None:
                s.add(ScanApiDefinitionRow(scan_id=scan_id, format=fmt, ciphertext=ct))
            else:
                row.format = fmt
                row.ciphertext = ct

    def get_scan_api_definition(self, scan_id: str) -> dict | None:
        """``{"format": ..., "content": ..., ...}`` or None (none stored, or the key
        rotated so it no longer decrypts)."""
        with self._db.Session() as s:
            row = s.get(ScanApiDefinitionRow, scan_id)
            if row is None:
                return None
            payload = decrypt_json(row.ciphertext)
            if payload is None:
                return None
            return {**payload, "format": row.format}

    def get_inputs(self, scan_id: str) -> list[InjectableInput]:
        with self._db.Session() as s:
            rows = s.scalars(select(InputRow).where(InputRow.scan_id == scan_id)).all()
            return [
                InjectableInput(
                    url=r.url,
                    method=r.method,
                    location=InputLocation(r.location),
                    name=r.name,
                    example_value=r.example_value,
                )
                for r in rows
            ]

    def get_findings(self, scan_id: str) -> list[Finding]:
        with self._db.Session() as s:
            rows = s.scalars(select(FindingRow).where(FindingRow.scan_id == scan_id)).all()
            return [self._finding_from_row(r) for r in rows]

    # ------------------------------------------------------------- api tokens
    def create_token(
        self,
        token_id: str,
        name: str,
        token_hash: str,
        prefix: str,
        role: str,
        created_at: datetime,
        kind: str = "api",
        expires_at: datetime | None = None,
        user_id: str | None = None,
        scope: str | None = None,
    ) -> None:
        _check(kind, TOKEN_KINDS, "token kind")
        with self._db.Session() as s, s.begin():
            s.add(
                ApiTokenRow(
                    id=token_id,
                    name=name,
                    token_hash=token_hash,
                    prefix=prefix,
                    role=role,
                    created_at=created_at,
                    kind=kind,
                    expires_at=expires_at,
                    user_id=user_id,
                    scope=scope,
                )
            )

    @staticmethod
    def _token_dict(r: ApiTokenRow) -> dict:
        return {
            "id": r.id,
            "name": r.name,
            "prefix": r.prefix,
            "role": r.role,
            "created_at": _aware(r.created_at),
            "kind": r.kind or "api",
            "expires_at": _aware(r.expires_at),
            "last_used_at": _aware(r.last_used_at),
            "user_id": r.user_id,
            "scope": r.scope,
        }

    def get_token_by_hash(self, token_hash: str) -> dict | None:
        with self._db.Session() as s:
            row = s.scalars(
                select(ApiTokenRow).where(ApiTokenRow.token_hash == token_hash)
            ).first()
            return self._token_dict(row) if row is not None else None

    def get_token(self, token_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(ApiTokenRow, token_id)
            return self._token_dict(row) if row is not None else None

    def list_tokens(self, kinds: tuple[str, ...] | None = None) -> list[dict]:
        with self._db.Session() as s:
            stmt = select(ApiTokenRow).order_by(ApiTokenRow.created_at)
            if kinds is not None:
                stmt = stmt.where(ApiTokenRow.kind.in_(kinds))
            return [self._token_dict(r) for r in s.scalars(stmt).all()]

    def list_sessions(self, user_id: str) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(
                select(ApiTokenRow)
                .where(ApiTokenRow.user_id == user_id, ApiTokenRow.kind == "session")
                .order_by(ApiTokenRow.created_at)
            ).all()
            return [self._token_dict(r) for r in rows]

    def touch_token(self, token_id: str, at: datetime) -> None:
        with self._db.Session() as s, s.begin():
            s.execute(update(ApiTokenRow).where(ApiTokenRow.id == token_id).values(
                last_used_at=at
            ))

    def set_token_scope(self, token_id: str, scope: str | None) -> None:
        with self._db.Session() as s, s.begin():
            s.execute(update(ApiTokenRow).where(ApiTokenRow.id == token_id).values(scope=scope))

    def clear_session_scopes(self, user_id: str) -> None:
        with self._db.Session() as s, s.begin():
            s.execute(
                update(ApiTokenRow)
                .where(ApiTokenRow.user_id == user_id, ApiTokenRow.kind == "session")
                .values(scope=None)
            )

    def delete_user_sessions(self, user_id: str, except_id: str | None = None) -> int:
        """Revoke every session of a user (optionally keeping the current one)."""
        with self._db.Session() as s, s.begin():
            stmt = delete(ApiTokenRow).where(
                ApiTokenRow.user_id == user_id, ApiTokenRow.kind == "session"
            )
            if except_id is not None:
                stmt = stmt.where(ApiTokenRow.id != except_id)
            return int(s.execute(stmt).rowcount or 0)

    def count_tokens(self) -> int:
        with self._db.Session() as s:
            return len(s.scalars(select(ApiTokenRow.id)).all())

    def delete_token(self, token_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(ApiTokenRow, token_id)
            if row is None:
                return False
            s.delete(row)
            return True

    # --------------------------------------------------------------- campaigns
    def create_campaign(
        self, campaign_id: str, name: str, client: str, authorized_by: str,
        scan_ids: list[str], created_at: datetime,
        owner: str | None = None, workspace_id: str | None = None,
    ) -> None:
        with self._db.Session() as s, s.begin():
            s.add(CampaignRow(
                id=campaign_id, name=name, client=client, authorized_by=authorized_by,
                scan_ids=json.dumps(scan_ids), created_at=created_at,
                owner=owner, workspace_id=workspace_id,
            ))

    @staticmethod
    def _campaign_dict(row: CampaignRow) -> dict:
        try:
            scan_ids = json.loads(row.scan_ids or "[]")
        except json.JSONDecodeError:
            scan_ids = []
        return {"id": row.id, "name": row.name, "client": row.client,
                "authorized_by": row.authorized_by, "scan_ids": scan_ids,
                "created_at": row.created_at,
                "owner": row.owner, "workspace_id": row.workspace_id}

    def get_campaign(self, campaign_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(CampaignRow, campaign_id)
            return self._campaign_dict(row) if row is not None else None

    def list_campaigns(
        self, workspace_id: str | None = None, owner: str | None = None
    ) -> list[dict]:
        with self._db.Session() as s:
            stmt = select(CampaignRow)
            if workspace_id is not None:
                stmt = stmt.where(CampaignRow.workspace_id == workspace_id)
            if owner is not None:
                stmt = stmt.where(CampaignRow.owner == owner)
            return [self._campaign_dict(r) for r in s.scalars(stmt).all()]

    def delete_campaign(self, campaign_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(CampaignRow, campaign_id)
            if row is None:
                return False
            s.delete(row)
            return True

    # ------------------------------------------------------------- login users
    def create_user(
        self, user_id: str, username: str, password_hash: str, salt: str,
        role: str, created_at: datetime, *, auth_source: str = "local",
        external_id: str | None = None, email: str | None = None,
        profile: dict | None = None, disabled: bool = False,
        password_changed_at: datetime | None = None,
    ) -> None:
        _check(auth_source, AUTH_SOURCES, "auth source")
        with self._db.Session() as s, s.begin():
            s.add(UserRow(
                id=user_id, username=username, password_hash=password_hash, salt=salt,
                role=role, created_at=created_at, auth_source=auth_source,
                external_id=external_id, email=email, profile=profile, disabled=disabled,
                mfa_enabled=False, break_glass=False, failed_logins=0,
                password_changed_at=password_changed_at,
            ))

    @staticmethod
    def _user_dict(row: UserRow) -> dict:
        """Full user record for the identity layer. Contains the password hash and
        the encrypted TOTP secret: never serialise this dict to a client."""
        return {
            "id": row.id, "username": row.username, "password_hash": row.password_hash,
            "salt": row.salt, "role": row.role, "disabled": bool(row.disabled),
            "created_at": _aware(row.created_at),
            "auth_source": row.auth_source or "local",
            "external_id": row.external_id, "email": row.email,
            "profile": dict(row.profile or {}),
            "mfa_secret_ciphertext": row.mfa_secret_ciphertext,
            "mfa_enabled": bool(row.mfa_enabled),
            "mfa_last_step": row.mfa_last_step,
            "failed_logins": int(row.failed_logins or 0),
            "locked_until": _aware(row.locked_until),
            "break_glass": bool(row.break_glass),
            "password_changed_at": _aware(row.password_changed_at),
        }

    def get_user_by_username(self, username: str) -> dict | None:
        with self._db.Session() as s:
            row = s.scalars(select(UserRow).where(UserRow.username == username)).first()
            return self._user_dict(row) if row is not None else None

    def get_user(self, user_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(UserRow, user_id)
            return self._user_dict(row) if row is not None else None

    def find_users(
        self, *, email: str | None = None, external_id: str | None = None,
        auth_source: str | None = None,
    ) -> list[dict]:
        with self._db.Session() as s:
            stmt = select(UserRow)
            if email is not None:
                stmt = stmt.where(UserRow.email == email)
            if external_id is not None:
                stmt = stmt.where(UserRow.external_id == external_id)
            if auth_source is not None:
                stmt = stmt.where(UserRow.auth_source == auth_source)
            return [self._user_dict(r) for r in s.scalars(stmt).all()]

    def list_users(self) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(select(UserRow).order_by(UserRow.created_at)).all()
            return [self._user_dict(r) for r in rows]

    def count_users(self) -> int:
        with self._db.Session() as s:
            return len(s.scalars(select(UserRow.id)).all())

    def set_user_password(
        self, username: str, password_hash: str, salt: str, at: datetime | None = None
    ) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.scalars(select(UserRow).where(UserRow.username == username)).first()
            if row is None:
                return False
            row.password_hash, row.salt = password_hash, salt
            row.password_changed_at = at or _utcnow()
            return True

    _USER_FIELDS = frozenset({
        "username", "role", "disabled", "auth_source", "external_id", "email", "profile",
        "mfa_secret_ciphertext", "mfa_enabled", "mfa_last_step", "failed_logins",
        "locked_until", "break_glass",
    })

    def update_user(self, user_id: str, **fields: Any) -> bool:
        unknown = set(fields) - self._USER_FIELDS
        if unknown:
            raise ValueError(f"unknown user fields: {sorted(unknown)}")
        if "auth_source" in fields:
            _check(fields["auth_source"], AUTH_SOURCES, "auth source")
        with self._db.Session() as s, s.begin():
            row = s.get(UserRow, user_id)
            if row is None:
                return False
            for key, value in fields.items():
                setattr(row, key, value)
            return True

    def advance_mfa_step(self, user_id: str, step: int) -> bool:
        """Record an accepted TOTP step only if it is newer than the last one — a
        conditional UPDATE, so two concurrent requests with the same code cannot
        both succeed."""
        with self._db.Session() as s, s.begin():
            result = s.execute(
                update(UserRow)
                .where(
                    UserRow.id == user_id,
                    (UserRow.mfa_last_step.is_(None)) | (UserRow.mfa_last_step < step),
                )
                .values(mfa_last_step=step)
            )
            return bool(result.rowcount)

    def delete_user(self, user_id: str) -> bool:
        """Delete a user with its sessions, recovery codes and memberships."""
        with self._db.Session() as s, s.begin():
            row = s.get(UserRow, user_id)
            if row is None:
                return False
            s.execute(delete(ApiTokenRow).where(ApiTokenRow.user_id == user_id))
            s.execute(delete(MfaRecoveryCodeRow).where(MfaRecoveryCodeRow.user_id == user_id))
            s.execute(delete(WorkspaceMemberRow).where(WorkspaceMemberRow.user_id == user_id))
            s.execute(delete(SsoExchangeCodeRow).where(SsoExchangeCodeRow.user_id == user_id))
            s.delete(row)
            return True

    # ---------------------------------------------------------- login lockout
    def get_login_attempt(self, username: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(LoginAttemptRow, username)
            if row is None:
                return None
            return {"username": row.username, "failures": int(row.failures or 0),
                    "window_started_at": _aware(row.window_started_at),
                    "locked_until": _aware(row.locked_until)}

    def record_login_failure(
        self, username: str, now: datetime, window: timedelta, max_failures: int,
        lockout: timedelta,
    ) -> dict:
        """Count a failure inside the rolling window; lock once it reaches the
        limit. Returns the attempt row after the update. Also prunes stale rows so
        guessing random usernames cannot grow the table without bound."""
        with self._db.Session() as s, s.begin():
            s.execute(delete(LoginAttemptRow).where(
                LoginAttemptRow.window_started_at < now - window - lockout,
                (LoginAttemptRow.locked_until.is_(None))
                | (LoginAttemptRow.locked_until < now),
                LoginAttemptRow.username != username,
            ))
            row = s.get(LoginAttemptRow, username)
            if row is None:
                row = LoginAttemptRow(username=username, failures=0, window_started_at=now)
                s.add(row)
            started = _aware(row.window_started_at) or now
            locked = _aware(row.locked_until)
            if locked is not None and locked <= now:
                row.locked_until, locked = None, None
                row.failures, started = 0, now
            if now - started > window:
                row.failures, started = 0, now
            row.window_started_at = started
            row.failures = int(row.failures or 0) + 1
            newly_locked = False
            if row.failures >= max_failures and locked is None:
                row.locked_until = now + lockout
                newly_locked = True
            user = s.scalars(select(UserRow).where(UserRow.username == username)).first()
            if user is not None:
                user.failed_logins = row.failures
                user.locked_until = row.locked_until
            return {"username": username, "failures": row.failures,
                    "window_started_at": started, "locked_until": _aware(row.locked_until),
                    "newly_locked": newly_locked}

    def clear_login_failures(self, username: str) -> None:
        with self._db.Session() as s, s.begin():
            s.execute(delete(LoginAttemptRow).where(LoginAttemptRow.username == username))
            s.execute(update(UserRow).where(UserRow.username == username).values(
                failed_logins=0, locked_until=None
            ))

    # ------------------------------------------------------ MFA recovery codes
    def replace_recovery_codes(self, user_id: str, code_hashes: list[str], at: datetime) -> None:
        with self._db.Session() as s, s.begin():
            s.execute(delete(MfaRecoveryCodeRow).where(MfaRecoveryCodeRow.user_id == user_id))
            for h in code_hashes:
                s.add(MfaRecoveryCodeRow(user_id=user_id, code_hash=h, created_at=at))

    def use_recovery_code(self, user_id: str, code_hash: str, at: datetime) -> bool:
        """Consume one unused code atomically (conditional UPDATE)."""
        with self._db.Session() as s, s.begin():
            result = s.execute(
                update(MfaRecoveryCodeRow)
                .where(
                    MfaRecoveryCodeRow.user_id == user_id,
                    MfaRecoveryCodeRow.code_hash == code_hash,
                    MfaRecoveryCodeRow.used_at.is_(None),
                )
                .values(used_at=at)
            )
            return bool(result.rowcount)

    def count_unused_recovery_codes(self, user_id: str) -> int:
        with self._db.Session() as s:
            return len(s.scalars(select(MfaRecoveryCodeRow.id).where(
                MfaRecoveryCodeRow.user_id == user_id, MfaRecoveryCodeRow.used_at.is_(None)
            )).all())

    def delete_recovery_codes(self, user_id: str) -> None:
        with self._db.Session() as s, s.begin():
            s.execute(delete(MfaRecoveryCodeRow).where(MfaRecoveryCodeRow.user_id == user_id))

    # ------------------------------------------------------------ SSO config
    def get_sso_config(self, kind: str) -> dict | None:
        """Decrypted provider config, or None when unset (or undecryptable after a
        key rotation — the admin re-enters it)."""
        _check(kind, SSO_KINDS, "sso kind")
        with self._db.Session() as s:
            row = s.get(SsoConfigRow, kind)
            if row is None:
                return None
            config = decrypt_json(row.config_ciphertext)
            if config is None:
                return None
            config["updated_at"] = _aware(row.updated_at)
            return config

    def save_sso_config(self, kind: str, config: dict, at: datetime | None = None) -> None:
        _check(kind, SSO_KINDS, "sso kind")
        now = at or _utcnow()
        payload = {k: v for k, v in config.items() if k != "updated_at"}
        with self._db.Session() as s, s.begin():
            row = s.get(SsoConfigRow, kind)
            if row is None:
                s.add(SsoConfigRow(kind=kind, config_ciphertext=encrypt_json(payload),
                                   updated_at=now))
            else:
                row.config_ciphertext = encrypt_json(payload)
                row.updated_at = now

    # ---------------------------------------------------------- SSO requests
    def create_sso_request(
        self, request_id: str, kind: str, *, redirect: str, created_at: datetime,
        expires_at: datetime, nonce: str | None = None, pkce_verifier: str | None = None,
        relay_state: str | None = None,
    ) -> None:
        _check(kind, SSO_KINDS, "sso kind")
        with self._db.Session() as s, s.begin():
            s.execute(delete(SsoRequestRow).where(SsoRequestRow.expires_at < created_at))
            s.add(SsoRequestRow(
                id=request_id, kind=kind, nonce=nonce, pkce_verifier=pkce_verifier,
                relay_state=relay_state, redirect=redirect, created_at=created_at,
                expires_at=expires_at, used=False,
            ))

    def consume_sso_request(self, request_id: str, kind: str, now: datetime) -> dict | None:
        """Single use: flip ``used`` with a conditional UPDATE, then read the row.
        A replayed or expired state returns None."""
        with self._db.Session() as s, s.begin():
            result = s.execute(
                update(SsoRequestRow)
                .where(
                    SsoRequestRow.id == request_id,
                    SsoRequestRow.kind == kind,
                    SsoRequestRow.used.is_(False),
                    SsoRequestRow.expires_at > now,
                )
                .values(used=True)
            )
            if not result.rowcount:
                return None
            row = s.get(SsoRequestRow, request_id)
            return {"id": row.id, "kind": row.kind, "nonce": row.nonce,
                    "pkce_verifier": row.pkce_verifier, "relay_state": row.relay_state,
                    "redirect": row.redirect, "expires_at": _aware(row.expires_at)}

    # ------------------------------------------------- exchange / MFA codes
    def create_exchange_code(
        self, code_hash: str, purpose: str, user_id: str, auth_source: str,
        created_at: datetime, expires_at: datetime,
    ) -> None:
        _check(purpose, EXCHANGE_PURPOSES, "exchange purpose")
        with self._db.Session() as s, s.begin():
            s.execute(delete(SsoExchangeCodeRow).where(SsoExchangeCodeRow.expires_at < created_at))
            s.add(SsoExchangeCodeRow(
                id=code_hash, purpose=purpose, user_id=user_id, auth_source=auth_source,
                created_at=created_at, expires_at=expires_at, used=False,
            ))

    def peek_exchange_code(self, code_hash: str, purpose: str, now: datetime) -> dict | None:
        """An unused, unexpired code without consuming it (the MFA step checks the
        second factor before spending the challenge)."""
        with self._db.Session() as s:
            row = s.get(SsoExchangeCodeRow, code_hash)
            if (row is None or row.purpose != purpose or row.used
                    or (_aware(row.expires_at) or now) <= now):
                return None
            return {"user_id": row.user_id, "auth_source": row.auth_source,
                    "expires_at": _aware(row.expires_at)}

    def consume_exchange_code(self, code_hash: str, purpose: str, now: datetime) -> dict | None:
        with self._db.Session() as s, s.begin():
            result = s.execute(
                update(SsoExchangeCodeRow)
                .where(
                    SsoExchangeCodeRow.id == code_hash,
                    SsoExchangeCodeRow.purpose == purpose,
                    SsoExchangeCodeRow.used.is_(False),
                    SsoExchangeCodeRow.expires_at > now,
                )
                .values(used=True)
            )
            if not result.rowcount:
                return None
            row = s.get(SsoExchangeCodeRow, code_hash)
            return {"user_id": row.user_id, "auth_source": row.auth_source}

    # ------------------------------------------------------- oast interactions
    def save_oast_interaction(
        self,
        token: str,
        method: str,
        path: str,
        remote_addr: str,
        headers: dict,
        timestamp: datetime,
    ) -> None:
        with self._db.Session() as s, s.begin():
            s.add(
                OastInteractionRow(
                    token=token,
                    method=method,
                    path=path,
                    remote_addr=remote_addr,
                    headers=headers,
                    timestamp=timestamp,
                )
            )

    def load_oast_interactions(self, token: str) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(
                select(OastInteractionRow)
                .where(OastInteractionRow.token == token)
                .order_by(OastInteractionRow.id)
            ).all()
            return [
                {
                    "token": r.token,
                    "method": r.method,
                    "path": r.path,
                    "remote_addr": r.remote_addr,
                    "headers": dict(r.headers or {}),
                    "timestamp": _aware(r.timestamp),
                }
                for r in rows
            ]

    def list_all_findings(self) -> list[Finding]:
        with self._db.Session() as s:
            rows = s.scalars(select(FindingRow)).all()
            return [self._finding_from_row(r) for r in rows]

    @staticmethod
    def _carried_triage(
        fp: str, previous: list[FindingTriageRow], seen_at: datetime
    ) -> FindingTriageRow:
        """The triage row for a fingerprint seen for the first time.

        ``previous`` are the rows of the fingerprints it replaces. When they agree on a
        verdict, the verdict carries over with its note, owner and original time, so a
        finding reported once per host keeps what the user decided about its per-page
        instances. When they disagree (one page marked false positive, another not),
        or there are none, it starts as "new" so the user looks again: no verdict is
        stretched over something it was not given for.
        """
        statuses = {r.status for r in previous}
        if len(statuses) == 1 and next(iter(statuses)) != "new":
            src = max(previous, key=lambda r: _aware(r.updated_at) or seen_at)
            firsts = [_aware(r.first_seen) for r in previous if r.first_seen is not None]
            return FindingTriageRow(
                fingerprint=fp,
                status=src.status,
                note=src.note,
                updated_by=src.updated_by,
                updated_at=src.updated_at,
                assignee=src.assignee,
                due_at=src.due_at,
                first_seen=min(firsts) if firsts else seen_at,
                last_seen=seen_at,
            )
        return FindingTriageRow(
            fingerprint=fp,
            status="new",
            note="",
            updated_by="",
            updated_at=seen_at,
            first_seen=seen_at,
            last_seen=seen_at,
        )

    @staticmethod
    def _finding_from_row(r: FindingRow) -> Finding:
        return Finding(
            check_id=r.check_id,
            title=r.title,
            severity=Severity(r.severity),
            confidence=r.confidence,
            cwe=r.cwe,
            target_url=r.target_url,
            param=r.param,
            location=r.location,
            method=r.method,
            owasp=r.owasp,
            evidence=dict(r.evidence or {}),
            remediation=r.remediation,
            verified=r.verified,
            transaction=tx_from_dict(r.transaction),
            cvss=cvss_from_vector(r.cvss_vector or ""),
            subject=r.subject or "",
        )

    # -------------------------------------------------------------- triage
    def set_triage(
        self,
        fingerprint: str,
        status: str,
        note: str,
        updated_by: str,
        updated_at: datetime,
        assignee: str | None = None,
        due_at: datetime | None = None,
    ) -> None:
        """Record a triage verdict and append it to the history.

        ``assignee``/``due_at`` are *unchanged* when None (the pre-lifecycle callers
        never pass them); pass ``""`` to clear the assignee. Every call appends a
        history row — a verdict re-affirmed with the same values is still a thing
        someone did, and the history is the record of who did what, not a diff.
        """
        with self._db.Session() as s, s.begin():
            row = s.get(FindingTriageRow, fingerprint)
            if row is None:
                row = FindingTriageRow(
                    fingerprint=fingerprint,
                    status=status,
                    note=note,
                    updated_by=updated_by,
                    updated_at=updated_at,
                    assignee=assignee or None,
                    due_at=due_at,
                )
                s.add(row)
            else:
                row.status = status
                row.note = note
                row.updated_by = updated_by
                row.updated_at = updated_at
                if assignee is not None:
                    row.assignee = assignee or None
                if due_at is not None:
                    row.due_at = due_at
            s.add(
                FindingTriageHistoryRow(
                    fingerprint=fingerprint,
                    status=status,
                    note=note,
                    assignee=row.assignee,
                    actor=updated_by,
                    at=updated_at,
                )
            )

    def append_triage_history(
        self,
        fingerprint: str,
        status: str,
        note: str = "",
        assignee: str | None = None,
        actor: str = "",
        at: datetime | None = None,
    ) -> int:
        """Append a history row without touching the current triage state — for
        events that are worth recording but are not a verdict (e.g. an automated
        re-open). Returns the new row id."""
        with self._db.Session() as s, s.begin():
            row = FindingTriageHistoryRow(
                fingerprint=fingerprint,
                status=status,
                note=note,
                assignee=assignee,
                actor=actor,
                at=at or _utcnow(),
            )
            s.add(row)
            s.flush()
            return int(row.id)

    def triage_history(self, fingerprint: str, limit: int | None = None) -> list[dict]:
        """History rows for one fingerprint, newest first."""
        with self._db.Session() as s:
            stmt = (
                select(FindingTriageHistoryRow)
                .where(FindingTriageHistoryRow.fingerprint == fingerprint)
                .order_by(FindingTriageHistoryRow.at.desc(), FindingTriageHistoryRow.id.desc())
            )
            if limit is not None:
                stmt = stmt.limit(limit)
            return [
                {
                    "id": r.id,
                    "fingerprint": r.fingerprint,
                    "status": r.status,
                    "note": r.note,
                    "assignee": r.assignee,
                    "actor": r.actor,
                    "at": _aware(r.at),
                }
                for r in s.scalars(stmt).all()
            ]

    def triage_history_for(self, fingerprints: list[str] | None = None) -> list[dict]:
        """History rows for many fingerprints (all when None), oldest first — the
        input the trend and MTTR metrics reconstruct statuses from."""
        with self._db.Session() as s:
            stmt = select(FindingTriageHistoryRow).order_by(
                FindingTriageHistoryRow.at, FindingTriageHistoryRow.id
            )
            if fingerprints is not None:
                if not fingerprints:
                    return []
                stmt = stmt.where(FindingTriageHistoryRow.fingerprint.in_(fingerprints))
            return [
                {
                    "id": r.id,
                    "fingerprint": r.fingerprint,
                    "status": r.status,
                    "at": _aware(r.at),
                }
                for r in s.scalars(stmt).all()
            ]

    def get_triage_map(self, fingerprints: list[str] | None = None) -> dict[str, dict]:
        with self._db.Session() as s:
            stmt = select(FindingTriageRow)
            if fingerprints is not None:
                stmt = stmt.where(FindingTriageRow.fingerprint.in_(fingerprints))
            rows = s.scalars(stmt).all()
            return {
                r.fingerprint: {
                    "status": r.status,
                    "note": r.note,
                    "updated_by": r.updated_by,
                    "updated_at": _aware(r.updated_at),
                    "assignee": r.assignee,
                    "due_at": _aware(r.due_at),
                    "first_seen": _aware(r.first_seen),
                    "last_seen": _aware(r.last_seen),
                    "sla_notified_at": _aware(r.sla_notified_at),
                    "ticket_url": r.ticket_url,
                    "ticket_key": r.ticket_key,
                    "ticket_integration_id": r.ticket_integration_id,
                }
                for r in rows
            }

    # ------------------------------------------------------- suppression rules
    @staticmethod
    def _rule_dict(r: SuppressionRuleRow) -> dict:
        return {
            "id": r.id,
            "check_id": r.check_id,
            "host": r.host,
            "path_pattern": r.path_pattern,
            "param": r.param,
            "location": r.location,
            "status": r.status,
            "note": r.note,
            "source_fingerprint": r.source_fingerprint,
            "owner": r.owner,
            "workspace_id": r.workspace_id,
            "created_at": _aware(r.created_at),
            "hits": r.hits or 0,
            "last_matched_at": _aware(r.last_matched_at),
        }

    # ------------------------------------------------------------ scan policies
    @staticmethod
    def _policy_dict(r: ScanPolicyRow) -> dict:
        return {
            "id": r.id, "name": r.name, "description": r.description or "",
            "base": r.base, "checks": list(r.checks or []), "known": list(r.known or []),
            "include_new": bool(r.include_new),
            "attack": dict(r.attack) if r.attack else None, "created_by": r.created_by,
            "created_at": _aware(r.created_at), "updated_at": _aware(r.updated_at),
        }

    def create_policy(self, policy: dict) -> dict:
        """Store a custom policy. ``policy`` carries every column but the timestamps."""
        now = _utcnow()
        with self._db.Session() as s, s.begin():
            row = ScanPolicyRow(**policy, created_at=now, updated_at=now)
            s.add(row)
            s.flush()
            return self._policy_dict(row)

    def list_policies(self) -> list[dict]:
        """Every custom policy, by name."""
        with self._db.Session() as s:
            rows = s.scalars(select(ScanPolicyRow).order_by(ScanPolicyRow.name)).all()
            return [self._policy_dict(r) for r in rows]

    def get_policy(self, policy_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(ScanPolicyRow, policy_id)
            return self._policy_dict(row) if row is not None else None

    def update_policy(self, policy_id: str, **changes: Any) -> dict | None:
        """Set the given columns (name, description, checks, known, include_new,
        attack)."""
        with self._db.Session() as s, s.begin():
            row = s.get(ScanPolicyRow, policy_id)
            if row is None:
                return None
            for key, value in changes.items():
                setattr(row, key, value)
            row.updated_at = _utcnow()
            s.flush()
            return self._policy_dict(row)

    def delete_policy(self, policy_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(ScanPolicyRow, policy_id)
            if row is None:
                return False
            s.delete(row)
            return True

    def policy_usage(self, policy_id: str) -> dict[str, list[dict]]:
        """Saved targets and schedules whose scans would run this policy, so deleting
        it can be refused while something still depends on it."""
        with self._db.Session() as s:
            targets = s.scalars(
                select(ScanTargetRow).where(ScanTargetRow.profile == policy_id)
            ).all()
            schedules = s.scalars(
                select(ScheduleRow).where(ScheduleRow.profile == policy_id)
            ).all()
            return {
                "targets": [{"id": t.id, "name": t.name} for t in targets],
                "schedules": [{"id": r.id, "seed_url": r.seed_url} for r in schedules],
            }

    def create_suppression_rule(self, rule: dict) -> dict:
        """Store a rule. ``rule`` carries every column but ``hits``/``last_matched_at``."""
        with self._db.Session() as s, s.begin():
            row = SuppressionRuleRow(**rule, hits=0)
            s.add(row)
            s.flush()
            return self._rule_dict(row)

    def list_suppression_rules(self) -> list[dict]:
        """Every rule, oldest first. Visibility is the caller's job."""
        with self._db.Session() as s:
            rows = s.scalars(
                select(SuppressionRuleRow).order_by(SuppressionRuleRow.created_at)
            ).all()
            return [self._rule_dict(r) for r in rows]

    def get_suppression_rule(self, rule_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(SuppressionRuleRow, rule_id)
            return self._rule_dict(row) if row is not None else None

    def delete_suppression_rule(self, rule_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(SuppressionRuleRow, rule_id)
            if row is None:
                return False
            s.delete(row)
            return True

    def record_suppression_hits(self, hits: dict[str, int], at: datetime) -> None:
        """Add ``hits[rule_id]`` to each rule's counter and stamp ``last_matched_at``."""
        if not hits:
            return
        with self._db.Session() as s, s.begin():
            for rule_id, n in hits.items():
                row = s.get(SuppressionRuleRow, rule_id)
                if row is None:
                    continue  # deleted while the scan ran
                row.hits = (row.hits or 0) + n
                row.last_matched_at = at

    def set_triage_ticket(
        self,
        fingerprint: str,
        url: str | None,
        key: str | None,
        integration_id: str | None,
        at: datetime | None = None,
    ) -> None:
        """Attach (or, with all None, clear) the tracker ticket for a fingerprint.
        Creates a "new" triage row if the fingerprint has none yet."""
        at = at or _utcnow()
        with self._db.Session() as s, s.begin():
            row = s.get(FindingTriageRow, fingerprint)
            if row is None:
                row = FindingTriageRow(
                    fingerprint=fingerprint, status="new", note="", updated_by="",
                    updated_at=at,
                )
                s.add(row)
            row.ticket_url = url
            row.ticket_key = key
            row.ticket_integration_id = integration_id

    def mark_sla_notified(self, fingerprint: str, at: datetime | None = None) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(FindingTriageRow, fingerprint)
            if row is None:
                return False
            row.sla_notified_at = at or _utcnow()
            return True

    def ticketed_triage(self) -> list[dict]:
        """Triage rows that carry a tracker ticket, with the ticket fields."""
        with self._db.Session() as s:
            rows = s.scalars(
                select(FindingTriageRow).where(FindingTriageRow.ticket_key.is_not(None))
            ).all()
            return [
                {
                    "fingerprint": r.fingerprint,
                    "status": r.status,
                    "ticket_url": r.ticket_url,
                    "ticket_key": r.ticket_key,
                    "ticket_integration_id": r.ticket_integration_id,
                }
                for r in rows
            ]

    # ------------------------------------------------------------- retests
    def append_retest_outcome(
        self,
        fingerprint: str,
        outcome: str,
        scan_id: str | None = None,
        detail: str = "",
        at: datetime | None = None,
    ) -> int:
        _check(outcome, RETEST_OUTCOMES, "retest outcome")
        with self._db.Session() as s, s.begin():
            row = RetestOutcomeRow(
                fingerprint=fingerprint,
                scan_id=scan_id,
                outcome=outcome,
                at=at or _utcnow(),
                detail=detail,
            )
            s.add(row)
            s.flush()
            return int(row.id)

    def list_retest_outcomes(self, fingerprint: str, limit: int | None = None) -> list[dict]:
        """Retest outcomes for one fingerprint, newest first."""
        with self._db.Session() as s:
            stmt = (
                select(RetestOutcomeRow)
                .where(RetestOutcomeRow.fingerprint == fingerprint)
                .order_by(RetestOutcomeRow.at.desc(), RetestOutcomeRow.id.desc())
            )
            if limit is not None:
                stmt = stmt.limit(limit)
            return [
                {
                    "id": r.id,
                    "fingerprint": r.fingerprint,
                    "scan_id": r.scan_id,
                    "outcome": r.outcome,
                    "at": _aware(r.at),
                    "detail": r.detail,
                }
                for r in s.scalars(stmt).all()
            ]

    @staticmethod
    def _scan_dict(r: ScanRow) -> dict:
        return {
            "id": r.id,
            "seed_url": r.seed_url,
            "target": r.target,
            "status": r.status,
            "max_depth": r.max_depth,
            "max_pages": r.max_pages,
            "active": r.active,
            "created_at": _aware(r.created_at),
            "started_at": _aware(r.started_at),
            "finished_at": _aware(r.finished_at),
            "result": dict(r.result) if r.result else None,
            "error": r.error,
            "owner": r.owner,
            "workspace_id": r.workspace_id,
            "asset_id": r.asset_id,
            "rate_limit_rps": r.rate_limit_rps,
            # None = a row from before these columns (see the scan_config fallback).
            "dynamic": r.dynamic,
            "allow_destructive": r.allow_destructive,
            "profile": r.profile,
            "exclude_paths": list(r.exclude_paths) if r.exclude_paths is not None else None,
            "saved_target_id": r.saved_target_id,
            "api_definition": dict(r.api_definition) if r.api_definition else None,
            "site_type": r.site_type,
            "endpoint_filter": list(r.endpoint_filter) if r.endpoint_filter else None,
            "attestation": dict(r.attestation) if r.attestation else None,
            "additional_origins": list(r.additional_origins or []) or None,
            "speed": dict(r.speed) if r.speed else None,
            "retest_of": r.retest_of,
            "window": dict(r.window) if r.window else None,
            "continues": r.continues,
            "incremental_of": r.incremental_of,
        }

    # ---------------------------------------------------------- workspaces
    def create_workspace(
        self, workspace_id: str, name: str, created_at: datetime | None = None
    ) -> dict:
        with self._db.Session() as s, s.begin():
            row = WorkspaceRow(id=workspace_id, name=name, created_at=created_at or _utcnow())
            s.add(row)
            return self._workspace_dict(row)

    @staticmethod
    def _workspace_dict(r: WorkspaceRow) -> dict:
        return {"id": r.id, "name": r.name, "created_at": _aware(r.created_at)}

    def get_workspace(self, workspace_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(WorkspaceRow, workspace_id)
            return self._workspace_dict(row) if row else None

    def list_workspaces(self) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(select(WorkspaceRow).order_by(WorkspaceRow.created_at)).all()
            return [self._workspace_dict(r) for r in rows]

    def update_workspace(self, workspace_id: str, name: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(WorkspaceRow, workspace_id)
            if row is None:
                return False
            row.name = name
            return True

    def delete_workspace(self, workspace_id: str) -> bool:
        """Delete a workspace and its memberships. Scans, campaigns, assets and
        schedules that referenced it keep their ``workspace_id`` (a dangling id is
        harmless — it filters like any other — and silently deleting a tenant's
        scans is not something a DELETE on a workspace should do)."""
        with self._db.Session() as s, s.begin():
            row = s.get(WorkspaceRow, workspace_id)
            if row is None:
                return False
            s.execute(
                delete(WorkspaceMemberRow).where(WorkspaceMemberRow.workspace_id == workspace_id)
            )
            s.execute(
                update(AssetRow)
                .where(AssetRow.workspace_id == workspace_id)
                .values(workspace_id=None)
            )
            s.delete(row)
            return True

    def set_workspace_member(self, workspace_id: str, user_id: str, role: str) -> None:
        """Add a member or change their role (idempotent upsert)."""
        _check(role, WORKSPACE_ROLES, "workspace role")
        with self._db.Session() as s, s.begin():
            row = s.get(WorkspaceMemberRow, (workspace_id, user_id))
            if row is None:
                s.add(WorkspaceMemberRow(workspace_id=workspace_id, user_id=user_id, role=role))
            else:
                row.role = role

    def remove_workspace_member(self, workspace_id: str, user_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(WorkspaceMemberRow, (workspace_id, user_id))
            if row is None:
                return False
            s.delete(row)
            return True

    def list_workspace_members(self, workspace_id: str) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(
                select(WorkspaceMemberRow)
                .where(WorkspaceMemberRow.workspace_id == workspace_id)
                .order_by(WorkspaceMemberRow.user_id)
            ).all()
            return [
                {"workspace_id": r.workspace_id, "user_id": r.user_id, "role": r.role}
                for r in rows
            ]

    def workspaces_for_user(self, user_id: str) -> list[dict]:
        """Memberships of one user — what the API needs to scope a listing."""
        with self._db.Session() as s:
            rows = s.scalars(
                select(WorkspaceMemberRow).where(WorkspaceMemberRow.user_id == user_id)
            ).all()
            return [
                {"workspace_id": r.workspace_id, "user_id": r.user_id, "role": r.role}
                for r in rows
            ]

    # -------------------------------------------------------------- assets
    def create_asset(
        self,
        asset_id: str,
        host: str,
        workspace_id: str | None = None,
        environment: str = "other",
        owner: str = "",
        criticality: str = "medium",
        tags: list[str] | None = None,
        created_at: datetime | None = None,
    ) -> dict:
        """Register a host. Raises ValueError if (workspace, host) already exists —
        including the workspace-less case, which the SQL UNIQUE cannot police
        because NULLs never compare equal."""
        _check(environment, ASSET_ENVIRONMENTS, "asset environment")
        _check(criticality, ASSET_CRITICALITIES, "asset criticality")
        with self._db.Session() as s, s.begin():
            same_ws = (
                AssetRow.workspace_id.is_(None)
                if workspace_id is None
                else AssetRow.workspace_id == workspace_id
            )
            dup = s.scalars(select(AssetRow.id).where(AssetRow.host == host, same_ws)).first()
            if dup is not None:
                raise ValueError(f"asset {host!r} already exists in this workspace")
            row = AssetRow(
                id=asset_id,
                workspace_id=workspace_id,
                host=host,
                environment=environment,
                owner=owner,
                criticality=criticality,
                tags=list(tags or []),
                created_at=created_at or _utcnow(),
            )
            s.add(row)
            try:
                s.flush()
            except IntegrityError as exc:
                raise ValueError(f"asset {host!r} already exists in this workspace") from exc
            return self._asset_dict(row)

    @staticmethod
    def _asset_dict(r: AssetRow) -> dict:
        return {
            "id": r.id,
            "workspace_id": r.workspace_id,
            "host": r.host,
            "environment": r.environment,
            "owner": r.owner,
            "criticality": r.criticality,
            "tags": list(r.tags or []),
            "created_at": _aware(r.created_at),
        }

    def get_asset(self, asset_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(AssetRow, asset_id)
            return self._asset_dict(row) if row else None

    def find_asset(self, host: str, workspace_id: str | None = None) -> dict | None:
        with self._db.Session() as s:
            stmt = select(AssetRow).where(AssetRow.host == host)
            stmt = stmt.where(
                AssetRow.workspace_id.is_(None) if workspace_id is None
                else AssetRow.workspace_id == workspace_id
            )
            row = s.scalars(stmt).first()
            return self._asset_dict(row) if row else None

    def list_assets(self, workspace_id: str | None = None) -> list[dict]:
        """All assets, or only one workspace's when ``workspace_id`` is given."""
        with self._db.Session() as s:
            stmt = select(AssetRow).order_by(AssetRow.host)
            if workspace_id is not None:
                stmt = stmt.where(AssetRow.workspace_id == workspace_id)
            return [self._asset_dict(r) for r in s.scalars(stmt).all()]

    def update_asset(self, asset_id: str, **fields: Any) -> bool:
        """Update any of environment/owner/criticality/tags/host/workspace_id."""
        if "environment" in fields:
            _check(fields["environment"], ASSET_ENVIRONMENTS, "asset environment")
        if "criticality" in fields:
            _check(fields["criticality"], ASSET_CRITICALITIES, "asset criticality")
        allowed = {"environment", "owner", "criticality", "tags", "host", "workspace_id"}
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"cannot update asset field(s): {', '.join(sorted(unknown))}")
        with self._db.Session() as s, s.begin():
            row = s.get(AssetRow, asset_id)
            if row is None:
                return False
            for k, v in fields.items():
                setattr(row, k, list(v) if k == "tags" else v)
            return True

    def delete_asset(self, asset_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(AssetRow, asset_id)
            if row is None:
                return False
            s.delete(row)
            return True

    # ----------------------------------------------------------- schedules
    def create_schedule(
        self,
        schedule_id: str,
        seed_url: str,
        spec: str,
        kind: str = "cron",
        max_depth: int = 2,
        max_pages: int = 50,
        active: bool = True,
        dynamic: bool = False,
        profile: str = "",
        authorized_by: str = "",
        enabled: bool = True,
        next_run_at: datetime | None = None,
        created_at: datetime | None = None,
        owner: str | None = None,
        workspace_id: str | None = None,
        allow_destructive: bool = False,
        rate_limit_rps: float | None = None,
        exclude_paths: list[str] | None = None,
        target_id: str | None = None,
        additional_origins: list[str] | None = None,
        speed: dict | None = None,
        window: dict | None = None,
    ) -> dict:
        with self._db.Session() as s, s.begin():
            row = ScheduleRow(
                id=schedule_id,
                seed_url=seed_url,
                spec=spec,
                kind=kind,
                max_depth=max_depth,
                max_pages=max_pages,
                active=active,
                dynamic=dynamic,
                profile=profile,
                authorized_by=authorized_by,
                enabled=enabled,
                next_run_at=next_run_at,
                last_run_at=None,
                created_at=created_at or _utcnow(),
                owner=owner,
                workspace_id=workspace_id,
                allow_destructive=allow_destructive,
                rate_limit_rps=rate_limit_rps,
                exclude_paths=list(exclude_paths) if exclude_paths else None,
                target_id=target_id,
                additional_origins=list(additional_origins or []) or None,
                speed=dict(speed) if speed else None,
                window=dict(window) if window else None,
            )
            s.add(row)
            return self._schedule_dict(row)

    @staticmethod
    def _schedule_dict(r: ScheduleRow) -> dict:
        return {
            "id": r.id,
            "seed_url": r.seed_url,
            "spec": r.spec,
            "kind": r.kind,
            "max_depth": r.max_depth,
            "max_pages": r.max_pages,
            "active": r.active,
            "dynamic": r.dynamic,
            "profile": r.profile,
            "authorized_by": r.authorized_by,
            "enabled": r.enabled,
            "next_run_at": _aware(r.next_run_at),
            "last_run_at": _aware(r.last_run_at),
            "created_at": _aware(r.created_at),
            "owner": r.owner,
            "workspace_id": r.workspace_id,
            "allow_destructive": bool(r.allow_destructive),
            "rate_limit_rps": r.rate_limit_rps,
            "exclude_paths": list(r.exclude_paths or []),
            "target_id": r.target_id,
            "additional_origins": list(r.additional_origins or []),
            "speed": dict(r.speed) if r.speed else None,
            "window": dict(r.window) if r.window else None,
        }

    def get_schedule(self, schedule_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(ScheduleRow, schedule_id)
            return self._schedule_dict(row) if row else None

    def list_schedules(
        self,
        workspace_id: str | None = None,
        owner: str | None = None,
        enabled: bool | None = None,
    ) -> list[dict]:
        with self._db.Session() as s:
            stmt = select(ScheduleRow).order_by(ScheduleRow.created_at)
            if workspace_id is not None:
                stmt = stmt.where(ScheduleRow.workspace_id == workspace_id)
            if owner is not None:
                stmt = stmt.where(ScheduleRow.owner == owner)
            if enabled is not None:
                stmt = stmt.where(ScheduleRow.enabled.is_(enabled))
            return [self._schedule_dict(r) for r in s.scalars(stmt).all()]

    def update_schedule(self, schedule_id: str, **fields: Any) -> bool:
        """Set any column except ``id``/``created_at`` — the scheduler uses this to
        write ``next_run_at``/``last_run_at`` after each tick."""
        fields.pop("id", None)
        fields.pop("created_at", None)
        with self._db.Session() as s, s.begin():
            row = s.get(ScheduleRow, schedule_id)
            if row is None:
                return False
            for k, v in fields.items():
                if not hasattr(row, k):
                    raise ValueError(f"unknown schedule field {k!r}")
                setattr(row, k, v)
            return True

    def delete_schedule(self, schedule_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(ScheduleRow, schedule_id)
            if row is None:
                return False
            s.delete(row)
            return True

    def due_schedules(self, now: datetime | None = None) -> list[dict]:
        """Enabled schedules whose ``next_run_at`` is at or before ``now``, soonest
        first. A schedule with no ``next_run_at`` is never due: the scheduler must
        compute one first, so a bad spec cannot fire on every tick."""
        now = now or _utcnow()
        with self._db.Session() as s:
            stmt = (
                select(ScheduleRow)
                .where(
                    ScheduleRow.enabled.is_(True),
                    ScheduleRow.next_run_at.is_not(None),
                    ScheduleRow.next_run_at <= now,
                )
                .order_by(ScheduleRow.next_run_at)
            )
            return [self._schedule_dict(r) for r in s.scalars(stmt).all()]

    # ------------------------------------------------------- saved targets
    _TARGET_SETTINGS = (
        "name", "seed_url", "workspace_id", "authorized_by", "notes", "max_depth",
        "max_pages", "active", "dynamic", "profile", "allow_destructive",
        "rate_limit_rps", "exclude_paths", "site_type", "endpoint_filter",
        "additional_origins", "speed", "window", "sign_in_profile_id",
    )

    def create_target(
        self,
        target_id: str,
        *,
        name: str,
        seed_url: str,
        owner: str | None = None,
        credentials: dict | None = None,
        api_definition: dict | None = None,
        api_summary: dict | None = None,
        now: datetime | None = None,
        **settings: Any,
    ) -> dict:
        """Register a target. ``credentials`` (login / auth_headers / oauth /
        secondary_login) and ``api_definition`` (content, environment, filename) are
        encrypted; ``api_summary`` is the non-secret description the list shows.
        Raises ValueError when the name is already taken in that workspace."""
        now = now or _utcnow()
        unknown = set(settings) - set(self._TARGET_SETTINGS)
        if unknown:
            raise ValueError(f"unknown target field(s): {', '.join(sorted(unknown))}")
        with self._db.Session() as s, s.begin():
            self._check_target_name(s, name, settings.get("workspace_id"), None)
            row = ScanTargetRow(
                id=target_id,
                name=name,
                seed_url=seed_url,
                owner=owner,
                workspace_id=settings.get("workspace_id"),
                authorized_by=settings.get("authorized_by", ""),
                notes=settings.get("notes", ""),
                max_depth=int(settings.get("max_depth", 2)),
                max_pages=int(settings.get("max_pages", 50)),
                active=bool(settings.get("active", True)),
                dynamic=bool(settings.get("dynamic", False)),
                profile=str(settings.get("profile") or "deep"),
                allow_destructive=bool(settings.get("allow_destructive", False)),
                rate_limit_rps=settings.get("rate_limit_rps"),
                exclude_paths=list(settings.get("exclude_paths") or []) or None,
                site_type=str(settings.get("site_type") or "web"),
                endpoint_filter=list(settings.get("endpoint_filter") or []) or None,
                additional_origins=list(settings.get("additional_origins") or []) or None,
                speed=dict(settings["speed"]) if settings.get("speed") else None,
                window=dict(settings["window"]) if settings.get("window") else None,
                sign_in_profile_id=settings.get("sign_in_profile_id"),
                created_at=now,
                updated_at=now,
            )
            self._apply_target_secrets(row, credentials, api_definition, api_summary)
            s.add(row)
            return self._target_dict(row)

    @staticmethod
    def _check_target_name(s: Any, name: str, workspace_id: str | None, own_id: str | None) -> None:
        same_ws = (
            ScanTargetRow.workspace_id.is_(None)
            if workspace_id is None
            else ScanTargetRow.workspace_id == workspace_id
        )
        stmt = select(ScanTargetRow.id).where(ScanTargetRow.name == name, same_ws)
        if own_id is not None:
            stmt = stmt.where(ScanTargetRow.id != own_id)
        if s.scalars(stmt).first() is not None:
            raise ValueError(f"a target named {name!r} already exists in this workspace")

    @staticmethod
    def _apply_target_secrets(
        row: ScanTargetRow,
        credentials: dict | None,
        api_definition: dict | None,
        api_summary: dict | None,
    ) -> None:
        if credentials is not None:
            kept = {k: v for k, v in credentials.items() if v}
            row.credentials_ciphertext = encrypt_json(kept) if kept else None
            row.auth_kinds = sorted(kept) or None
        if api_definition is not None:
            if api_definition:
                row.api_definition_ciphertext = encrypt_json(api_definition)
                row.api_definition = dict(api_summary or {})
            else:  # an explicit empty dict removes the definition
                row.api_definition_ciphertext = None
                row.api_definition = None

    @staticmethod
    def _target_dict(r: ScanTargetRow) -> dict:
        return {
            "id": r.id,
            "name": r.name,
            "seed_url": r.seed_url,
            "owner": r.owner,
            "workspace_id": r.workspace_id,
            "authorized_by": r.authorized_by,
            "notes": r.notes or "",
            "max_depth": r.max_depth,
            "max_pages": r.max_pages,
            "active": r.active,
            "dynamic": r.dynamic,
            "profile": r.profile or "deep",
            "allow_destructive": bool(r.allow_destructive),
            "rate_limit_rps": r.rate_limit_rps,
            "exclude_paths": list(r.exclude_paths or []),
            "auth_kinds": list(r.auth_kinds or []),
            "api_definition": dict(r.api_definition) if r.api_definition else None,
            "site_type": r.site_type or "web",
            "endpoint_filter": list(r.endpoint_filter or []),
            "additional_origins": list(r.additional_origins or []),
            "speed": dict(r.speed) if r.speed else None,
            "window": dict(r.window) if r.window else None,
            "sign_in_profile_id": r.sign_in_profile_id,
            "created_at": _aware(r.created_at),
            "updated_at": _aware(r.updated_at),
        }

    def get_target(self, target_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(ScanTargetRow, target_id)
            return self._target_dict(row) if row else None

    def list_targets(self, workspace_id: str | None = None) -> list[dict]:
        with self._db.Session() as s:
            stmt = select(ScanTargetRow).order_by(ScanTargetRow.name)
            if workspace_id is not None:
                stmt = stmt.where(ScanTargetRow.workspace_id == workspace_id)
            return [self._target_dict(r) for r in s.scalars(stmt).all()]

    def update_target(
        self,
        target_id: str,
        *,
        credentials: dict | None = None,
        api_definition: dict | None = None,
        api_summary: dict | None = None,
        now: datetime | None = None,
        **settings: Any,
    ) -> dict | None:
        """Partial update. ``credentials`` replaces the stored set (``{}`` clears it);
        ``api_definition`` replaces the definition (``{}`` removes it)."""
        unknown = set(settings) - set(self._TARGET_SETTINGS)
        if unknown:
            raise ValueError(f"unknown target field(s): {', '.join(sorted(unknown))}")
        with self._db.Session() as s, s.begin():
            row = s.get(ScanTargetRow, target_id)
            if row is None:
                return None
            if "name" in settings or "workspace_id" in settings:
                self._check_target_name(
                    s, settings.get("name", row.name),
                    settings.get("workspace_id", row.workspace_id), target_id,
                )
            for key, value in settings.items():
                if key in ("exclude_paths", "additional_origins"):
                    value = list(value or []) or None
                if key in ("speed", "window"):
                    value = dict(value) if value else None
                setattr(row, key, value)
            self._apply_target_secrets(row, credentials, api_definition, api_summary)
            row.updated_at = now or _utcnow()
            return self._target_dict(row)

    def get_target_credentials(self, target_id: str) -> dict:
        """The decrypted credential set, or {} (none stored, or the key rotated)."""
        with self._db.Session() as s:
            row = s.get(ScanTargetRow, target_id)
            if row is None or not row.credentials_ciphertext:
                return {}
            return decrypt_json(row.credentials_ciphertext) or {}

    def get_target_api_definition(self, target_id: str) -> dict | None:
        """``{"format", "content", "environment"?, "filename"?}`` or None."""
        with self._db.Session() as s:
            row = s.get(ScanTargetRow, target_id)
            if row is None or not row.api_definition_ciphertext:
                return None
            return decrypt_json(row.api_definition_ciphertext)

    def delete_target(self, target_id: str) -> bool:
        """Delete a target. Scans keep their ``saved_target_id`` as history; schedules
        that fired from it are deleted with it (they cannot run without it)."""
        with self._db.Session() as s, s.begin():
            row = s.get(ScanTargetRow, target_id)
            if row is None:
                return False
            s.execute(delete(ScheduleRow).where(ScheduleRow.target_id == target_id))
            s.delete(row)
            return True

    # -------------------------------------------------------------- leases
    def acquire_lease(
        self, name: str, holder: str, ttl_seconds: float, now: datetime | None = None
    ) -> bool:
        """Take (or renew) the named lease for ``holder`` until now+ttl.

        True if ``holder`` now holds it. False if someone else holds an unexpired
        one. Each path is a single conditional statement (INSERT that fails on the
        PK, or UPDATE ... WHERE expired-or-mine), so two replicas racing on the same
        tick cannot both win: the database decides, not a read-then-write.
        """
        now = now or _utcnow()
        expires = now + timedelta(seconds=ttl_seconds)
        with self._db.Session() as s, s.begin():
            result = s.execute(
                update(SchedulerLeaseRow)
                .where(
                    SchedulerLeaseRow.name == name,
                    (SchedulerLeaseRow.holder == holder) | (SchedulerLeaseRow.expires_at <= now),
                )
                .values(holder=holder, expires_at=expires)
            )
            if result.rowcount == 1:  # type: ignore[attr-defined]
                return True
            if s.get(SchedulerLeaseRow, name) is not None:
                return False  # someone else holds it and it has not expired
            try:
                with s.begin_nested():
                    s.add(SchedulerLeaseRow(name=name, holder=holder, expires_at=expires))
                    s.flush()
            except IntegrityError:
                return False  # lost the insert race
            return True

    def release_lease(self, name: str, holder: str) -> bool:
        """Give the lease up early (clean shutdown). Only the holder can."""
        with self._db.Session() as s, s.begin():
            result = s.execute(
                delete(SchedulerLeaseRow).where(
                    SchedulerLeaseRow.name == name, SchedulerLeaseRow.holder == holder
                )
            )
            return result.rowcount == 1  # type: ignore[attr-defined]

    def get_lease(self, name: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(SchedulerLeaseRow, name)
            if row is None:
                return None
            return {"name": row.name, "holder": row.holder, "expires_at": _aware(row.expires_at)}

    # -------------------------------------------------------- integrations
    def create_integration(
        self,
        integration_id: str,
        kind: str,
        name: str,
        config: dict,
        rules: dict | None = None,
        enabled: bool = True,
        created_at: datetime | None = None,
    ) -> dict:
        """``config`` (URLs, tokens) is encrypted at rest; ``rules`` is stored as
        plain JSON so the dispatcher can filter without decrypting anything."""
        _check(kind, INTEGRATION_KINDS, "integration kind")
        now = created_at or _utcnow()
        with self._db.Session() as s, s.begin():
            row = IntegrationSettingRow(
                id=integration_id,
                kind=kind,
                name=name,
                config_ciphertext=encrypt_json(config),
                rules=dict(rules or {}),
                enabled=enabled,
                created_at=now,
                updated_at=now,
            )
            s.add(row)
            return self._integration_dict(row, config)

    @staticmethod
    def _integration_dict(r: IntegrationSettingRow, config: dict | None) -> dict:
        return {
            "id": r.id,
            "kind": r.kind,
            "name": r.name,
            "config": dict(config) if config is not None else None,
            "rules": dict(r.rules or {}),
            "enabled": r.enabled,
            "created_at": _aware(r.created_at),
            "updated_at": _aware(r.updated_at),
        }

    def get_integration(self, integration_id: str) -> dict | None:
        """Returns the decrypted ``config``; ``config`` is None if the key has
        rotated and the ciphertext no longer decrypts (the row itself survives so
        the operator can re-enter it)."""
        with self._db.Session() as s:
            row = s.get(IntegrationSettingRow, integration_id)
            if row is None:
                return None
            return self._integration_dict(row, decrypt_json(row.config_ciphertext))

    def list_integrations(
        self, kind: str | None = None, enabled: bool | None = None
    ) -> list[dict]:
        with self._db.Session() as s:
            stmt = select(IntegrationSettingRow).order_by(IntegrationSettingRow.created_at)
            if kind is not None:
                stmt = stmt.where(IntegrationSettingRow.kind == kind)
            if enabled is not None:
                stmt = stmt.where(IntegrationSettingRow.enabled.is_(enabled))
            return [
                self._integration_dict(r, decrypt_json(r.config_ciphertext))
                for r in s.scalars(stmt).all()
            ]

    def update_integration(
        self,
        integration_id: str,
        name: str | None = None,
        config: dict | None = None,
        rules: dict | None = None,
        enabled: bool | None = None,
        updated_at: datetime | None = None,
    ) -> bool:
        """Partial update: None leaves a field alone. ``kind`` is immutable — a
        Slack config is meaningless to the Jira sender, so change it by replacing
        the integration."""
        with self._db.Session() as s, s.begin():
            row = s.get(IntegrationSettingRow, integration_id)
            if row is None:
                return False
            if name is not None:
                row.name = name
            if config is not None:
                row.config_ciphertext = encrypt_json(config)
            if rules is not None:
                row.rules = dict(rules)
            if enabled is not None:
                row.enabled = enabled
            row.updated_at = updated_at or _utcnow()
            return True

    def delete_integration(self, integration_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(IntegrationSettingRow, integration_id)
            if row is None:
                return False
            s.delete(row)
            return True

    # ------------------------------------------------- target verification
    def issue_verification(
        self, host: str, token: str, method: str, created_at: datetime | None = None
    ) -> dict:
        """Issue (or re-issue) a proof-of-control token for a host. Re-issuing
        clears any earlier verification: a new token means the old proof no
        longer says anything about who controls the host now."""
        _check(method, VERIFICATION_METHODS, "verification method")
        with self._db.Session() as s, s.begin():
            row = s.get(TargetVerificationRow, host)
            if row is None:
                row = TargetVerificationRow(
                    host=host,
                    token=token,
                    method=method,
                    verified_at=None,
                    verified_by=None,
                    created_at=created_at or _utcnow(),
                )
                s.add(row)
            else:
                row.token = token
                row.method = method
                row.verified_at = None
                row.verified_by = None
                row.created_at = created_at or _utcnow()
            return self._verification_dict(row)

    @staticmethod
    def _verification_dict(r: TargetVerificationRow) -> dict:
        return {
            "host": r.host,
            "token": r.token,
            "method": r.method,
            "verified_at": _aware(r.verified_at),
            "verified_by": r.verified_by,
            "created_at": _aware(r.created_at),
            "verified": r.verified_at is not None,
        }

    def mark_verified(self, host: str, by: str, at: datetime | None = None) -> bool:
        """False if no token was ever issued for the host — verification without
        an issued token is exactly the bypass this table exists to prevent."""
        with self._db.Session() as s, s.begin():
            row = s.get(TargetVerificationRow, host)
            if row is None:
                return False
            row.verified_at = at or _utcnow()
            row.verified_by = by
            return True

    def get_verification(self, host: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(TargetVerificationRow, host)
            return self._verification_dict(row) if row else None

    def is_verified(self, host: str) -> bool:
        with self._db.Session() as s:
            row = s.get(TargetVerificationRow, host)
            return row is not None and row.verified_at is not None

    def list_verifications(self) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(
                select(TargetVerificationRow).order_by(TargetVerificationRow.host)
            ).all()
            return [self._verification_dict(r) for r in rows]

    def delete_verification(self, host: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(TargetVerificationRow, host)
            if row is None:
                return False
            s.delete(row)
            return True

    # ------------------------------------------------------------ report shares
    def create_share(
        self,
        share_id: str,
        scan_id: str,
        token_hash: str,
        format: str,
        *,
        expires_at: datetime,
        created_by: str | None = None,
        note: str = "",
        created_at: datetime | None = None,
    ) -> dict:
        """Persist a share link. Only the token's hash is ever stored."""
        _check(format, SHARE_FORMATS, "share format")
        with self._db.Session() as s, s.begin():
            row = ReportShareRow(
                id=share_id,
                scan_id=scan_id,
                token_hash=token_hash,
                format=format,
                created_by=created_by,
                created_at=created_at or _utcnow(),
                expires_at=expires_at,
                revoked_at=None,
                last_accessed_at=None,
                access_count=0,
                note=note or "",
            )
            s.add(row)
            s.flush()
            return self._share_dict(row)

    @staticmethod
    def _share_dict(r: ReportShareRow) -> dict:
        return {
            "id": r.id,
            "scan_id": r.scan_id,
            "token_hash": r.token_hash,
            "format": r.format,
            "created_by": r.created_by,
            "created_at": _aware(r.created_at),
            "expires_at": _aware(r.expires_at),
            "revoked_at": _aware(r.revoked_at),
            "last_accessed_at": _aware(r.last_accessed_at),
            "access_count": int(r.access_count or 0),
            "note": r.note or "",
        }

    def get_share(self, share_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(ReportShareRow, share_id)
            return self._share_dict(row) if row else None

    def get_share_by_hash(self, token_hash: str) -> dict | None:
        with self._db.Session() as s:
            row = s.scalars(
                select(ReportShareRow).where(ReportShareRow.token_hash == token_hash)
            ).first()
            return self._share_dict(row) if row else None

    def list_shares(self, scan_id: str) -> list[dict]:
        """A scan's shares, newest first."""
        with self._db.Session() as s:
            stmt = (
                select(ReportShareRow)
                .where(ReportShareRow.scan_id == scan_id)
                .order_by(ReportShareRow.created_at.desc())
            )
            return [self._share_dict(r) for r in s.scalars(stmt).all()]

    def revoke_share(self, share_id: str, at: datetime | None = None) -> bool:
        """Mark a share revoked (idempotent: an already-revoked one keeps its time)."""
        with self._db.Session() as s, s.begin():
            row = s.get(ReportShareRow, share_id)
            if row is None:
                return False
            if row.revoked_at is None:
                row.revoked_at = at or _utcnow()
            return True

    def record_share_access(self, share_id: str, at: datetime | None = None) -> None:
        with self._db.Session() as s, s.begin():
            s.execute(
                update(ReportShareRow)
                .where(ReportShareRow.id == share_id)
                .values(
                    access_count=ReportShareRow.access_count + 1,
                    last_accessed_at=at or _utcnow(),
                )
            )

    # --------------------------------------------------------- report schedules
    _REPORT_SCHEDULE_FIELDS = (
        "name", "owner", "workspace_id", "target", "asset_id", "cron", "interval_seconds",
        "format", "include_compliance", "recipients", "integration_id",
        "include_share_link", "share_expires_in_hours", "only_if_changed", "enabled",
        "next_run_at", "last_run_at", "last_status", "last_detail", "last_scan_id",
    )

    def create_report_schedule(self, schedule_id: str, **fields: Any) -> dict:
        unknown = set(fields) - set(self._REPORT_SCHEDULE_FIELDS) - {"created_at"}
        if unknown:
            raise ValueError(f"unknown report schedule field(s) {sorted(unknown)}")
        _check(fields.get("format", "pdf"), REPORT_SCHEDULE_FORMATS, "report format")
        with self._db.Session() as s, s.begin():
            row = ReportScheduleRow(
                id=schedule_id,
                name=fields.get("name", ""),
                owner=fields.get("owner"),
                workspace_id=fields.get("workspace_id"),
                target=fields.get("target"),
                asset_id=fields.get("asset_id"),
                cron=fields.get("cron"),
                interval_seconds=fields.get("interval_seconds"),
                format=fields.get("format", "pdf"),
                include_compliance=bool(fields.get("include_compliance", False)),
                recipients=list(fields.get("recipients") or []),
                integration_id=fields["integration_id"],
                include_share_link=bool(fields.get("include_share_link", False)),
                share_expires_in_hours=int(fields.get("share_expires_in_hours") or 168),
                only_if_changed=bool(fields.get("only_if_changed", False)),
                enabled=bool(fields.get("enabled", True)),
                next_run_at=fields.get("next_run_at"),
                last_run_at=None,
                last_status=None,
                last_detail=None,
                last_scan_id=None,
                created_at=fields.get("created_at") or _utcnow(),
            )
            s.add(row)
            s.flush()
            return self._report_schedule_dict(row)

    @staticmethod
    def _report_schedule_dict(r: ReportScheduleRow) -> dict:
        return {
            "id": r.id,
            "name": r.name or "",
            "owner": r.owner,
            "workspace_id": r.workspace_id,
            "target": r.target,
            "asset_id": r.asset_id,
            "cron": r.cron,
            "interval_seconds": r.interval_seconds,
            "format": r.format,
            "include_compliance": bool(r.include_compliance),
            "recipients": list(r.recipients or []),
            "integration_id": r.integration_id,
            "include_share_link": bool(r.include_share_link),
            "share_expires_in_hours": int(r.share_expires_in_hours or 168),
            "only_if_changed": bool(r.only_if_changed),
            "enabled": bool(r.enabled),
            "next_run_at": _aware(r.next_run_at),
            "last_run_at": _aware(r.last_run_at),
            "last_status": r.last_status,
            "last_detail": r.last_detail,
            "last_scan_id": r.last_scan_id,
            "created_at": _aware(r.created_at),
        }

    def get_report_schedule(self, schedule_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(ReportScheduleRow, schedule_id)
            return self._report_schedule_dict(row) if row else None

    def list_report_schedules(self) -> list[dict]:
        with self._db.Session() as s:
            stmt = select(ReportScheduleRow).order_by(ReportScheduleRow.created_at)
            return [self._report_schedule_dict(r) for r in s.scalars(stmt).all()]

    def update_report_schedule(self, schedule_id: str, **fields: Any) -> bool:
        unknown = set(fields) - set(self._REPORT_SCHEDULE_FIELDS)
        if unknown:
            raise ValueError(f"unknown report schedule field(s) {sorted(unknown)}")
        if "format" in fields:
            _check(fields["format"], REPORT_SCHEDULE_FORMATS, "report format")
        with self._db.Session() as s, s.begin():
            row = s.get(ReportScheduleRow, schedule_id)
            if row is None:
                return False
            for k, v in fields.items():
                setattr(row, k, list(v) if k == "recipients" else v)
            return True

    def delete_report_schedule(self, schedule_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(ReportScheduleRow, schedule_id)
            if row is None:
                return False
            s.delete(row)
            return True

    def due_report_schedules(self, now: datetime | None = None) -> list[dict]:
        """Enabled report schedules whose ``next_run_at`` has passed, soonest first."""
        now = now or _utcnow()
        with self._db.Session() as s:
            stmt = (
                select(ReportScheduleRow)
                .where(
                    ReportScheduleRow.enabled.is_(True),
                    ReportScheduleRow.next_run_at.is_not(None),
                    ReportScheduleRow.next_run_at <= now,
                )
                .order_by(ReportScheduleRow.next_run_at)
            )
            return [self._report_schedule_dict(r) for r in s.scalars(stmt).all()]

    # ---------------------------------------------------------------- settings
    # ------------------------------------------------------- sign-in profiles
    @staticmethod
    def _profile_dict(r: SignInProfileRow) -> dict:
        return {
            "id": r.id, "name": r.name, "description": r.description or "",
            "hosts": list(r.hosts or []), "auth_kinds": list(r.auth_kinds or []),
            "summary": dict(r.summary or {}), "created_by": r.created_by,
            "created_at": _aware(r.created_at), "updated_at": _aware(r.updated_at),
        }

    def save_sign_in_profile(self, profile_id: str, *, name: str, description: str,
                             hosts: list[str], credentials: dict | None, summary: dict | None,
                             actor: str | None) -> dict:
        """Create or update a profile. ``credentials`` None keeps the stored ones."""
        now = _utcnow()
        with self._db.Session() as s, s.begin():
            row = s.get(SignInProfileRow, profile_id)
            if row is None:
                row = SignInProfileRow(id=profile_id, created_by=actor, created_at=now,
                                       name=name, description=description, hosts=[],
                                       auth_kinds=[], summary={})
                s.add(row)
            row.name, row.description, row.hosts = name, description, list(hosts)
            if credentials is not None:
                kept = {k: v for k, v in credentials.items() if v}
                row.credentials_ciphertext = encrypt_json(kept) if kept else None
                row.auth_kinds = sorted(kept)
                row.summary = dict(summary or {})
            row.updated_at = now
            s.flush()
            return self._profile_dict(row)

    def list_sign_in_profiles(self) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(select(SignInProfileRow).order_by(SignInProfileRow.name)).all()
            return [self._profile_dict(r) for r in rows]

    def get_sign_in_profile(self, profile_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(SignInProfileRow, profile_id)
            return self._profile_dict(row) if row is not None else None

    def get_sign_in_profile_credentials(self, profile_id: str) -> dict:
        with self._db.Session() as s:
            row = s.get(SignInProfileRow, profile_id)
            if row is None or not row.credentials_ciphertext:
                return {}
            return decrypt_json(row.credentials_ciphertext) or {}

    def delete_sign_in_profile(self, profile_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(SignInProfileRow, profile_id)
            if row is None:
                return False
            s.delete(row)
            return True

    def targets_using_profile(self, profile_id: str) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(select(ScanTargetRow).where(
                ScanTargetRow.sign_in_profile_id == profile_id)).all()
            return [{"id": r.id, "name": r.name} for r in rows]

    # ------------------------------------------------------- discovered hosts
    @staticmethod
    def _discovered_dict(r: DiscoveredHostRow) -> dict:
        return {
            "host": r.host, "root": r.root, "sources": list(r.sources or []),
            "addresses": list(r.addresses or []), "cname": list(r.cname or []),
            "first_seen": _aware(r.first_seen), "last_seen": _aware(r.last_seen),
            "status": r.status or "new", "note": r.note or "", "updated_by": r.updated_by,
            "answer": dict(r.answer) if r.answer else None,
        }

    def upsert_discovered(self, host: str, *, root: str, source: str,
                          addresses: list[str], cname: list[str],
                          at: datetime | None = None) -> dict:
        """Record a sighting: new hosts are added, known ones get their DNS and
        last-seen time refreshed and the source added. A verdict is never touched."""
        at = at or _utcnow()
        with self._db.Session() as s, s.begin():
            row = s.get(DiscoveredHostRow, host)
            if row is None:
                row = DiscoveredHostRow(host=host, root=root, sources=[source],
                                        addresses=list(addresses), cname=list(cname),
                                        first_seen=at, last_seen=at, status="new", note="")
                s.add(row)
            else:
                row.root = root
                row.sources = sorted({*(row.sources or []), source})
                row.addresses = list(addresses)
                row.cname = list(cname)
                row.last_seen = at
            s.flush()
            return self._discovered_dict(row)

    def list_discovered(self) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(select(DiscoveredHostRow).order_by(DiscoveredHostRow.host)).all()
            return [self._discovered_dict(r) for r in rows]

    def set_discovered_answer(self, host: str, answer: dict | None) -> None:
        """Keep what the host's home page showed when discovery fetched it."""
        with self._db.Session() as s, s.begin():
            row = s.get(DiscoveredHostRow, host)
            if row is not None:
                row.answer = dict(answer) if answer else None

    def set_discovered_status(self, host: str, status: str, note: str = "",
                              updated_by: str | None = None) -> dict | None:
        with self._db.Session() as s, s.begin():
            row = s.get(DiscoveredHostRow, host)
            if row is None:
                return None
            row.status, row.note, row.updated_by = status, note, updated_by
            s.flush()
            return self._discovered_dict(row)

    def get_setting(self, key: str) -> dict | None:
        """``{"key", "value", "updated_by", "updated_at"}`` or None when unset."""
        with self._db.Session() as s:
            row = s.get(SettingRow, key)
            if row is None:
                return None
            return {
                "key": row.key,
                "value": dict(row.value or {}),
                "updated_by": row.updated_by,
                "updated_at": _aware(row.updated_at),
            }

    def set_setting(
        self, key: str, value: dict, updated_by: str | None = None, at: datetime | None = None
    ) -> None:
        with self._db.Session() as s, s.begin():
            row = s.get(SettingRow, key)
            if row is None:
                s.add(SettingRow(
                    key=key, value=dict(value), updated_by=updated_by,
                    updated_at=at or _utcnow(),
                ))
            else:
                row.value = dict(value)
                row.updated_by = updated_by
                row.updated_at = at or _utcnow()

    # ----------------------------------------------------- intelligence feed
    # The persisted component→CVE feed. Records are stored in the same shape the
    # pure matcher in ``detection.intel.feed`` consumes (``product``/``ranges``/…),
    # so building an ``IntelFeed`` from the table is a straight ``parse_feed`` and the
    # (component, version) lookup reuses the same ``VersionRange`` logic. Feeding the
    # scanner is read-only and never touches the network; the refresh job owns writes.
    @staticmethod
    def _parse_dt(value: Any) -> datetime | None:
        if value in (None, ""):
            return None
        if isinstance(value, datetime):
            return _aware(value)
        try:
            return _aware(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
        except ValueError:
            return None

    @classmethod
    def _intel_values(cls, r: dict, component: str, cve: str, source: str) -> dict:
        cvss = r.get("cvss")
        return {
            "component": component,
            "cve": cve,
            "source": source,
            "ecosystem": r.get("ecosystem"),
            "severity": str(r.get("severity", "medium")).lower(),
            "cvss": float(cvss) if cvss is not None else None,
            "summary": str(r.get("summary", ""))[:1000],
            "ranges": list(r.get("ranges") or []),
            "reference_urls": list(r.get("references") or r.get("reference_urls") or []),
            "published_at": cls._parse_dt(r.get("published") or r.get("published_at")),
            "modified_at": cls._parse_dt(r.get("modified") or r.get("modified_at")),
        }

    @staticmethod
    def _intel_record_dict(row: IntelCveRow) -> dict:
        """A feed-record dict, keyed the way ``detection.intel.feed.parse_feed`` wants."""
        return {
            "product": row.component,
            "ecosystem": row.ecosystem,
            "cve": row.cve,
            "severity": row.severity,
            "cvss": row.cvss,
            "summary": row.summary or "",
            "ranges": list(row.ranges or []),
            "references": list(row.reference_urls or []),
            "source": row.source,
            "published": _aware(row.published_at).isoformat() if row.published_at else None,
            "modified": _aware(row.modified_at).isoformat() if row.modified_at else None,
        }

    def upsert_intel_records(self, records: list[dict], *, default_source: str = "seed") -> int:
        """Bulk upsert feed records, keyed by (component, cve, source). Returns the
        number of records written (inserted or updated)."""
        if not records:
            return 0
        sources = {r.get("source") or default_source for r in records}
        with self._db.Session() as s, s.begin():
            existing: dict[tuple[str, str, str], IntelCveRow] = {}
            for row in s.scalars(
                select(IntelCveRow).where(IntelCveRow.source.in_(sources))
            ).all():
                existing[(row.component, row.cve, row.source)] = row
            written = 0
            for r in records:
                component = r.get("product") or r.get("component") or ""
                cve = r.get("cve") or ""
                if not component or not cve:
                    continue
                source = r.get("source") or default_source
                vals = self._intel_values(r, component, cve, source)
                row = existing.get((component, cve, source))
                if row is None:
                    row = IntelCveRow(**vals)
                    s.add(row)
                    existing[(component, cve, source)] = row
                else:
                    for k, v in vals.items():
                        setattr(row, k, v)
                written += 1
            return written

    def replace_intel_records(
        self, records: list[dict], *, sources: list[str] | None = None,
        default_source: str = "seed",
    ) -> int:
        """Replace the feed table (or just the given ``sources``) with ``records`` in
        one transaction. Used by the refresh job so stale CVEs never linger."""
        with self._db.Session() as s, s.begin():
            stmt = delete(IntelCveRow)
            if sources is not None:
                stmt = stmt.where(IntelCveRow.source.in_(sources))
            s.execute(stmt)
            written = 0
            for r in records:
                component = r.get("product") or r.get("component") or ""
                cve = r.get("cve") or ""
                if not component or not cve:
                    continue
                source = r.get("source") or default_source
                s.add(IntelCveRow(**self._intel_values(r, component, cve, source)))
                written += 1
            return written

    def count_intel_records(self, source: str | None = None) -> int:
        from sqlalchemy import func

        with self._db.Session() as s:
            stmt = select(func.count()).select_from(IntelCveRow)
            if source is not None:
                stmt = stmt.where(IntelCveRow.source == source)
            return int(s.scalar(stmt) or 0)

    def get_intel_records(self, component: str | None = None) -> list[dict]:
        """All feed records (or those for one component) as feed-record dicts."""
        with self._db.Session() as s:
            stmt = select(IntelCveRow)
            if component is not None:
                stmt = stmt.where(IntelCveRow.component == component)
            return [self._intel_record_dict(r) for r in s.scalars(stmt).all()]

    def match_component_cves(self, component: str, version: Any) -> list[dict]:
        """CVEs affecting ``(component, version)`` — the same version-range match
        ``detection.intel.feed`` does, run against the DB rows for that component.

        ``version`` may be a raw string ("2.4.49") or an already-parsed tuple."""
        from detection.intel.feed import CveRecord, parse_version

        parsed = parse_version(version) if isinstance(version, str) else version
        out: list[dict] = []
        for rec in self.get_intel_records(component):
            if CveRecord.from_dict(rec).affects(parsed):
                out.append(rec)
        return out

    @staticmethod
    def _intel_meta_dict(row: IntelFeedMetaRow) -> dict:
        return {
            "source": row.source,
            "last_fetched_at": _aware(row.last_fetched_at),
            "last_success_at": _aware(row.last_success_at),
            "record_count": int(row.record_count or 0),
            "content_hash": row.content_hash,
            "last_error": row.last_error,
        }

    def get_intel_metadata(self, source: str | None = None) -> Any:
        """One source's metadata dict (or None), or every row when ``source`` is None."""
        with self._db.Session() as s:
            if source is not None:
                row = s.get(IntelFeedMetaRow, source)
                return self._intel_meta_dict(row) if row else None
            return [self._intel_meta_dict(r) for r in s.scalars(select(IntelFeedMetaRow)).all()]

    def update_intel_metadata(self, source: str, **fields: Any) -> dict:
        """Create or update a source's feed metadata. Only the passed fields change."""
        allowed = {"last_fetched_at", "last_success_at", "record_count",
                   "content_hash", "last_error"}
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"unknown intel metadata field(s) {sorted(unknown)}")
        with self._db.Session() as s, s.begin():
            row = s.get(IntelFeedMetaRow, source)
            if row is None:
                row = IntelFeedMetaRow(source=source, record_count=0)
                s.add(row)
            for k, v in fields.items():
                setattr(row, k, v)
            s.flush()
            return self._intel_meta_dict(row)

    def seed_intel_if_empty(self, records: list[dict]) -> int:
        """Load the bundled seed into an empty feed table (air-gapped first run).

        Returns the number of rows seeded (0 when the table already has data), so a
        caller can tell a fresh install from a populated one."""
        if self.count_intel_records() > 0:
            return 0
        written = self.upsert_intel_records(records, default_source="seed")
        self.update_intel_metadata("seed", record_count=written)
        return written
