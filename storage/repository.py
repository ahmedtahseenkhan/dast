"""Repository — the only place that talks to the ORM.

Synchronous by design (SQLite/psycopg). Async callers wrap hot-path calls in
``asyncio.to_thread``; single-row writes are sub-millisecond and called directly.
Reads return domain objects (Finding / InjectableInput) or plain dicts for scans,
so nothing above this layer imports the ORM.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select

from detection import Finding, Severity
from detection.cvss import from_vector as cvss_from_vector
from detection.evidence import from_dict as tx_from_dict
from detection.evidence import to_dict as tx_to_dict
from scanner.inputs import InjectableInput, InputLocation

from .db import Database
from .models import (
    ApiTokenRow,
    AuthorizationRow,
    CampaignRow,
    FindingRow,
    FindingTriageRow,
    InputRow,
    OastInteractionRow,
    ScanLoginRow,
    ScanRow,
    ScopeConfigRow,
    UserRow,
)
from .secrets import decrypt_json, encrypt_json


def _aware(dt: datetime | None) -> datetime | None:
    """SQLite drops tzinfo; treat stored naive timestamps as UTC on the way out."""
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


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

    def save_findings(self, scan_id: str, findings: list[Finding]) -> None:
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
                )
                for f in findings
            )

    def list_scans(self) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(select(ScanRow).order_by(ScanRow.created_at)).all()
            return [self._scan_dict(r) for r in rows]

    def get_scan(self, scan_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(ScanRow, scan_id)
            return self._scan_dict(row) if row else None

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and its findings/inputs/login. Triage state (keyed by
        fingerprint, shared across scans) is intentionally left intact."""
        with self._db.Session() as s, s.begin():
            row = s.get(ScanRow, scan_id)
            if row is None:
                return False
            s.execute(delete(FindingRow).where(FindingRow.scan_id == scan_id))
            s.execute(delete(InputRow).where(InputRow.scan_id == scan_id))
            s.execute(delete(ScanLoginRow).where(ScanLoginRow.scan_id == scan_id))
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
    ) -> None:
        with self._db.Session() as s, s.begin():
            s.add(
                ApiTokenRow(
                    id=token_id,
                    name=name,
                    token_hash=token_hash,
                    prefix=prefix,
                    role=role,
                    created_at=created_at,
                )
            )

    def get_token_by_hash(self, token_hash: str) -> dict | None:
        with self._db.Session() as s:
            row = s.scalars(
                select(ApiTokenRow).where(ApiTokenRow.token_hash == token_hash)
            ).first()
            if row is None:
                return None
            return {"id": row.id, "name": row.name, "prefix": row.prefix, "role": row.role}

    def list_tokens(self) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(select(ApiTokenRow).order_by(ApiTokenRow.created_at)).all()
            return [
                {
                    "id": r.id,
                    "name": r.name,
                    "prefix": r.prefix,
                    "role": r.role,
                    "created_at": _aware(r.created_at),
                }
                for r in rows
            ]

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
    ) -> None:
        with self._db.Session() as s, s.begin():
            s.add(CampaignRow(
                id=campaign_id, name=name, client=client, authorized_by=authorized_by,
                scan_ids=json.dumps(scan_ids), created_at=created_at,
            ))

    @staticmethod
    def _campaign_dict(row: CampaignRow) -> dict:
        try:
            scan_ids = json.loads(row.scan_ids or "[]")
        except json.JSONDecodeError:
            scan_ids = []
        return {"id": row.id, "name": row.name, "client": row.client,
                "authorized_by": row.authorized_by, "scan_ids": scan_ids,
                "created_at": row.created_at}

    def get_campaign(self, campaign_id: str) -> dict | None:
        with self._db.Session() as s:
            row = s.get(CampaignRow, campaign_id)
            return self._campaign_dict(row) if row is not None else None

    def list_campaigns(self) -> list[dict]:
        with self._db.Session() as s:
            return [self._campaign_dict(r) for r in s.scalars(select(CampaignRow)).all()]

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
        role: str, created_at: datetime,
    ) -> None:
        with self._db.Session() as s, s.begin():
            s.add(UserRow(
                id=user_id, username=username, password_hash=password_hash, salt=salt,
                role=role, created_at=created_at,
            ))

    def get_user_by_username(self, username: str) -> dict | None:
        with self._db.Session() as s:
            row = s.scalars(select(UserRow).where(UserRow.username == username)).first()
            if row is None:
                return None
            return {"id": row.id, "username": row.username, "password_hash": row.password_hash,
                    "salt": row.salt, "role": row.role, "disabled": row.disabled}

    def list_users(self) -> list[dict]:
        with self._db.Session() as s:
            rows = s.scalars(select(UserRow)).all()
            return [{"id": r.id, "username": r.username, "role": r.role,
                     "disabled": r.disabled, "created_at": r.created_at} for r in rows]

    def count_users(self) -> int:
        with self._db.Session() as s:
            return len(s.scalars(select(UserRow.id)).all())

    def set_user_password(self, username: str, password_hash: str, salt: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.scalars(select(UserRow).where(UserRow.username == username)).first()
            if row is None:
                return False
            row.password_hash, row.salt = password_hash, salt
            return True

    def delete_user(self, user_id: str) -> bool:
        with self._db.Session() as s, s.begin():
            row = s.get(UserRow, user_id)
            if row is None:
                return False
            s.delete(row)
            return True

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
        )

    # -------------------------------------------------------------- triage
    def set_triage(
        self, fingerprint: str, status: str, note: str, updated_by: str, updated_at: datetime
    ) -> None:
        with self._db.Session() as s, s.begin():
            row = s.get(FindingTriageRow, fingerprint)
            if row is None:
                s.add(
                    FindingTriageRow(
                        fingerprint=fingerprint,
                        status=status,
                        note=note,
                        updated_by=updated_by,
                        updated_at=updated_at,
                    )
                )
            else:
                row.status = status
                row.note = note
                row.updated_by = updated_by
                row.updated_at = updated_at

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
                }
                for r in rows
            }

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
        }
