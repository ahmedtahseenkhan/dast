"""Persistence layer — SQLAlchemy models + a repository.

SQLite by default (``DAST_DATABASE_URL``), Postgres-ready via the same models.
The audit log stays as append-only JSONL (already durable); everything else —
scope, authorizations, scans, injectable inputs, findings — lives here so it
survives a restart.
"""

from __future__ import annotations

from .db import DEFAULT_URL, Database
from .repository import Repository

__all__ = ["DEFAULT_URL", "Database", "Repository"]
