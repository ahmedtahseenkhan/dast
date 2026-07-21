"""Symmetric encryption for at-rest secrets (login credentials).

Credentials are stored so an authenticated scan can be re-run or picked up by a
worker without re-entering them — but never in plaintext. We use Fernet (AES-128-CBC
+ HMAC). The key resolves in this order:

  1. ``DAST_SECRET_KEY`` env — any string; a stable Fernet key is derived from it.
     Set this (same value on the API and worker) for a real deployment.
  2. a generated key persisted at ``<data-dir>/.secret_key`` — shared between the
     API and worker via the mounted data volume, so dev "just works".
  3. an ephemeral per-process key (last resort; secrets won't survive a restart).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


def _data_dir() -> Path:
    explicit = os.environ.get("DAST_DATA_DIR")
    if explicit:
        return Path(explicit)
    audit = os.environ.get("DAST_AUDIT_LOG")
    return Path(audit).parent if audit else Path(".")


def _resolve_key() -> bytes:
    env = os.environ.get("DAST_SECRET_KEY")
    if env:
        return base64.urlsafe_b64encode(hashlib.sha256(env.encode("utf-8")).digest())
    path = _data_dir() / ".secret_key"
    try:
        if path.exists():
            return path.read_bytes().strip()
        key = Fernet.generate_key()
        # O_EXCL so a concurrent API/worker start doesn't clobber; re-read on race.
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        return key
    except FileExistsError:
        return path.read_bytes().strip()
    except OSError:
        return Fernet.generate_key()  # ephemeral fallback


_fernet: Fernet | None = None


def _cipher() -> Fernet:
    global _fernet
    if _fernet is None:
        _fernet = Fernet(_resolve_key())
    return _fernet


def encrypt_json(obj: dict) -> str:
    return _cipher().encrypt(json.dumps(obj).encode("utf-8")).decode("ascii")


def decrypt_json(token: str) -> dict | None:
    try:
        return json.loads(_cipher().decrypt(token.encode("ascii")).decode("utf-8"))
    except (InvalidToken, ValueError):
        return None  # wrong/rotated key or corrupt data — treat as "no stored login"
