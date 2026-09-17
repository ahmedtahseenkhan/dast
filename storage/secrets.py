"""Symmetric encryption for at-rest secrets (login credentials, scan credentials,
integration tokens).

Secrets are stored so an authenticated scan can be re-run or picked up by a worker
without re-entering them — but never in plaintext. We use Fernet (AES-128-CBC +
HMAC). The key resolves in this order:

  1. ``DAST_SECRET_KEY`` env — any string; a stable Fernet key is derived from it.
     Set this (same value on the API and worker) for a real deployment.
  2. a generated key persisted at ``<data-dir>/.secret_key`` — shared between the
     API and worker via the mounted data volume, so dev "just works".
  3. an ephemeral per-process key (last resort; secrets won't survive a restart).

Key derivation from ``DAST_SECRET_KEY`` is PBKDF2-HMAC-SHA256 with a fixed
application salt and 200k iterations, so a short or guessable passphrase costs an
attacker who has the database real work per guess. Earlier releases used a bare
SHA-256 of the passphrase. Ciphertext written under that scheme still has to
decrypt after an upgrade, so decryption tries the PBKDF2 key first and falls back
to the legacy key. New writes always use the PBKDF2 key; legacy rows are *not*
re-encrypted lazily — they stay readable and are rewritten whenever their owner
next saves them (a login re-entered, an integration edited).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

# Fixed, application-wide salt. A per-secret salt would need somewhere to live
# that both the API and the worker read; the passphrase itself is the shared
# secret and the salt's job here is only to make the derivation NovaScan-specific
# (a rainbow table for generic PBKDF2-SHA256 does not apply).
_KDF_SALT = b"novascan:dast-secret-key:v1"
_KDF_ITERATIONS = 200_000


def _data_dir() -> Path:
    explicit = os.environ.get("DAST_DATA_DIR")
    if explicit:
        return Path(explicit)
    audit = os.environ.get("DAST_AUDIT_LOG")
    return Path(audit).parent if audit else Path(".")


def _derive_key(secret: str) -> bytes:
    """Current scheme: PBKDF2-HMAC-SHA256 → 32 bytes → urlsafe base64 (Fernet key)."""
    raw = hashlib.pbkdf2_hmac(
        "sha256", secret.encode("utf-8"), _KDF_SALT, _KDF_ITERATIONS, dklen=32
    )
    return base64.urlsafe_b64encode(raw)


def _legacy_key(secret: str) -> bytes:
    """Pre-PBKDF2 scheme, kept only so existing ciphertext still decrypts."""
    return base64.urlsafe_b64encode(hashlib.sha256(secret.encode("utf-8")).digest())


def _resolve_keys() -> list[bytes]:
    """Keys in decryption-preference order; the first is the one used to encrypt."""
    env = os.environ.get("DAST_SECRET_KEY")
    if env:
        return [_derive_key(env), _legacy_key(env)]
    path = _data_dir() / ".secret_key"
    try:
        if path.exists():
            return [path.read_bytes().strip()]
        key = Fernet.generate_key()
        # O_EXCL so a concurrent API/worker start doesn't clobber; re-read on race.
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        return [key]
    except FileExistsError:
        return [path.read_bytes().strip()]
    except OSError:
        return [Fernet.generate_key()]  # ephemeral fallback


_fernet: MultiFernet | None = None


def _cipher() -> MultiFernet:
    """MultiFernet encrypts with its first key and decrypts with any of them —
    exactly the "new writes use PBKDF2, old rows still readable" contract."""
    global _fernet
    if _fernet is None:
        _fernet = MultiFernet([Fernet(k) for k in _resolve_keys()])
    return _fernet


def reset_cipher_cache() -> None:
    """Forget the cached key material so the next call re-reads the environment.
    For tests and key rotation; a running service never needs it."""
    global _fernet
    _fernet = None


def encrypt_json(obj: dict) -> str:
    return _cipher().encrypt(json.dumps(obj).encode("utf-8")).decode("ascii")


def decrypt_json(token: str) -> dict | None:
    try:
        return json.loads(_cipher().decrypt(token.encode("ascii")).decode("utf-8"))
    except (InvalidToken, ValueError):
        return None  # wrong/rotated key or corrupt data — treat as "no stored login"
