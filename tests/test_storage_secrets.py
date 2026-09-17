"""Key derivation: PBKDF2 for new writes, legacy SHA-256 still decrypts."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest
from cryptography.fernet import Fernet

from storage import secrets


@pytest.fixture(autouse=True)
def _fresh_cipher(monkeypatch):  # type: ignore[no-untyped-def]
    # The module caches its key material; each test must start from the env it
    # sets, and must not leave a passphrase-derived key behind for other tests.
    secrets.reset_cipher_cache()
    yield
    secrets.reset_cipher_cache()


def test_key_is_pbkdf2_not_bare_sha256() -> None:
    derived = secrets._derive_key("hunter2")  # noqa: SLF001
    legacy = secrets._legacy_key("hunter2")  # noqa: SLF001
    assert derived != legacy
    expected = base64.urlsafe_b64encode(
        hashlib.pbkdf2_hmac("sha256", b"hunter2", secrets._KDF_SALT,  # noqa: SLF001
                            secrets._KDF_ITERATIONS, dklen=32)  # noqa: SLF001
    )
    assert derived == expected
    assert secrets._KDF_ITERATIONS >= 200_000  # noqa: SLF001
    assert secrets._derive_key("hunter2") == derived, "deterministic: API and worker agree"


def test_roundtrip_with_env_passphrase(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_SECRET_KEY", "hunter2")
    ct = secrets.encrypt_json({"password": "s3cret"})
    assert "s3cret" not in ct
    assert secrets.decrypt_json(ct) == {"password": "s3cret"}


def test_new_writes_use_the_pbkdf2_key(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_SECRET_KEY", "hunter2")
    ct = secrets.encrypt_json({"a": 1})
    pbkdf2_only = Fernet(secrets._derive_key("hunter2"))  # noqa: SLF001
    assert json.loads(pbkdf2_only.decrypt(ct.encode())) == {"a": 1}
    legacy_only = Fernet(secrets._legacy_key("hunter2"))  # noqa: SLF001
    with pytest.raises(Exception):  # noqa: B017 — InvalidToken; the point is "not legacy"
        legacy_only.decrypt(ct.encode())


def test_legacy_sha256_ciphertext_still_decrypts(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Rows encrypted before the PBKDF2 change must survive the upgrade."""
    monkeypatch.setenv("DAST_SECRET_KEY", "hunter2")
    legacy = Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"hunter2").digest()))
    old_ct = legacy.encrypt(json.dumps({"username": "admin"}).encode()).decode()
    assert secrets.decrypt_json(old_ct) == {"username": "admin"}


def test_wrong_passphrase_yields_none(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_SECRET_KEY", "hunter2")
    ct = secrets.encrypt_json({"x": 1})
    monkeypatch.setenv("DAST_SECRET_KEY", "other")
    secrets.reset_cipher_cache()
    assert secrets.decrypt_json(ct) is None
