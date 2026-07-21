"""Login credentials are stored encrypted and reattached on re-run / worker resume."""

from __future__ import annotations

from api.state import AppState
from scanner.http_engine import FormLoginConfig
from storage.secrets import decrypt_json, encrypt_json

LOGIN = FormLoginConfig(
    login_url="http://app/login", username_field="username", password_field="password",
    username="admin", password="s3cret", csrf_field="user_token", cookies={"security": "low"},
)


def test_encrypt_roundtrip_hides_plaintext() -> None:
    ct = encrypt_json({"username": "admin", "password": "s3cret"})
    assert "s3cret" not in ct and "admin" not in ct  # not stored in the clear
    assert decrypt_json(ct) == {"username": "admin", "password": "s3cret"}


def test_decrypt_garbage_returns_none() -> None:
    assert decrypt_json("not-a-valid-token") is None


def test_login_persisted_encrypted_and_reloadable() -> None:
    st = AppState(audit_path=None)
    rec = st.create_scan("http://app/", login=LOGIN)

    # Reloadable as a dict that reconstructs the config.
    got = st.repo.get_scan_login(rec.id)
    assert got is not None
    assert FormLoginConfig(**got).password == "s3cret"

    # The raw stored value is ciphertext, not plaintext.
    with st.repo._db.Session() as s:  # noqa: SLF001 — test peeks at storage
        from storage.models import ScanLoginRow
        row = s.get(ScanLoginRow, rec.id)
        assert row is not None and "s3cret" not in row.ciphertext


def test_deleting_scan_removes_stored_login() -> None:
    st = AppState(audit_path=None)
    rec = st.create_scan("http://app/", login=LOGIN)
    assert st.repo.get_scan_login(rec.id) is not None
    st.delete_scan(rec.id)
    assert st.repo.get_scan_login(rec.id) is None


def test_no_login_stored_when_none() -> None:
    st = AppState(audit_path=None)
    rec = st.create_scan("http://app/")
    assert st.repo.get_scan_login(rec.id) is None
