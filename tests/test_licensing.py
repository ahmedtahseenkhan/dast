"""Tests for the signed-license gate.

Covers: an unconfigured build stays unlocked; a valid license passes; expiry,
tampering, a wrong key, and a missing file all block; and the API middleware
returns 403 on protected routes while leaving /license and /healthz reachable.
"""

from __future__ import annotations

import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from licensing import check_license, licensing_active


def _pub_hex(priv: Ed25519PrivateKey) -> str:
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _make_license(priv: Ed25519PrivateKey, *, expires_at: int, client: str = "Acme") -> str:
    payload = json.dumps(
        {"client": client, "issued_at": int(time.time()), "expires_at": expires_at},
        separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")
    return f"{_b64url(payload)}.{_b64url(priv.sign(payload))}"


@pytest.fixture()
def priv() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for var in ("DAST_LICENSE_PUBKEY", "DAST_LICENSE_DISABLED", "DAST_LICENSE_FILE",
                "DAST_DATA_DIR", "DAST_AUDIT_LOG"):
        monkeypatch.delenv(var, raising=False)


def test_unconfigured_build_is_unlocked():
    # No pubkey configured anywhere => gate fails open.
    assert licensing_active() is False
    status = check_license()
    assert status.ok is True
    assert status.enforced is False


def test_disable_switch_overrides_pubkey(monkeypatch, priv):
    monkeypatch.setenv("DAST_LICENSE_PUBKEY", _pub_hex(priv))
    monkeypatch.setenv("DAST_LICENSE_DISABLED", "1")
    assert licensing_active() is False
    assert check_license().ok is True


def test_valid_license_passes(monkeypatch, tmp_path, priv):
    monkeypatch.setenv("DAST_LICENSE_PUBKEY", _pub_hex(priv))
    lic = tmp_path / "license.key"
    lic.write_text(_make_license(priv, expires_at=int(time.time()) + 5 * 86400))
    status = check_license(lic)
    assert status.ok is True
    assert status.client == "Acme"
    assert 4 < status.days_remaining <= 5
    assert status.expiring_soon is True  # within 5-day warning window


def test_expired_license_blocks(monkeypatch, tmp_path, priv):
    monkeypatch.setenv("DAST_LICENSE_PUBKEY", _pub_hex(priv))
    lic = tmp_path / "license.key"
    lic.write_text(_make_license(priv, expires_at=int(time.time()) - 60))
    status = check_license(lic)
    assert status.ok is False
    assert status.reason == "license expired"


def test_tampered_expiry_fails_signature(monkeypatch, tmp_path, priv):
    monkeypatch.setenv("DAST_LICENSE_PUBKEY", _pub_hex(priv))
    good = _make_license(priv, expires_at=int(time.time()) + 60)
    payload_b64, sig_b64 = good.split(".")
    # Forge a far-future expiry but keep the original signature.
    forged_payload = json.dumps(
        {"client": "Acme", "issued_at": 0, "expires_at": 9999999999},
        separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")
    forged = f"{_b64url(forged_payload)}.{sig_b64}"
    lic = tmp_path / "license.key"
    lic.write_text(forged)
    status = check_license(lic)
    assert status.ok is False
    assert "signature" in status.reason


def test_wrong_key_blocks(monkeypatch, tmp_path, priv):
    other = Ed25519PrivateKey.generate()
    monkeypatch.setenv("DAST_LICENSE_PUBKEY", _pub_hex(other))
    lic = tmp_path / "license.key"
    lic.write_text(_make_license(priv, expires_at=int(time.time()) + 60))
    assert check_license(lic).ok is False


def test_missing_file_blocks_when_enforced(monkeypatch, tmp_path, priv):
    monkeypatch.setenv("DAST_LICENSE_PUBKEY", _pub_hex(priv))
    status = check_license(tmp_path / "nope.key")
    assert status.ok is False
    assert "no license file" in status.reason


def test_api_middleware_blocks_when_expired(monkeypatch, tmp_path, priv):
    from fastapi.testclient import TestClient

    lic = tmp_path / "license.key"
    lic.write_text(_make_license(priv, expires_at=int(time.time()) - 60))
    monkeypatch.setenv("DAST_LICENSE_PUBKEY", _pub_hex(priv))
    monkeypatch.setenv("DAST_LICENSE_FILE", str(lic))
    monkeypatch.setenv("DAST_AUTH_DISABLED", "1")  # isolate the license gate

    import importlib

    import api.main as main
    importlib.reload(main)
    client = TestClient(main.app)

    # Exempt routes stay up so the UI can explain the lockout.
    assert client.get("/healthz").status_code == 200
    body = client.get("/license").json()
    assert body["ok"] is False and body["reason"] == "license expired"

    # A protected route is blocked with 403.
    resp = client.get("/scans")
    assert resp.status_code == 403
    assert "license check failed" in resp.json()["detail"]


def test_api_middleware_allows_with_valid_license(monkeypatch, tmp_path, priv):
    from fastapi.testclient import TestClient

    lic = tmp_path / "license.key"
    lic.write_text(_make_license(priv, expires_at=int(time.time()) + 5 * 86400))
    monkeypatch.setenv("DAST_LICENSE_PUBKEY", _pub_hex(priv))
    monkeypatch.setenv("DAST_LICENSE_FILE", str(lic))
    monkeypatch.setenv("DAST_AUTH_DISABLED", "1")

    import importlib

    import api.main as main
    importlib.reload(main)
    client = TestClient(main.app)

    assert client.get("/scans").status_code == 200
