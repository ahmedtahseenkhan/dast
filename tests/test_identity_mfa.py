"""TOTP (RFC 6238), MFA enrollment, the two-step login, recovery codes, replay
protection, lockout on wrong codes, required-MFA enrollment sessions and resets."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import api.auth_identity as ident
import api.main as apimain
from api import auth_totp as totp
from api.state import AppState

PW = "Operator-Pass-77"
ADMIN_PW = "Admin-Secret-2026"


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 9, 17, 12, 0, 5, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw: float) -> None:
        self.now += timedelta(**kw)


@pytest.fixture
def clock(monkeypatch) -> Clock:  # type: ignore[no-untyped-def]
    c = Clock()
    monkeypatch.setattr(ident, "utcnow", c)
    return c


@pytest.fixture
def client(clock) -> TestClient:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None, auth_enabled=True)
    apimain.state.create_user("root", ADMIN_PW, role="admin")
    apimain.state.create_user("bob", PW, role="operator")
    return TestClient(apimain.app)


def _h(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _login(client: TestClient, user: str = "bob", pw: str = PW) -> dict:
    r = client.post("/login", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return r.json()


def _code(secret: str, clock: Clock) -> str:
    return totp.totp(secret, clock.now.timestamp())


def _enroll(client: TestClient, clock: Clock, token: str) -> tuple[str, list[str]]:
    enrolled = client.post("/me/mfa/enroll", headers=_h(token)).json()
    confirmed = client.post("/me/mfa/confirm", json={"code": _code(enrolled["secret"], clock)},
                            headers=_h(token))
    assert confirmed.status_code == 200, confirmed.text
    clock.advance(seconds=30)  # the confirm code's step is now spent
    return enrolled["secret"], confirmed.json()["recovery_codes"]


def _events(name: str) -> list:
    return [e for e in apimain.state.audit.events() if e.event == name]


# ---------------------------------------------------------------------- TOTP
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


@pytest.mark.parametrize(("at", "expected"), [
    (59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
    (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130"),
])
def test_rfc6238_sha1_vectors(at: int, expected: str) -> None:
    assert totp.totp(RFC_SECRET, at) == expected


def test_window_and_replay_guard() -> None:
    now = 1_700_000_000.0
    step = totp.current_step(now)
    assert totp.match_step(RFC_SECRET, totp.totp(RFC_SECRET, now - 30), at=now) == step - 1
    assert totp.match_step(RFC_SECRET, totp.totp(RFC_SECRET, now + 30), at=now) == step + 1
    assert totp.match_step(RFC_SECRET, totp.totp(RFC_SECRET, now - 60), at=now) is None
    assert totp.match_step(RFC_SECRET, totp.totp(RFC_SECRET, now), at=now,
                           last_step=step) is None
    assert totp.match_step(RFC_SECRET, "12345", at=now) is None
    assert totp.match_step(RFC_SECRET, "abcdef", at=now) is None


def test_otpauth_uri_and_recovery_codes() -> None:
    uri = totp.otpauth_uri(RFC_SECRET, "bob")
    assert uri.startswith("otpauth://totp/NovaScan%3Abob?") and "secret=" in uri
    codes = totp.new_recovery_codes()
    assert len(codes) == 10 and len(set(codes)) == 10
    assert totp.hash_recovery_code(codes[0]) == totp.hash_recovery_code(codes[0].upper())


# -------------------------------------------------------------- enrollment
def test_enroll_confirm_and_secret_stored_encrypted(client, clock) -> None:  # type: ignore[no-untyped-def]
    token = _login(client)["token"]
    enrolled = client.post("/me/mfa/enroll", headers=_h(token)).json()
    assert enrolled["otpauth_uri"].startswith("otpauth://totp/")
    user = apimain.state.repo.get_user_by_username("bob")
    assert user["mfa_secret_ciphertext"] and enrolled["secret"] not in user[
        "mfa_secret_ciphertext"]
    assert user["mfa_enabled"] is False  # pending until confirmed
    bad = client.post("/me/mfa/confirm", json={"code": "000000"}, headers=_h(token))
    assert bad.status_code == 400
    ok = client.post("/me/mfa/confirm", json={"code": _code(enrolled["secret"], clock)},
                     headers=_h(token))
    codes = ok.json()["recovery_codes"]
    assert len(codes) == 10
    me = client.get("/me", headers=_h(token)).json()
    assert me["mfa_enabled"] is True and me["recovery_codes_remaining"] == 10
    assert "secret" not in me
    # Stored hashed, never in the clear.
    from storage.models import MfaRecoveryCodeRow

    with apimain.state.repo._db.Session() as s:  # noqa: SLF001
        hashes = [r.code_hash for r in s.query(MfaRecoveryCodeRow).all()]
    assert len(hashes) == 10 and not set(codes) & set(hashes)
    assert client.post("/me/mfa/enroll", headers=_h(token)).status_code == 409
    assert _events("mfa.enabled") and _events("mfa.enroll_started")


# ---------------------------------------------------------------- MFA login
def test_mfa_login_flow(client, clock) -> None:  # type: ignore[no-untyped-def]
    secret, _ = _enroll(client, clock, _login(client)["token"])
    step1 = _login(client)
    assert step1["mfa_required"] is True and step1["token"] is None
    mfa_token = step1["mfa_token"]
    # The challenge is not a bearer credential.
    assert client.get("/scope", headers=_h(mfa_token)).status_code == 401
    r = client.post("/login/mfa", json={"mfa_token": mfa_token, "code": _code(secret, clock)})
    assert r.status_code == 200 and r.json()["token"]
    assert client.get("/scope", headers=_h(r.json()["token"])).status_code == 200
    # Single use.
    clock.advance(seconds=30)
    again = client.post("/login/mfa", json={"mfa_token": mfa_token,
                                            "code": _code(secret, clock)})
    assert again.status_code == 401


def test_totp_code_cannot_be_replayed(client, clock) -> None:  # type: ignore[no-untyped-def]
    secret, _ = _enroll(client, clock, _login(client)["token"])
    code = _code(secret, clock)
    first = client.post("/login/mfa", json={"mfa_token": _login(client)["mfa_token"],
                                            "code": code})
    assert first.status_code == 200
    replay = client.post("/login/mfa", json={"mfa_token": _login(client)["mfa_token"],
                                             "code": code})
    assert replay.status_code == 401


def test_mfa_token_expires_after_five_minutes(client, clock) -> None:  # type: ignore[no-untyped-def]
    secret, _ = _enroll(client, clock, _login(client)["token"])
    mfa_token = _login(client)["mfa_token"]
    clock.advance(minutes=5, seconds=1)
    r = client.post("/login/mfa", json={"mfa_token": mfa_token, "code": _code(secret, clock)})
    assert r.status_code == 401


def test_recovery_code_is_single_use(client, clock) -> None:  # type: ignore[no-untyped-def]
    _, codes = _enroll(client, clock, _login(client)["token"])
    r = client.post("/login/mfa", json={"mfa_token": _login(client)["mfa_token"],
                                        "recovery_code": codes[0].upper()})
    assert r.status_code == 200
    r = client.post("/login/mfa", json={"mfa_token": _login(client)["mfa_token"],
                                        "recovery_code": codes[0]})
    assert r.status_code == 401
    assert _events("mfa.recovery_code_used")


def test_wrong_codes_count_toward_lockout(client, clock) -> None:  # type: ignore[no-untyped-def]
    secret, _ = _enroll(client, clock, _login(client)["token"])
    mfa_token = _login(client)["mfa_token"]
    for _ in range(4):
        r = client.post("/login/mfa", json={"mfa_token": mfa_token, "code": "000000"})
        assert r.status_code == 401 and "retry-after" not in r.headers
    r = client.post("/login/mfa", json={"mfa_token": mfa_token, "code": "000000"})
    assert r.status_code == 401 and "retry-after" in r.headers
    # Locked: the right code no longer helps, and the password step is locked too.
    r = client.post("/login/mfa", json={"mfa_token": mfa_token, "code": _code(secret, clock)})
    assert r.status_code == 401
    assert client.post("/login", json={"username": "bob", "password": PW}).status_code == 401
    assert _events("login.locked_out")


def test_disable_requires_password_and_code(client, clock) -> None:  # type: ignore[no-untyped-def]
    token = _login(client)["token"]
    secret, _ = _enroll(client, clock, token)
    bad = client.post("/me/mfa/disable", json={"password": "Wrong-Pass-000",
                                               "code": _code(secret, clock)}, headers=_h(token))
    # 403, not 401: the session is fine, only the re-entered password is wrong.
    assert bad.status_code == 403
    assert bad.json()["detail"] == "password or verification code is incorrect"
    assert client.get("/me", headers=_h(token)).status_code == 200
    ok = client.post("/me/mfa/disable", json={"password": PW, "code": _code(secret, clock)},
                     headers=_h(token))
    assert ok.status_code == 204
    assert _login(client)["mfa_required"] is False
    assert _events("mfa.disabled")


def test_regenerate_recovery_codes(client, clock) -> None:  # type: ignore[no-untyped-def]
    token = _login(client)["token"]
    # MFA must be enabled first.
    r = client.post("/me/mfa/recovery-codes", json={"password": PW, "code": "000000"},
                    headers=_h(token))
    assert r.status_code == 409
    secret, old_codes = _enroll(client, clock, token)
    bad_pw = client.post("/me/mfa/recovery-codes",
                         json={"password": "Wrong-Pass-000", "code": _code(secret, clock)},
                         headers=_h(token))
    assert bad_pw.status_code == 403
    bad_code = client.post("/me/mfa/recovery-codes", json={"password": PW, "code": "000000"},
                           headers=_h(token))
    assert bad_code.status_code == 403
    ok = client.post("/me/mfa/recovery-codes", json={"password": PW,
                                                    "code": _code(secret, clock)},
                     headers=_h(token))
    assert ok.status_code == 200, ok.text
    new_codes = ok.json()["recovery_codes"]
    assert len(new_codes) == 10 and not set(new_codes) & set(old_codes)
    assert _events("mfa.recovery_codes_regenerated")
    # Every previous code is gone; a new one works.
    r = client.post("/login/mfa", json={"mfa_token": _login(client)["mfa_token"],
                                        "recovery_code": old_codes[1]})
    assert r.status_code == 401
    r = client.post("/login/mfa", json={"mfa_token": _login(client)["mfa_token"],
                                        "recovery_code": new_codes[0]})
    assert r.status_code == 200


def test_regenerate_recovery_codes_failures_count_toward_lockout(client, clock) -> None:  # type: ignore[no-untyped-def]
    token = _login(client)["token"]
    secret, _ = _enroll(client, clock, token)
    for _ in range(4):
        r = client.post("/me/mfa/recovery-codes", json={"password": PW, "code": "000000"},
                        headers=_h(token))
        assert r.status_code == 403 and "retry-after" not in r.headers
    r = client.post("/me/mfa/recovery-codes", json={"password": PW, "code": "000000"},
                    headers=_h(token))
    assert r.status_code == 403 and "retry-after" in r.headers
    r = client.post("/me/mfa/recovery-codes", json={"password": PW,
                                                   "code": _code(secret, clock)},
                    headers=_h(token))
    assert r.status_code == 403
    assert client.post("/login", json={"username": "bob", "password": PW}).status_code == 401


def test_admin_reset_removes_mfa_and_signs_out(client, clock) -> None:  # type: ignore[no-untyped-def]
    bob = _login(client)["token"]
    _enroll(client, clock, bob)
    root = _login(client, "root", ADMIN_PW)["token"]
    bob_id = apimain.state.repo.get_user_by_username("bob")["id"]
    assert client.post(f"/users/{bob_id}/mfa/reset", headers=_h(root)).status_code == 204
    assert client.get("/scope", headers=_h(bob)).status_code == 401
    assert _login(client)["mfa_required"] is False
    assert apimain.state.repo.count_unused_recovery_codes(bob_id) == 0
    assert client.post("/users/nope/mfa/reset", headers=_h(root)).status_code == 404


# ----------------------------------------------------------- required MFA
@pytest.mark.parametrize("env", [{"DAST_REQUIRE_MFA": "1"},
                                 {"DAST_REQUIRE_MFA_ROLES": "admin,operator"}])
def test_required_mfa_limits_session_until_enrolled(client, clock, monkeypatch, env) -> None:  # type: ignore[no-untyped-def]
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    body = _login(client)
    assert body["mfa_enrollment_required"] is True and body["token"]
    token = body["token"]
    blocked = client.get("/scope", headers=_h(token))
    assert blocked.status_code == 403 and blocked.json()["mfa_enrollment_required"] is True
    assert client.get("/sessions", headers=_h(token)).status_code == 403
    assert client.get("/me", headers=_h(token)).json()["mfa_enrollment_required"] is True
    _enroll(client, clock, token)
    assert client.get("/scope", headers=_h(token)).status_code == 200  # upgraded in place
    assert client.get("/me", headers=_h(token)).json()["mfa_enrollment_required"] is False


def test_required_mfa_roles_only_applies_to_listed_roles(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_MFA_ROLES", "admin")
    assert _login(client)["mfa_enrollment_required"] is False
    assert _login(client, "root", ADMIN_PW)["mfa_enrollment_required"] is True


def test_logout_allowed_in_enrollment_session(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_MFA", "1")
    token = _login(client)["token"]
    assert client.post("/logout", headers=_h(token)).status_code == 204
