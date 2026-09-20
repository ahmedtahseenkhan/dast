"""Sessions (expiry, logout, listing/revocation), API token expiry, password policy,
lockout, admin user management and SSO-only mode."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import api.auth_identity as ident
import api.main as apimain
from api.auth_passwords import PasswordPolicyError, policy_problems
from api.state import AppState

ADMIN_PW = "Admin-Secret-2026"
BOB_PW = "Operator-Pass-77"


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 9, 17, 12, 0, tzinfo=UTC)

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
    apimain.state.create_user("bob", BOB_PW, role="operator")
    return TestClient(apimain.app)


def _login(client: TestClient, user: str, pw: str) -> dict:
    r = client.post("/login", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return r.json()


def _h(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _events(name: str) -> list:
    return [e for e in apimain.state.audit.events() if e.event == name]


# ------------------------------------------------------------------ sessions
def test_login_session_expires_after_ttl(client, clock, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_SESSION_TTL_HOURS", "2")
    body = _login(client, "bob", BOB_PW)
    assert body["expires_at"] and body["mfa_required"] is False
    assert client.get("/scope", headers=_h(body["token"])).status_code == 200
    clock.advance(hours=1, minutes=59)
    assert client.get("/scope", headers=_h(body["token"])).status_code == 200
    clock.advance(minutes=2)
    assert client.get("/scope", headers=_h(body["token"])).status_code == 401


def test_logout_revokes_only_the_current_session(client) -> None:  # type: ignore[no-untyped-def]
    a = _login(client, "bob", BOB_PW)["token"]
    b = _login(client, "bob", BOB_PW)["token"]
    assert client.post("/logout", headers=_h(a)).status_code == 204
    assert client.get("/scope", headers=_h(a)).status_code == 401
    assert client.get("/scope", headers=_h(b)).status_code == 200
    assert _events("logout")


def test_logout_refuses_api_tokens(client) -> None:  # type: ignore[no-untyped-def]
    _, api, _ = apimain.state.create_token("ci", role="viewer")
    assert client.post("/logout", headers=_h(api)).status_code == 400
    assert client.get("/scope", headers=_h(api)).status_code == 200


def test_sessions_list_and_revoke_own_or_admin(client) -> None:  # type: ignore[no-untyped-def]
    bob1 = _login(client, "bob", BOB_PW)["token"]
    bob2 = _login(client, "bob", BOB_PW)["token"]
    root = _login(client, "root", ADMIN_PW)["token"]
    sessions = client.get("/sessions", headers=_h(bob1)).json()
    assert len(sessions) == 2
    assert sum(s["current"] for s in sessions) == 1
    assert all("token" not in s for s in sessions)
    other = next(s for s in sessions if not s["current"])

    # Bob cannot see or touch the admin's sessions: 404, not 403.
    root_sessions = client.get("/sessions", headers=_h(root)).json()
    assert client.delete(f"/sessions/{root_sessions[0]['id']}", headers=_h(bob1)).status_code \
        == 404
    bob_id = apimain.state.repo.get_user_by_username("bob")["id"]
    assert client.get(f"/sessions?user_id={root_sessions[0]['id']}",
                      headers=_h(bob1)).status_code == 404
    # Admin can list and revoke Bob's.
    assert len(client.get(f"/sessions?user_id={bob_id}", headers=_h(root)).json()) == 2
    assert client.delete(f"/sessions/{other['id']}", headers=_h(root)).status_code == 204
    assert client.get("/scope", headers=_h(bob2)).status_code == 401
    assert client.get("/scope", headers=_h(bob1)).status_code == 200


def test_disabling_or_deleting_user_revokes_sessions(client) -> None:  # type: ignore[no-untyped-def]
    root = _login(client, "root", ADMIN_PW)["token"]
    bob = _login(client, "bob", BOB_PW)["token"]
    bob_id = apimain.state.repo.get_user_by_username("bob")["id"]
    r = client.patch(f"/users/{bob_id}", json={"disabled": True}, headers=_h(root))
    assert r.status_code == 200 and r.json()["disabled"] is True
    assert client.get("/scope", headers=_h(bob)).status_code == 401
    assert apimain.state.repo.list_sessions(bob_id) == []
    # Disabled users cannot sign in (generic 401).
    assert client.post("/login", json={"username": "bob", "password": BOB_PW}).status_code == 401
    client.patch(f"/users/{bob_id}", json={"disabled": False}, headers=_h(root))
    bob = _login(client, "bob", BOB_PW)["token"]
    assert client.delete(f"/users/{bob_id}", headers=_h(root)).status_code == 204
    assert client.get("/scope", headers=_h(bob)).status_code == 401


def test_role_change_applies_to_live_sessions(client) -> None:  # type: ignore[no-untyped-def]
    root = _login(client, "root", ADMIN_PW)["token"]
    bob = _login(client, "bob", BOB_PW)["token"]
    assert client.put("/scope", json={"rules": []}, headers=_h(bob)).status_code == 200
    bob_id = apimain.state.repo.get_user_by_username("bob")["id"]
    client.patch(f"/users/{bob_id}", json={"role": "viewer"}, headers=_h(root))
    assert client.put("/scope", json={"rules": []}, headers=_h(bob)).status_code == 403


def test_last_admin_cannot_be_demoted_or_disabled(client) -> None:  # type: ignore[no-untyped-def]
    root = _login(client, "root", ADMIN_PW)["token"]
    root_id = apimain.state.repo.get_user_by_username("root")["id"]
    assert client.patch(f"/users/{root_id}", json={"role": "viewer"},
                        headers=_h(root)).status_code == 409
    assert client.patch(f"/users/{root_id}", json={"disabled": True},
                        headers=_h(root)).status_code == 409
    assert client.patch("/users/nope", json={"role": "viewer"}, headers=_h(root)).status_code \
        == 404


def test_api_token_expiry_is_optional(client, clock) -> None:  # type: ignore[no-untyped-def]
    root = _login(client, "root", ADMIN_PW)["token"]
    forever = client.post("/tokens", json={"name": "ci"}, headers=_h(root)).json()
    short = client.post("/tokens", json={"name": "tmp", "expires_in_days": 1},
                        headers=_h(root)).json()
    assert forever["expires_at"] is None and short["expires_at"] is not None
    clock.advance(days=2)
    # The TestClient's real clock is not moved, so compare via verify_token directly.
    assert apimain.state.verify_token(forever["token"]) is not None
    assert apimain.state.verify_token(short["token"]) is None
    listing = client.post("/login", json={"username": "root", "password": ADMIN_PW}).json()
    rows = client.get("/tokens", headers=_h(listing["token"])).json()
    assert {t["kind"] for t in rows} == {"api"}  # sessions are not listed here
    assert all("token" not in t for t in rows)


def test_reserved_token_names_and_legacy_login_tokens(client) -> None:  # type: ignore[no-untyped-def]
    root = _login(client, "root", ADMIN_PW)["token"]
    assert client.post("/tokens", json={"name": "login:root"}, headers=_h(root)).status_code \
        == 422
    # A pre-expiry session (API token named login:<user>) no longer authenticates.
    _, legacy, _ = apimain.state.create_token("login:root", role="admin")
    assert client.get("/scope", headers=_h(legacy)).status_code == 401


def test_last_used_at_is_recorded(client) -> None:  # type: ignore[no-untyped-def]
    bob = _login(client, "bob", BOB_PW)["token"]
    client.get("/scope", headers=_h(bob))
    sessions = client.get("/sessions", headers=_h(bob)).json()
    assert sessions[0]["last_used_at"] is not None


# ------------------------------------------------------------ password policy
def test_policy_rules() -> None:
    assert policy_problems("Short-1a") != []  # too short
    assert any("3 of" in p for p in policy_problems("alllowercaseletters"))
    assert any("username" in p for p in policy_problems("Xbobby-Secret-9", "bobby"))
    assert any("common" in p for p in policy_problems("Password123!"))
    assert policy_problems("Correct-Horse-42", "alice") == []


def test_min_length_from_env(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_PASSWORD_MIN_LENGTH", "20")
    assert policy_problems("Correct-Horse-42")
    monkeypatch.setenv("DAST_PASSWORD_MIN_LENGTH", "3")  # clamped to at least 8
    assert policy_problems("Ab1-x")


def test_user_creation_enforces_policy(client) -> None:  # type: ignore[no-untyped-def]
    root = _login(client, "root", ADMIN_PW)["token"]
    r = client.post("/users", json={"username": "carol", "password": "password"},
                    headers=_h(root))
    assert r.status_code == 422 and "policy" in r.json()["detail"]
    r = client.post("/users", json={"username": "carol", "password": "Strong-Pass-99"},
                    headers=_h(root))
    assert r.status_code == 201
    out = r.json()
    assert out["auth_source"] == "local" and out["mfa_enabled"] is False
    assert "password" not in out and "password_hash" not in out
    with pytest.raises(PasswordPolicyError):
        apimain.state.create_user("dave", "welcome123")
    assert _events("user.created")


def test_change_own_password(client) -> None:  # type: ignore[no-untyped-def]
    a = _login(client, "bob", BOB_PW)["token"]
    b = _login(client, "bob", BOB_PW)["token"]
    bad = client.post("/me/password", json={"current_password": "wrong-Pass-11",
                                            "new_password": "New-Operator-88"}, headers=_h(a))
    # 403, not 401: the session is valid, only the re-entered password is wrong.
    assert bad.status_code == 403
    assert bad.json()["detail"] == "current password is incorrect"
    weak = client.post("/me/password", json={"current_password": BOB_PW,
                                             "new_password": "short"}, headers=_h(a))
    assert weak.status_code == 422
    ok = client.post("/me/password", json={"current_password": BOB_PW,
                                           "new_password": "New-Operator-88"}, headers=_h(a))
    assert ok.status_code == 204
    assert client.get("/scope", headers=_h(a)).status_code == 200  # this session stays
    assert client.get("/scope", headers=_h(b)).status_code == 401  # others are revoked
    assert client.post("/login", json={"username": "bob", "password": BOB_PW}).status_code \
        == 401
    _login(client, "bob", "New-Operator-88")
    assert _events("user.password_changed")


def test_api_token_cannot_change_password(client) -> None:  # type: ignore[no-untyped-def]
    _, api, _ = apimain.state.create_token("ci", role="admin")
    r = client.post("/me/password", json={"current_password": "x", "new_password": "y"},
                    headers=_h(api))
    assert r.status_code == 403


def test_seed_user_password_meets_policy_and_is_break_glass() -> None:
    state = AppState(audit_path=None, auth_enabled=True)
    username, password = state.ensure_seed_user()
    assert policy_problems(password, username) == []
    assert state.repo.get_user_by_username(username)["break_glass"] is True


# ------------------------------------------------------------------- lockout
def test_lockout_after_max_failures_with_retry_after(client, clock) -> None:  # type: ignore[no-untyped-def]
    for _ in range(4):
        r = client.post("/login", json={"username": "bob", "password": "Wrong-Pass-000"})
        assert r.status_code == 401 and "retry-after" not in r.headers
    r = client.post("/login", json={"username": "bob", "password": "Wrong-Pass-000"})
    assert r.status_code == 401 and int(r.headers["retry-after"]) > 0
    # Now even the right password gets the same generic 401 + Retry-After.
    r = client.post("/login", json={"username": "bob", "password": BOB_PW})
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid username or password"
    assert int(r.headers["retry-after"]) <= 15 * 60
    assert _events("login.locked_out") and _events("login.failed")
    clock.advance(minutes=16)
    _login(client, "bob", BOB_PW)


def test_unknown_usernames_lock_identically(client) -> None:  # type: ignore[no-untyped-def]
    """No enumeration: a name that does not exist behaves exactly like one that does."""
    responses = [client.post("/login", json={"username": "ghost", "password": "x"})
                 for _ in range(6)]
    assert [r.status_code for r in responses] == [401] * 6
    assert "retry-after" not in responses[3].headers
    assert "retry-after" in responses[4].headers and "retry-after" in responses[5].headers
    assert {r.json()["detail"] for r in responses} == {"invalid username or password"}


def test_failures_outside_window_do_not_accumulate(client, clock) -> None:  # type: ignore[no-untyped-def]
    for _ in range(4):
        client.post("/login", json={"username": "bob", "password": "Wrong-Pass-000"})
    clock.advance(minutes=16)
    r = client.post("/login", json={"username": "bob", "password": "Wrong-Pass-000"})
    assert "retry-after" not in r.headers
    _login(client, "bob", BOB_PW)


def test_admin_unlock(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_LOGIN_MAX_FAILURES", "2")
    root = _login(client, "root", ADMIN_PW)["token"]
    for _ in range(2):
        client.post("/login", json={"username": "bob", "password": "Wrong-Pass-000"})
    bob_row = next(u for u in client.get("/users", headers=_h(root)).json()
                   if u["username"] == "bob")
    assert bob_row["locked"] is True and bob_row["failed_logins"] == 2
    assert client.post("/login", json={"username": "bob", "password": BOB_PW}).status_code \
        == 401
    assert client.post(f"/users/{bob_row['id']}/unlock", headers=_h(root)).status_code == 204
    _login(client, "bob", BOB_PW)
    assert _events("user.unlocked")
    bob_tok = _login(client, "bob", BOB_PW)["token"]
    assert client.post(f"/users/{bob_row['id']}/unlock", headers=_h(bob_tok)).status_code \
        == 403


def test_unknown_user_costs_a_hash(monkeypatch, client) -> None:  # type: ignore[no-untyped-def]
    import api.auth_passwords as pw

    calls: list[str] = []
    real = pw.hash_password
    monkeypatch.setattr(pw, "hash_password", lambda p, s: calls.append(s) or real(p, s))
    client.post("/login", json={"username": "ghost", "password": "whatever"})
    assert calls, "unknown usernames must still run the password hash"


# ----------------------------------------------------------------- SSO-only
def test_sso_only_blocks_passwords_except_break_glass(client, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    root = _login(client, "root", ADMIN_PW)["token"]
    root_id = apimain.state.repo.get_user_by_username("root")["id"]
    assert client.patch(f"/users/{root_id}", json={"break_glass": True},
                        headers=_h(root)).json()["break_glass"] is True
    monkeypatch.setenv("DAST_SSO_ONLY", "1")
    r = client.post("/login", json={"username": "bob", "password": BOB_PW})
    assert r.status_code == 403
    assert r.json()["detail"] == "password sign-in is disabled; use single sign-on"
    assert client.post("/login", json={"username": "ghost", "password": "x"}).status_code == 403
    _login(client, "root", ADMIN_PW)  # break-glass still works
    providers = client.get("/auth/sso/providers").json()
    assert providers["password_login_enabled"] is False
    me = client.get("/me", headers=_h(root)).json()
    assert me["sso_only"] is False and me["auth_source"] == "local"


def test_me_for_user_and_token(client) -> None:  # type: ignore[no-untyped-def]
    bob = _login(client, "bob", BOB_PW)["token"]
    me = client.get("/me", headers=_h(bob)).json()
    assert me["username"] == "bob" and me["role"] == "operator"
    assert me["mfa_enabled"] is False and me["auth_source"] == "local"
    assert me["sso_only"] is False
    _, api, _ = apimain.state.create_token("ci", role="viewer")
    assert client.get("/me", headers=_h(api)).json()["auth_source"] == "api_token"


def test_viewer_can_use_self_service_routes(client) -> None:  # type: ignore[no-untyped-def]
    apimain.state.create_user("vic", "Viewer-Pass-2026", role="viewer")
    vic = _login(client, "vic", "Viewer-Pass-2026")["token"]
    assert client.post("/me/mfa/enroll", headers=_h(vic)).status_code == 200
    assert client.get("/sessions", headers=_h(vic)).status_code == 200
    assert client.post("/logout", headers=_h(vic)).status_code == 204
