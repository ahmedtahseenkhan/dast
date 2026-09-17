"""Every scan type is queueable: credentials and runtime config persist and a
fresh process (the worker) gets them back; the oast status rides on the result."""

from __future__ import annotations

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState, ScanRecord
from scanner.http_engine import OAuth2Config


def test_auth_headers_come_back_in_a_fresh_process(tmp_path) -> None:  # type: ignore[no-untyped-def]
    db = f"sqlite:///{tmp_path}/c.db"
    api_state = AppState(audit_path=None, db_url=db)
    record = api_state.create_scan(
        "https://app.example.com/", auth_headers={"Authorization": "Bearer s3cret"},
        dynamic=True, allow_destructive=True, profile="light", rate_limit_rps=3.0,
    )
    worker = AppState(audit_path=None, db_url=db)
    loaded = worker.load_scan_for_run(record.id)
    assert loaded is not None
    assert loaded.auth_headers == {"Authorization": "Bearer s3cret"}
    assert loaded.dynamic and loaded.allow_destructive and loaded.profile == "light"
    assert loaded.rate_limit_rps == 3.0
    # Stored encrypted, not in plaintext.
    assert "s3cret" not in str(worker.repo.get_scan(record.id))
    # Deleting the scan removes the credentials too.
    worker.delete_scan(record.id)
    assert worker.repo.get_scan_credentials(record.id) is None


def test_oauth_and_headers_together_roundtrip(tmp_path) -> None:  # type: ignore[no-untyped-def]
    db = f"sqlite:///{tmp_path}/o.db"
    st = AppState(audit_path=None, db_url=db)
    oauth = OAuth2Config(token_url="https://idp.example.com/token", client_id="svc",
                         client_secret="shh", scope="read")
    record = st.create_scan("https://app.example.com/", oauth=oauth,
                            auth_headers={"X-Tenant": "t1"})
    loaded = AppState(audit_path=None, db_url=db).load_scan_for_run(record.id)
    assert loaded.oauth == oauth and loaded.auth_headers == {"X-Tenant": "t1"}


class _SpyPool:
    def __init__(self) -> None:
        self.enqueued: list[str] = []

    async def enqueue_job(self, name: str, scan_id: str) -> None:
        self.enqueued.append(scan_id)


def test_token_scan_via_api_is_enqueued(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)
    pool = _SpyPool()
    apimain.state.queue_pool = pool
    launched: list[str] = []
    monkeypatch.setattr(apimain.state, "launch", lambda rec: launched.append(rec.id))
    client = TestClient(apimain.app)
    r = client.post("/quickscan", json={
        "target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True,
        "auth_headers": {"Authorization": "Bearer x"}, "dynamic": True,
    })
    assert r.status_code == 201
    assert pool.enqueued == [r.json()["id"]] and launched == []
    assert r.json()["dynamic"] is True  # config visible from the persisted row


def test_oast_status_shape() -> None:
    st = AppState(audit_path=None, oast_base_url="http://localhost:48000/oast")
    remote = ScanRecord(id="1", seed_url="https://app.example.com/", target="app.example.com")
    local = ScanRecord(id="2", seed_url="http://localhost:3000/", target="localhost")
    assert st.oast_status(remote) == {
        "configured": True, "reachable_by_target": False, "base_url_host": "localhost",
    }
    assert st.oast_status(local)["reachable_by_target"] is True
    public = AppState(audit_path=None, oast_base_url="https://oast.example.net/oast")
    assert public.oast_status(remote) == {
        "configured": True, "reachable_by_target": True, "base_url_host": "oast.example.net",
    }
