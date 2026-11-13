"""Trend and remediation metrics (visibility, filters, cache) and the dashboard's
report branding settings (validation, precedence over env, use in reports)."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity

BRANDING_ENV = ("DAST_REPORT_ORG_NAME", "DAST_REPORT_LOGO_URL", "DAST_REPORT_TITLE",
                "DAST_REPORT_PREPARED_FOR")


def _finding(check: str, severity: Severity, host: str = "app.example.com") -> Finding:
    return Finding(check_id=check, title=f"{check} finding", severity=severity,
                   confidence=0.9, cwe="CWE-89", target_url=f"https://{host}/s",
                   param="id", location="query", method="GET", evidence={},
                   remediation="fix")


class Env:
    def __init__(self) -> None:
        apimain.state = AppState(audit_path=None, auth_enabled=True)
        self.state = apimain.state
        self.client = TestClient(apimain.app)
        _, admin, _ = self.state.create_token("admin", role="admin")
        self.op_id, op, _ = self.state.create_token("op", role="operator")
        _, op2, _ = self.state.create_token("op2", role="operator")
        self.viewer_id, viewer, _ = self.state.create_token("viewer", role="viewer")
        self.admin = {"Authorization": f"Bearer {admin}"}
        self.op = {"Authorization": f"Bearer {op}"}
        self.op2 = {"Authorization": f"Bearer {op2}"}
        self.viewer = {"Authorization": f"Bearer {viewer}"}


@pytest.fixture
def env(monkeypatch) -> Env:  # type: ignore[no-untyped-def]
    for name in BRANDING_ENV:
        monkeypatch.delenv(name, raising=False)
    return Env()


# ------------------------------------------------------------------ trend
def _seed(env: Env) -> tuple[Finding, Finding, Finding]:
    now = datetime.now(UTC)
    fixed = _finding("sqli", Severity.HIGH)
    still_open = _finding("xss", Severity.MEDIUM)
    other_host = _finding("banner", Severity.LOW, host="api.example.com")
    env.state.repo.create_scan({"id": "s1", "seed_url": "https://app.example.com/",
                                "target": "app.example.com", "status": "completed",
                                "created_at": now - timedelta(days=10), "owner": env.op_id})
    env.state.repo.save_findings("s1", [fixed, still_open, other_host],
                                 seen_at=now - timedelta(days=10))
    env.state.repo.set_triage(fixed.fingerprint, "fixed", "patched", "op",
                              now - timedelta(days=3))
    return fixed, still_open, other_host


def test_trend_shape_totals_and_mttr(env: Env) -> None:
    _seed(env)
    r = env.client.get("/metrics/trend", params={"days": 30}, headers=env.op)
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body["days"]) == 30
    last = body["days"][-1]
    assert set(last) == {"date", "open", "new", "fixed", "accepted", "dismissed"}
    assert last["open"] == {"critical": 0, "high": 0, "medium": 1, "low": 1, "info": 0}
    ten_days_ago = body["days"][-11]
    assert ten_days_ago["new"] == 3
    assert body["totals"] == {"open": 2, "new_last_7d": 0, "fixed_last_7d": 1}
    assert body["mttr_days"]["high"] == pytest.approx(7.0, abs=0.01)
    assert body["mttr_days"]["critical"] is None
    assert "generated_at" in body

    only_api = env.client.get("/metrics/trend", params={"target": "api.example"},
                              headers=env.op).json()
    assert only_api["totals"]["open"] == 1
    assert env.client.get("/metrics/trend", params={"days": 0}, headers=env.op).status_code \
        == 422
    assert env.client.get("/metrics/trend", params={"days": 366},
                          headers=env.op).status_code == 422
    short = env.client.get("/metrics/trend", params={"days": 1}, headers=env.op).json()
    assert len(short["days"]) == 1 and short["totals"]["fixed_last_7d"] == 1


def test_trend_is_scoped_to_visible_issues_and_cached(env: Env) -> None:
    _seed(env)
    assert env.client.get("/metrics/trend", headers=env.op2).json()["totals"]["open"] == 0
    assert env.client.get("/metrics/trend", headers=env.viewer).status_code == 200
    first = env.client.get("/metrics/trend", headers=env.op).json()
    # New data within the cache window: same answer for the same scope and params.
    env.state.repo.create_scan({"id": "s2", "seed_url": "https://app.example.com/",
                                "target": "app.example.com", "status": "completed",
                                "created_at": datetime.now(UTC), "owner": env.op_id})
    env.state.repo.save_findings("s2", [_finding("rce", Severity.CRITICAL)])
    assert env.client.get("/metrics/trend", headers=env.op).json() == first
    # A different scope is computed on its own.
    assert env.client.get("/metrics/trend", headers=env.admin).json()["totals"]["open"] == 3
    env.state._trend_cache.clear()  # noqa: SLF001
    assert env.client.get("/metrics/trend", headers=env.op).json()["totals"]["open"] == 3


# ---------------------------------------------------------------- branding
def test_branding_defaults_env_and_settings(env: Env, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    r = env.client.get("/settings/branding", headers=env.viewer)
    assert r.status_code == 200
    assert r.json()["org_name"] == "" and r.json()["source"]["org_name"] == "default"

    monkeypatch.setenv("DAST_REPORT_ORG_NAME", "Env Org")
    monkeypatch.setenv("DAST_REPORT_TITLE", "Env Title")
    body = env.client.get("/settings/branding", headers=env.viewer).json()
    assert body["org_name"] == "Env Org" and body["source"]["org_name"] == "env"

    new = {"org_name": "  Acme   Security ", "report_title": "", "prepared_for": "Client Ltd",
           "logo_url": "https://cdn.acme.example/logo.png"}
    assert env.client.put("/settings/branding", json=new, headers=env.op).status_code == 403
    r = env.client.put("/settings/branding", json=new, headers=env.admin)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["org_name"] == "Acme Security" and body["source"]["org_name"] == "settings"
    # Empty stored value falls back to env.
    assert body["report_title"] == "Env Title" and body["source"]["report_title"] == "env"
    assert body["prepared_for"] == "Client Ltd"
    assert any(e.event == "settings.branding_updated" for e in env.state.audit.events())

    env.state.repo.create_scan({"id": "s1", "seed_url": "https://app.example.com/",
                                "target": "app.example.com", "status": "completed",
                                "created_at": datetime.now(UTC)})
    report = env.client.get("/scans/s1/report.json", headers=env.viewer).json()
    assert report["branding"] == {
        "org_name": "Acme Security", "org_logo_url": "https://cdn.acme.example/logo.png",
        "report_title": "Env Title", "prepared_for": "Client Ltd",
    }


@pytest.mark.parametrize("logo, ok", [
    ("", True),
    ("https://cdn.example/logo.svg", True),
    ("data:image/png;base64," + base64.b64encode(b"\x89PNG....").decode(), True),
    ("data:image/svg+xml;base64," + base64.b64encode(b"<svg/>").decode(), True),
    ("http://cdn.example/logo.png", False),
    ("javascript:alert(1)", False),
    ("data:image/gif;base64,R0lGODlh", False),
    ("data:image/png;base64,***notbase64***", False),
    ("data:image/png;base64," + "A" * (200 * 1024), False),
])
def test_logo_validation(env: Env, logo: str, ok: bool) -> None:
    r = env.client.put("/settings/branding", json={"logo_url": logo}, headers=env.admin)
    assert (r.status_code == 200) is ok, r.text


def test_long_strings_rejected(env: Env) -> None:
    r = env.client.put("/settings/branding", json={"org_name": "x" * 201}, headers=env.admin)
    assert r.status_code == 422
