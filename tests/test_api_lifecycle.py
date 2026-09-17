"""Finding lifecycle over the API: triage rules, bulk triage, history, issue
filters/SLA, retest regression, audit query, and FindingOut proof fields."""

from __future__ import annotations

import html
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from scanner.scope import ScopeConfig, ScopeRule
from scanner.transport import HttpTransaction


def _finding(check: str = "reflected-xss", param: str = "q",
             severity: Severity = Severity.HIGH, url: str = "https://app.example.com/search",
             tx: HttpTransaction | None = None) -> Finding:
    return Finding(check_id=check, title=f"Finding {check}", severity=severity, confidence=0.9,
                   cwe="CWE-79", target_url=url, param=param, location="query", method="GET",
                   evidence={}, remediation="fix", transaction=tx)


def _scan(st: AppState, sid: str, findings: list[Finding], seen_at: datetime | None = None,
          workspace_id: str | None = None) -> None:
    st.repo.create_scan({"id": sid, "seed_url": "https://app.example.com/",
                         "target": "app.example.com", "status": "completed",
                         "created_at": datetime.now(UTC), "result": {},
                         "workspace_id": workspace_id})
    st.repo.save_findings(sid, findings, seen_at=seen_at)


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    return TestClient(apimain.app)


# --------------------------------------------------------------------- triage
def test_note_required_for_false_positive_and_accepted_risk(client: TestClient) -> None:
    f = _finding()
    _scan(apimain.state, "s1", [f])
    for status in ("false_positive", "accepted_risk"):
        r = client.post(f"/findings/{f.fingerprint}/triage", json={"status": status})
        assert r.status_code == 422, status
        r = client.post(f"/findings/{f.fingerprint}/triage", json={"status": status, "note": " "})
        assert r.status_code == 422, status
    expiry = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    r = client.post(f"/findings/{f.fingerprint}/triage", json={
        "status": "accepted_risk", "note": "compensating WAF rule", "assignee": "sec@corp",
        "due_at": expiry,
    })
    assert r.status_code == 200, r.text
    assert r.json()["assignee"] == "sec@corp" and r.json()["due_at"] is not None
    assert client.post(f"/findings/{f.fingerprint}/triage",
                       json={"status": "confirmed"}).status_code == 200


def test_bulk_triage_is_all_or_nothing(client: TestClient) -> None:
    a, b = _finding(param="a"), _finding(param="b")
    _scan(apimain.state, "s1", [a, b])
    fps = [a.fingerprint, b.fingerprint]
    r = client.post("/findings/triage/bulk", json={"fingerprints": fps, "status": "false_positive"})
    assert r.status_code == 422
    assert all(i["status"] == "new" for i in client.get("/findings").json())
    r = client.post("/findings/triage/bulk", json={"fingerprints": fps, "assignee": "dev@corp"})
    assert r.status_code == 200 and sorted(r.json()["updated"]) == sorted(fps)
    issues = client.get("/findings").json()
    assert {i["assignee"] for i in issues} == {"dev@corp"}
    assert {i["status"] for i in issues} == {"new"}  # status untouched when omitted
    r = client.post("/findings/triage/bulk", json={"fingerprints": fps, "status": "confirmed",
                                                  "note": "triaged in review"})
    assert r.status_code == 200
    assert {i["status"] for i in client.get("/findings").json()} == {"confirmed"}


def test_history_merges_triage_and_retests_newest_first(client: TestClient) -> None:
    f = _finding()
    st = apimain.state
    _scan(st, "s1", [f])
    t0 = datetime.now(UTC)
    st.repo.set_triage(f.fingerprint, "confirmed", "seen", "alice", t0 - timedelta(hours=2))
    st.repo.append_retest_outcome(f.fingerprint, "absent", at=t0 - timedelta(hours=1))
    st.repo.set_triage(f.fingerprint, "fixed", "retested", "bob", t0)
    hist = client.get(f"/findings/{f.fingerprint}/history").json()
    assert [h["kind"] for h in hist] == ["triage", "retest", "triage"]
    assert hist[0]["actor"] == "bob" and hist[1]["outcome"] == "absent"


# --------------------------------------------------------------------- issues
def test_issue_lifecycle_fields_and_sla(client: TestClient) -> None:
    st = apimain.state
    old = datetime.now(UTC) - timedelta(days=10)
    crit = _finding(check="sqli", severity=Severity.CRITICAL)
    low = _finding(check="hdr", severity=Severity.LOW)
    _scan(st, "s1", [crit, low], seen_at=old)
    issues = {i["check_id"]: i for i in client.get("/findings").json()}
    assert issues["sqli"]["age_days"] == 10 and issues["sqli"]["sla_breached"] is True
    assert issues["hdr"]["sla_breached"] is False  # low: 180 days
    assert issues["sqli"]["first_seen"] and issues["sqli"]["last_seen"]
    # An explicit due date overrides the default SLA.
    future = (datetime.now(UTC) + timedelta(days=5)).isoformat()
    client.post(f"/findings/{crit.fingerprint}/triage",
                json={"status": "confirmed", "due_at": future})
    issues = {i["check_id"]: i for i in client.get("/findings").json()}
    assert issues["sqli"]["sla_breached"] is False
    # Closed verdicts never breach.
    client.post(f"/findings/{crit.fingerprint}/triage",
                json={"status": "accepted_risk", "note": "ok",
                      "due_at": (datetime.now(UTC) - timedelta(days=1)).isoformat()})
    assert client.get("/findings?overdue=true").json() == []


def test_issue_filters(client: TestClient) -> None:
    st = apimain.state
    ws = st.repo.create_workspace("w1", "W")
    old = datetime.now(UTC) - timedelta(days=40)
    xss = _finding(check="reflected-xss", severity=Severity.HIGH)
    sqli = _finding(check="sql-injection", severity=Severity.CRITICAL,
                    url="https://api.other.com/users")
    _scan(st, "s1", [xss], seen_at=old)
    _scan(st, "s2", [sqli], workspace_id=ws["id"])
    st.set_triage(xss.fingerprint, "confirmed", assignee="alice")

    def ids(query: str) -> set[str]:
        r = client.get(f"/findings{query}")
        assert r.status_code == 200, r.text
        return {i["check_id"] for i in r.json()}

    assert ids("") == {"reflected-xss", "sql-injection"}
    assert ids("?severity=critical") == {"sql-injection"}
    assert ids("?severity=high,critical") == {"reflected-xss", "sql-injection"}
    assert ids("?status=confirmed") == {"reflected-xss"}
    assert ids("?target=other.com") == {"sql-injection"}
    assert ids("?check_id=reflected-xss") == {"reflected-xss"}
    assert ids("?assignee=alice") == {"reflected-xss"}
    assert ids("?workspace_id=w1") == {"sql-injection"}
    assert ids("?overdue=true") == {"reflected-xss"}  # high, 40 days > 30
    assert ids("?q=USERS") == {"sql-injection"}
    assert ids("?q=finding%20reflected") == {"reflected-xss"}


# ---------------------------------------------------------------------- retest
def _retest_state() -> tuple[AppState, str]:
    st = AppState(audit_path=None)
    st.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    st.authorize("app.example.com", authorized_by="tester@corp")
    f = _finding()
    _scan(st, "s1", [f])
    return st, f.fingerprint


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


@respx.mock
def test_retest_records_outcomes_and_flags_regression() -> None:
    st, fp = _retest_state()
    apimain.state = st
    client = TestClient(apimain.app)
    route = respx.route(host="app.example.com")

    route.mock(side_effect=lambda r: httpx.Response(
        200, text=f"<html>{html.escape(_val(r))}</html>", headers={"content-type": "text/html"}))
    fixed = client.post(f"/findings/{fp}/retest").json()
    assert fixed["status"] == "fixed" and fixed["regressed"] is False

    route.mock(side_effect=lambda r: httpx.Response(
        200, text=f"<html>{_val(r)}</html>", headers={"content-type": "text/html"}))
    back = client.post(f"/findings/{fp}/retest").json()
    assert back["still_present"] and back["status"] == "confirmed" and back["regressed"] is True
    t = st.repo.get_triage_map([fp])[fp]
    assert t["status"] == "confirmed" and t["note"] == "regression: reappeared on retest"
    outcomes = [o["outcome"] for o in st.repo.list_retest_outcomes(fp)]
    assert outcomes == ["still_present", "absent"]
    # A second "still present" is not another regression.
    again = client.post(f"/findings/{fp}/retest").json()
    assert again["regressed"] is False


# ----------------------------------------------------------------- finding out
def test_finding_out_carries_transaction_curl_and_references(client: TestClient) -> None:
    tx = HttpTransaction(method="GET", url="https://app.example.com/search?q=%3Cx%3E",
                         status_code=200, response_headers={"content-type": "text/html"},
                         text="<x>", elapsed_ms=12.5, request_headers={"Accept": "*/*"})
    with_tx, blind = _finding(tx=tx), _finding(param="blind")
    _scan(apimain.state, "s1", [with_tx, blind])
    out = {f["param"]: f for f in client.get("/scans/s1/findings").json()}
    t = out["q"]["transaction"]
    assert t["request"]["method"] == "GET" and t["request"]["url"].startswith("https://app")
    assert t["response"]["status"] == 200 and t["response"]["elapsed_ms"] == 12.5
    assert out["q"]["curl"].startswith("curl ")
    assert isinstance(out["q"]["references"], list)
    assert out["blind"]["transaction"] is None and out["blind"]["curl"] is None


# ----------------------------------------------------------------------- audit
def test_audit_limit_and_since(client: TestClient) -> None:
    st = apimain.state
    for i in range(5):
        st.audit.record("test.event", n=i)
    events = client.get("/audit?limit=2").json()
    assert [e["detail"]["n"] for e in events] == [3, 4]
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    assert client.get("/audit", params={"since": future}).json() == []
    assert client.get("/audit?limit=5001").status_code == 422
    assert client.get("/audit?limit=0").status_code == 422


def test_audit_is_admin_only() -> None:
    apimain.state = AppState(audit_path=None, auth_enabled=True)
    _, op, _ = apimain.state.create_token("op", role="operator")
    _, adm, _ = apimain.state.create_token("adm", role="admin")
    client = TestClient(apimain.app)
    assert client.get("/audit", headers={"Authorization": f"Bearer {op}"}).status_code == 403
    assert client.get("/audit", headers={"Authorization": f"Bearer {adm}"}).status_code == 200
