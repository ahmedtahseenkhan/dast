"""Suppression rules: one false-positive verdict generalised to findings of the same
shape — matched deterministically, applied to new findings, never over a person's
own decision."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
import api.state as apistate
from api.state import AppState
from detection import Finding, Severity
from reports.suppression import ANY_PATH, describe, matches, path_pattern, shape_for
from scanner.scope import ScopeConfig, ScopeRule

HOST = "app.example.com"
HOOK = "https://hooks.example.com/novascan"


def _f(
    path: str = "/article/1",
    check: str = "reflected-xss",
    param: str | None = "q",
    host: str = HOST,
    severity: Severity = Severity.HIGH,
) -> Finding:
    return Finding(
        check_id=check, title=f"{check} finding", severity=severity, confidence=0.9,
        cwe="CWE-79", target_url=f"https://{host}{path}", param=param, location="query",
        method="GET", evidence={}, remediation="encode output",
    )


# ------------------------------------------------------------------ pure matching
@pytest.mark.parametrize(
    ("url", "pattern"),
    [
        ("https://x.com/article/123?q=1", "/article/{id}"),
        ("https://x.com/a/3f2a9c1e-1111-2222-3333-444455556666/edit", "/a/{uuid}/edit"),
        ("https://humnews.pk/2026/10/some-article-title/", "/{id}/{id}/{slug}/"),
        ("https://x.com/about-us", "/about-us"),  # two words: a route, not a slug
        ("https://x.com", "/"),
    ],
)
def test_path_pattern(url: str, pattern: str) -> None:
    assert path_pattern(url) == pattern


def test_similar_scope_matches_same_shape_only() -> None:
    rule = shape_for("reflected-xss", f"https://{HOST}/article/1", "q", "query")
    assert matches(rule, _f("/article/2"))
    assert matches(rule, _f("/article/999?x=1"))
    assert not matches(rule, _f("/profile/2"))  # different route
    assert not matches(rule, _f("/article/2", check="sqli"))  # different check
    assert not matches(rule, _f("/article/2", param="page"))  # different parameter
    assert not matches(rule, _f("/article/2", host="other.example.com"))


def test_check_on_host_scope_covers_any_path_and_param() -> None:
    rule = shape_for(
        "missing-csp", f"https://{HOST}/article/1", "q", "query", scope="check_on_host"
    )
    assert rule.path_pattern == ANY_PATH and rule.param is None
    assert matches(rule, _f("/anything/at/all", check="missing-csp", param=None))
    assert not matches(rule, _f("/x", check="missing-csp", host="other.example.com"))
    assert not matches(rule, _f("/x", check="reflected-xss"))


def test_unknown_scope_rejected() -> None:
    with pytest.raises(ValueError):
        shape_for("c", f"https://{HOST}/", None, None, scope="everything")


def test_describe_is_readable() -> None:
    rule = shape_for("reflected-xss", f"https://{HOST}/article/1", "q", "query")
    assert describe(rule) == f"reflected-xss on {HOST}/article/{{id}}, parameter 'q'"


# ------------------------------------------------------------------- API + state
def _client(scans: dict[str, list[Finding]], workspace: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    apimain.state = AppState(audit_path=None)
    st = apimain.state
    for i, (sid, findings) in enumerate(scans.items()):
        st.repo.create_scan({
            "id": sid, "seed_url": f"https://{HOST}/", "target": HOST, "status": "completed",
            "created_at": datetime(2026, 10, 1 + i, tzinfo=UTC), "result": {},
            "workspace_id": (workspace or {}).get(sid),
        })
        st.repo.save_findings(sid, findings)
    return TestClient(apimain.app), st


def _status(st: AppState, f: Finding) -> dict:
    return st.repo.get_triage_map([f.fingerprint]).get(f.fingerprint, {})


def test_dry_run_reports_matches_and_changes_nothing() -> None:
    a1, a2, other = _f("/article/1"), _f("/article/2"), _f("/about")
    client, st = _client({"s1": [a1, a2, other]})
    r = client.post("/suppression-rules", json={
        "fingerprint": a1.fingerprint, "status": "false_positive",
        "note": "template auto-escapes", "dry_run": True,
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["dry_run"] is True and body["applied"] == [a2.fingerprint]
    assert body["rule"]["path_pattern"] == "/article/{id}"
    assert client.get("/suppression-rules").json() == []
    assert _status(st, a1)["status"] == "new" and _status(st, a2)["status"] == "new"


def test_rule_triages_source_and_existing_matches() -> None:
    a1, a2, a3, other = _f("/article/1"), _f("/article/2"), _f("/article/3"), _f("/about")
    client, st = _client({"s1": [a1, a2, other], "s2": [a3]})
    r = client.post("/suppression-rules", json={
        "fingerprint": a1.fingerprint, "status": "false_positive",
        "note": "template auto-escapes",
    })
    assert r.status_code == 200, r.text
    rule = r.json()["rule"]
    assert sorted(r.json()["applied"]) == sorted([a2.fingerprint, a3.fingerprint])

    src = _status(st, a1)
    assert src["status"] == "false_positive" and not src["updated_by"].startswith("rule:")
    for f in (a2, a3):
        t = _status(st, f)
        assert t["status"] == "false_positive"
        assert t["updated_by"] == f"rule:{rule['id']}"
        assert rule["id"][:8] in t["note"] and "template auto-escapes" in t["note"]
    assert _status(st, other)["status"] == "new"
    listed = client.get("/suppression-rules").json()
    assert len(listed) == 1 and listed[0]["hits"] == 2
    assert listed[0]["description"].startswith("reflected-xss on app.example.com/article/{id}")


def test_rule_never_overrides_a_persons_decision() -> None:
    a1, confirmed, reopened = _f("/article/1"), _f("/article/2"), _f("/article/3")
    client, st = _client({"s1": [a1, confirmed, reopened]})
    st.set_triage(confirmed.fingerprint, "confirmed", "real on this page", "alice")
    st.set_triage(reopened.fingerprint, "new", "reopened to look again", "bob")
    r = client.post("/suppression-rules", json={
        "fingerprint": a1.fingerprint, "status": "false_positive", "note": "escaped",
    })
    assert r.json()["applied"] == []
    assert _status(st, confirmed)["status"] == "confirmed"
    assert _status(st, reopened)["status"] == "new"


def test_rule_requires_note_and_known_fingerprint() -> None:
    a1 = _f("/article/1")
    client, _ = _client({"s1": [a1]})
    assert client.post("/suppression-rules", json={
        "fingerprint": a1.fingerprint, "status": "false_positive", "note": "",
    }).status_code == 422
    assert client.post("/suppression-rules", json={
        "fingerprint": "0" * 16, "status": "false_positive", "note": "x",
    }).status_code == 404
    # A rule can only generalise a "this is not work" verdict.
    assert client.post("/suppression-rules", json={
        "fingerprint": a1.fingerprint, "status": "fixed", "note": "x",
    }).status_code == 422


def test_rules_stay_inside_their_workspace() -> None:
    a1, a2 = _f("/article/1"), _f("/article/2")
    client, st = _client({"s1": [a1], "s2": [a2]}, workspace={"s2": "ws-other"})
    r = client.post("/suppression-rules", json={
        "fingerprint": a1.fingerprint, "status": "false_positive", "note": "escaped",
    })
    assert r.json()["rule"]["workspace_id"] is None
    assert r.json()["applied"] == []  # a2 lives in another workspace
    assert _status(st, a2)["status"] == "new"


def test_delete_stops_future_matches_but_keeps_verdicts() -> None:
    a1, a2 = _f("/article/1"), _f("/article/2")
    client, st = _client({"s1": [a1, a2]})
    rule_id = client.post("/suppression-rules", json={
        "fingerprint": a1.fingerprint, "status": "false_positive", "note": "escaped",
    }).json()["rule"]["id"]
    assert client.delete(f"/suppression-rules/{rule_id}").status_code == 204
    assert client.delete(f"/suppression-rules/{rule_id}").status_code == 404
    assert _status(st, a2)["status"] == "false_positive"  # history is not rewritten

    a3 = _f("/article/3")
    st.repo.create_scan({"id": "s3", "seed_url": f"https://{HOST}/", "target": HOST,
                         "status": "completed", "created_at": datetime.now(UTC), "result": {}})
    st.repo.save_findings("s3", [a3])
    record = st.load_scan("s3")
    assert record is not None
    record.findings = [a3]
    assert st.apply_suppression_rules(record) == {}
    assert _status(st, a3)["status"] == "new"


# ------------------------------------------------------- end to end through a scan
class _FakeEngine:
    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings

    async def run(self, prober, inputs, endpoints, on_progress=None):  # type: ignore[no-untyped-def]
        return list(self.findings)


@pytest.fixture
def _quiet(monkeypatch):  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REVERIFY", "0")
    for name in ("DAST_NOTIFY_WEBHOOK", "DAST_NOTIFY_SLACK", "DAST_NOTIFY_TEAMS"):
        monkeypatch.delenv(name, raising=False)


@respx.mock
async def test_new_matching_finding_is_triaged_and_does_not_alert(monkeypatch, _quiet) -> None:  # type: ignore[no-untyped-def]
    respx.get(host=HOST, path="/").mock(
        return_value=httpx.Response(200, text="<html>hi</html>",
                                    headers={"content-type": "text/html"}))
    hook = respx.post(HOOK).mock(return_value=httpx.Response(204))
    st = AppState(audit_path=None)
    st.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host=HOST, schemes=frozenset({"https"})),))
    )
    st.authorize(HOST, authorized_by="tester@corp")
    st.repo.create_integration("hook", "webhook", "hook", {"url": HOOK},
                               rules={"events": ["finding.new_high"]})

    a1, a2 = _f("/article/1"), _f("/article/2")
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([a1]))
    first = st.create_scan(f"https://{HOST}/", max_pages=1)
    await st.run_scan(first)
    assert first.status == "completed", first.error
    alerts_before = len(hook.calls)
    assert alerts_before == 1  # a1 was new and high

    out = st.create_suppression_rule(
        a1.fingerprint, scans=st.repo.list_scans(), scope="similar",
        status="false_positive", note="template auto-escapes", actor="alice",
    )
    assert out is not None

    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([a2]))
    second = st.create_scan(f"https://{HOST}/", max_pages=1)
    await st.run_scan(second)
    assert second.status == "completed", second.error
    assert second.auto_suppressed == {a2.fingerprint: out[0]["id"]}
    assert second.result["auto_suppressed"] == 1
    assert _status(st, a2)["status"] == "false_positive"
    new_alerts = [
        json.loads(c.request.content) for c in hook.calls[alerts_before:]
        if c.request.headers.get("X-NovaScan-Event") == "finding.new_high"
    ]
    assert new_alerts == []  # a known non-issue on a new page stays quiet
    assert st.repo.get_suppression_rule(out[0]["id"])["hits"] == 1
