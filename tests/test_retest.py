"""Retest: re-run a finding's check and auto-update status (fixed / confirmed)."""

from __future__ import annotations

import html
from datetime import UTC, datetime

import httpx
import respx

from api.state import AppState
from detection import Finding, Severity
from scanner.scope import ScopeConfig, ScopeRule


def _finding() -> Finding:
    return Finding(
        check_id="reflected-xss",
        title="Reflected XSS",
        severity=Severity.HIGH,
        confidence=0.9,
        cwe="CWE-79",
        target_url="https://app.example.com/search",
        param="q",
        location="query",
        method="GET",
        evidence={},
        remediation="encode",
    )


def _val(request: httpx.Request) -> str:
    items = list(request.url.params.multi_items())
    return items[-1][1] if items else ""


def _state(authorize: bool = True) -> tuple[AppState, str]:
    st = AppState(audit_path=None)
    st.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    if authorize:
        st.authorize("app.example.com", authorized_by="tester@corp")
    st.repo.create_scan(
        {"id": "s1", "seed_url": "https://app.example.com/", "target": "app.example.com",
         "status": "completed", "created_at": datetime.now(UTC), "result": {}}
    )
    f = _finding()
    st.repo.save_findings("s1", [f])
    return st, f.fingerprint


@respx.mock
async def test_retest_confirms_still_vulnerable() -> None:
    st, fp = _state()
    respx.route(host="app.example.com").mock(
        side_effect=lambda r: httpx.Response(
            200, text=f"<html>{_val(r)}</html>", headers={"content-type": "text/html"}
        )
    )
    result = await st.retest_finding(fp)
    assert result["retested"] and result["still_present"] and result["status"] == "confirmed"


@respx.mock
async def test_retest_marks_fixed_when_gone() -> None:
    st, fp = _state()
    respx.route(host="app.example.com").mock(
        side_effect=lambda r: httpx.Response(
            200, text=f"<html>{html.escape(_val(r))}</html>", headers={"content-type": "text/html"}
        )
    )
    result = await st.retest_finding(fp)
    assert result["retested"] and result["still_present"] is False and result["status"] == "fixed"
    # the 'fixed' verdict is persisted
    assert st.repo.get_triage_map([fp])[fp]["status"] == "fixed"


async def test_retest_refused_when_target_not_authorized() -> None:
    st, fp = _state(authorize=False)
    result = await st.retest_finding(fp)
    assert result["retested"] is False and "authorized" in result["reason"]


async def test_retest_unknown_fingerprint_returns_none() -> None:
    st = AppState(audit_path=None)
    assert await st.retest_finding("deadbeefdeadbeef") is None
