"""A scan calls an earlier finding fixed only where it tested the same thing, and says
what it could not assess (scan-reproducibility V6, V17, V18, V19).

A completed 2-page scan diffed against a 26-page baseline put the baseline's missing
findings under "fixed"; a scan without destructive checks "fixed" a lockout finding;
a post-scan step that hit a DNS hiccup reported nothing, and the report read as if
SPF/DMARC had been checked; a crawl that ran out of page budget or failed to load
pages said nothing about it.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx

import api.state as apistate
from api.state import AppState, ScanRecord
from detection import Finding, Severity
from scanner.crawler import CrawlConfig, Crawler
from scanner.http_engine import GuardedHttpEngine
from scanner.inputs import InjectableInput, InputLocation
from scanner.scope import ScopeError, ScopeManager

HOST = "https://app.example.com"
T0 = datetime(2026, 11, 1, 9, tzinfo=UTC)


def _f(check: str, path: str = "/", param: str = "", location: str = "") -> Finding:
    return Finding(check_id=check, title=check, severity=Severity.HIGH, confidence=0.9,
                   cwe="CWE-89", target_url=f"{HOST}{path}", param=param,
                   location=location, verified=True)


def _inp(path: str, name: str) -> InjectableInput:
    return InjectableInput(url=f"{HOST}{path}", method="GET", location=InputLocation.QUERY,
                           name=name, example_value="1")


def _scan(st: AppState, sid: str, at: datetime, result: dict, findings: list[Finding],
          inputs: list[InjectableInput] | None = None, **cols) -> None:  # type: ignore[no-untyped-def]
    st.repo.create_scan({"id": sid, "seed_url": f"{HOST}/", "target": "app.example.com",
                         "status": "completed", "created_at": at, "started_at": at,
                         "finished_at": at, **cols})
    st.repo.update_scan(sid, result=result)
    st.repo.save_findings(sid, findings)
    st.repo.save_inputs(sid, inputs or [])


BASE_RESULT = {"pages_crawled": 3, "injectable_inputs": 2, "authenticated": True,
               "endpoints_tested": [f"{HOST}/", f"{HOST}/a", f"{HOST}/b"]}


def _diff(st: AppState, current_result: dict, *, baseline_cols: dict | None = None,
          current_cols: dict | None = None, baseline: list[Finding],
          baseline_inputs: list[InjectableInput] | None = None,
          current_inputs: list[InjectableInput] | None = None):  # type: ignore[no-untyped-def]
    _scan(st, "base", T0, BASE_RESULT, baseline, baseline_inputs, **(baseline_cols or {}))
    _scan(st, "cur", T0 + timedelta(days=1), current_result, [], current_inputs,
          **(current_cols or {}))
    diff = st.compute_scan_diff("cur")
    assert diff is not None and diff.baseline_scan_id == "base"
    return diff


def _ids(findings: list[Finding]) -> set[tuple[str, str]]:
    return {(f.check_id, f.target_url.removeprefix(HOST)) for f in findings}


# ------------------------------------------------------------------------- diff
def test_a_page_the_scan_never_reached_is_not_fixed() -> None:
    st = AppState(audit_path=None)
    diff = _diff(st, {**BASE_RESULT, "endpoints_tested": [f"{HOST}/", f"{HOST}/b"]},
                 baseline=[_f("stored-xss", "/a"), _f("stored-xss", "/b")])
    assert _ids(diff.fixed) == {("stored-xss", "/b")}
    assert _ids(diff.not_retested) == {("stored-xss", "/a")}


def test_an_input_the_scan_did_not_test_is_not_fixed() -> None:
    st = AppState(audit_path=None)
    diff = _diff(st, BASE_RESULT, baseline=[_f("sql-injection", "/a", "id", "query")],
                 baseline_inputs=[_inp("/a", "id"), _inp("/a", "q")],
                 current_inputs=[_inp("/a", "q")])
    assert diff.fixed == [] and _ids(diff.not_retested) == {("sql-injection", "/a")}


def test_a_narrower_configuration_fixes_nothing() -> None:
    st = AppState(audit_path=None)
    diff = _diff(st, BASE_RESULT, baseline=[_f("weak-lockout")],
                 baseline_cols={"allow_destructive": True},
                 current_cols={"allow_destructive": False})
    assert diff.fixed == [] and _ids(diff.not_retested) == {("weak-lockout", "/")}
    assert any("destructive" in r for r in diff.not_comparable)


def test_a_scan_that_was_not_signed_in_fixes_nothing() -> None:
    st = AppState(audit_path=None)
    diff = _diff(st, {**BASE_RESULT, "authenticated": False},
                 baseline=[_f("idor-bola", "/a", "id", "query")])
    assert diff.fixed == [] and diff.not_comparable == ["it was not signed in, the "
                                                        "baseline scan was"]


def test_a_post_scan_step_that_failed_fixes_nothing() -> None:
    st = AppState(audit_path=None)
    diff = _diff(st, {**BASE_RESULT, "post_pass_errors": ["TLS configuration: TimeoutError"]},
                 baseline=[_f("tls-configuration"), _f("security-headers")])
    assert _ids(diff.not_retested) == {("tls-configuration", "/")}
    assert _ids(diff.fixed) == {("security-headers", "/")}


def test_an_older_scan_whose_coverage_collapsed_is_not_comparable() -> None:
    """Recorded before endpoints were kept: the page count is all there is."""
    st = AppState(audit_path=None)
    _scan(st, "base", T0, {"pages_crawled": 26, "injectable_inputs": 153},
          [_f("stored-xss", "/a")])
    _scan(st, "cur", T0 + timedelta(days=1), {"pages_crawled": 2, "injectable_inputs": 8}, [])
    diff = st.compute_scan_diff("cur")
    assert diff is not None and diff.fixed == [] and len(diff.not_retested) == 1
    assert "it reached 2 of the baseline scan's 26 pages" in diff.coverage_collapsed


def test_a_like_for_like_rescan_still_reports_fixes() -> None:
    st = AppState(audit_path=None)
    diff = _diff(st, BASE_RESULT, baseline=[_f("sql-injection", "/a", "id", "query")],
                 baseline_inputs=[_inp("/a", "id")], current_inputs=[_inp("/a", "id")])
    assert _ids(diff.fixed) == {("sql-injection", "/a")} and diff.not_retested == []
    assert diff.not_comparable == [] and diff.coverage_collapsed == []


def test_the_scan_warns_when_it_tested_less_than_the_last_one() -> None:
    st = AppState(audit_path=None)
    _scan(st, "base", T0, {**BASE_RESULT, "pages_crawled": 26}, [])
    record = ScanRecord(id="new", seed_url=f"{HOST}/", target="app.example.com",
                        created_at=T0 + timedelta(days=1),
                        result={"pages_crawled": 2, "authenticated": True})
    warning = st._coverage_regression(record)
    assert warning is not None and "(base)" in warning
    assert "reached 2 of the baseline scan's 26 pages" in warning


# ------------------------------------------------------------- post-scan steps
async def test_a_failed_post_scan_step_is_not_assessed_not_silent() -> None:
    st = AppState(audit_path=None)
    record = ScanRecord(id="p1", seed_url=f"{HOST}/", target="app.example.com")

    async def dns_down() -> list[Finding]:
        raise OSError("resolver unreachable")

    budget = apistate._PostPassBudget
    out = await st._post_pass(record, budget(60), "email SPF/DMARC", dns_down, [])
    assert out == [] and record.post_pass_errors == ["email SPF/DMARC: OSError"]
    await st._post_pass(record, budget(0), "TLS configuration", dns_down, [])
    assert record.post_pass_errors[-1] == "TLS configuration: not run, the post-scan time ran out"
    warning = next(w for w in st.coverage_warnings(record) if w.startswith("Not assessed"))
    assert "email SPF/DMARC: OSError" in warning and "'not tested', not 'secure'" in warning


async def test_a_post_scan_step_that_hangs_is_bounded() -> None:
    import asyncio

    st = AppState(audit_path=None)
    record = ScanRecord(id="p2", seed_url=f"{HOST}/", target="app.example.com")

    async def hangs() -> list[Finding]:
        await asyncio.sleep(30)
        return []

    budget = apistate._PostPassBudget(0)
    budget._until += 0.1  # a tenth of a second left
    assert await st._post_pass(record, budget, "WebSocket security", hangs, []) == []
    assert record.post_pass_errors == ["WebSocket security: timed out"]


async def test_a_scope_violation_in_a_post_scan_step_is_never_swallowed() -> None:
    st = AppState(audit_path=None)
    record = ScanRecord(id="p3", seed_url=f"{HOST}/", target="app.example.com")

    async def out_of_scope() -> list[Finding]:
        raise ScopeError("https://elsewhere.example/", "not in scope")

    with pytest.raises(ScopeError):
        await st._post_pass(record, apistate._PostPassBudget(60), "cloud storage", out_of_scope, [])


# ------------------------------------------------------------------------ crawl
@respx.mock
async def test_the_crawl_counts_pages_it_failed_and_pages_the_budget_left(
    manager: ScopeManager,
) -> None:
    manager.authorize("app.example.com", authorized_by="tester@corp")
    links = "".join(f'<a href="/p{i}">p{i}</a>' for i in range(6))
    respx.get(host="app.example.com", path="/").mock(return_value=httpx.Response(
        200, text=f"<html><body><a href='/dead'>x</a>{links}</body></html>",
        headers={"content-type": "text/html"}))
    respx.get(host="app.example.com", path="/dead").mock(
        side_effect=httpx.ConnectError("reset"))
    respx.get(host="app.example.com").mock(return_value=httpx.Response(
        200, text="<html><body>leaf</body></html>", headers={"content-type": "text/html"}))
    async with GuardedHttpEngine(manager) as engine:
        result = await Crawler(engine, CrawlConfig(max_depth=2, max_pages=3)).crawl(
            f"{HOST}/")
    assert result.pages_crawled == 3
    assert result.pages_failed == 1
    assert result.pages_left_unvisited == 6 - 2  # p0, p1 fetched; p2..p5 left


def test_crawl_shortfalls_are_coverage_warnings() -> None:
    st = AppState(audit_path=None)
    record = ScanRecord(id="c1", seed_url=f"{HOST}/", target="app.example.com",
                        max_pages=50)
    record.pages_failed, record.pages_left_unvisited = 3, 17
    warnings = st.coverage_warnings(record)
    assert any(w.startswith("3 page(s) failed to load") for w in warnings)
    assert any("page limit (50) with 17 in-scope page(s) still queued" in w for w in warnings)
