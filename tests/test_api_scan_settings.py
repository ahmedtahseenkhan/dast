"""Per-scan settings wired through the API and the runner: the HTTP engine's rate
limit and TLS-verify hosts, rate-limit reporting, re-verification, path exclusions,
FindingOut's triage fields, and the verification-refusal wording."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import UTC, datetime

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
import api.state as apistate
from api.state import AppState, ScanRecord
from detection import Finding, Severity
from scanner.crawler import CrawlResult
from scanner.http_engine import DynamicTokenConfig, FormLoginConfig, GuardedHttpEngine, OAuth2Config
from scanner.scope import ScopeConfig, ScopeRule

HTML = {"content-type": "text/html"}


def _high(url: str = "https://app.example.com/search") -> Finding:
    return Finding(check_id="reflected-xss", title="XSS", severity=Severity.HIGH,
                   confidence=0.9, cwe="CWE-79", target_url=url, param="q",
                   location="query", method="GET", evidence={}, remediation="fix")


class _FakeEngine:
    """Stands in for the detection engine: returns fixed findings, sends nothing."""

    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings

    async def run(self, prober, inputs, endpoints, on_progress=None):  # type: ignore[no-untyped-def]
        return list(self.findings)


def _state() -> AppState:
    state = AppState(audit_path=None)
    state.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="app.example.com", schemes=frozenset({"https"})),))
    )
    state.authorize("app.example.com", authorized_by="tester@corp")
    return state


def _site() -> None:
    respx.get(host="app.example.com", path="/").mock(return_value=httpx.Response(
        200, text='<html><a href="/search?q=1">s</a><a href="/admin/panel">a</a></html>',
        headers=HTML))
    respx.get(host="app.example.com", path="/search").mock(
        return_value=httpx.Response(200, text="<html>ok</html>", headers=HTML))


@pytest.fixture
def client() -> TestClient:
    apimain.state = AppState(audit_path=None)
    apimain.state.launch = lambda record: None  # type: ignore[method-assign]
    return TestClient(apimain.app)


def _quick(**over) -> dict:  # type: ignore[no-untyped-def]
    body = {"target_url": "https://app.example.com/", "authorized_by": "t", "confirm": True}
    body.update(over)
    return body


# ------------------------------------------------------------ rate limit (422)
@pytest.mark.parametrize("rps", [0, -1, 100.5, 1000])
def test_out_of_range_rate_limit_is_422_at_creation(client: TestClient, rps: float) -> None:
    assert client.post("/quickscan", json=_quick(rate_limit_rps=rps)).status_code == 422
    client.post("/quickscan", json=_quick())  # scopes + authorizes the host
    r = client.post("/scans", json={"seed_url": "https://app.example.com/", "rate_limit_rps": rps})
    assert r.status_code == 422
    assert client.post("/campaigns", json={
        "name": "c", "targets": ["https://app.example.com/"], "authorized_by": "t",
        "confirm": True, "rate_limit_rps": rps,
    }).status_code == 422


def test_in_range_rate_limit_is_accepted(client: TestClient) -> None:
    r = client.post("/quickscan", json=_quick(rate_limit_rps=100))
    assert r.status_code == 201 and r.json()["rate_limit_rps"] == 100


# ----------------------------------------------------------- engine settings
def _login(url: str, **kw) -> FormLoginConfig:  # type: ignore[no-untyped-def]
    return FormLoginConfig(login_url=url, username_field="u", password_field="p",
                           username="a", password="b", **kw)


def test_verify_hosts_are_the_identity_hosts_not_the_target() -> None:
    record = ScanRecord(
        id="x", seed_url="https://app.example.com/", target="app.example.com",
        login=_login("https://app.example.com/login", verify_url="https://sso.example.com/me"),
        secondary_login=_login("https://login2.example.com/in"),
        oauth=OAuth2Config(token_url="https://idp.example.com/token", client_id="c",
                           client_secret="s"),
    )
    assert AppState._verify_hosts(record) == [
        "idp.example.com", "login2.example.com", "sso.example.com",
    ]
    assert AppState._verify_hosts(ScanRecord(id="y", seed_url="https://a/", target="a")) == []


@respx.mock
async def test_scan_engine_gets_rate_limit_and_reports_backoff(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _site()
    monkeypatch.setenv("DAST_REVERIFY", "0")
    calls: list[dict] = []
    original = GuardedHttpEngine.from_settings

    def spy(scope, **kwargs):  # type: ignore[no-untyped-def]
        calls.append(kwargs)
        engine = original(scope, **kwargs)
        # As if the target had answered 429/503 three times.
        engine.backoff_events["app.example.com"] = 3
        engine.rate_limited_hosts.add("app.example.com")
        return engine

    monkeypatch.setattr(GuardedHttpEngine, "from_settings", staticmethod(spy))
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([]))
    state = _state()
    record = state.create_scan("https://app.example.com/", max_pages=3, rate_limit_rps=5.0)
    await state.run_scan(record)

    assert record.status == "completed", record.error
    assert calls and calls[0]["rate_limit_rps"] == 5.0 and calls[0]["verify_hosts"] == []
    assert record.result["backoff_events"] == {"app.example.com": 3}
    assert record.result["rate_limited_hosts"] == ["app.example.com"]
    # The 429s fell on the crawl (the fake detection engine sent nothing), so no check
    # lost a probe and the warning must not claim one did.
    assert any(
        w.startswith("The target rate-limited the scanner 3 times (429/503).")
        and "checks' own probes were not refused" in w
        for w in record.result["coverage_warnings"]
    ), record.result["coverage_warnings"]


# ------------------------------------------------------------ re-verification
@respx.mock
async def test_reverify_runs_and_counts(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _site()
    seen: list[int] = []

    async def fake_reverify(findings, prober, *, max_replays=50):  # type: ignore[no-untyped-def]
        seen.append(len(findings))
        return [replace(f, verified=True, evidence={**f.evidence, "reverified": True})
                for f in findings]

    monkeypatch.setattr(apistate, "reverify", fake_reverify)
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([_high()]))
    state = _state()
    record = state.create_scan("https://app.example.com/", max_pages=2)
    await state.run_scan(record)
    assert seen == [1]
    assert record.result["reverified"] == {"attempted": 1, "confirmed": 1}
    assert any(f.check_id == "reflected-xss" and f.verified for f in record.findings)


@respx.mock
async def test_reverify_disabled_by_env_and_failure_never_fails_scan(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _site()
    calls: list[int] = []

    async def boom(findings, prober, *, max_replays=50):  # type: ignore[no-untyped-def]
        calls.append(1)
        raise RuntimeError("replay exploded")

    monkeypatch.setattr(apistate, "reverify", boom)
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([_high()]))
    monkeypatch.setenv("DAST_REVERIFY", "0")
    state = _state()
    record = state.create_scan("https://app.example.com/", max_pages=2)
    await state.run_scan(record)
    assert calls == [] and record.result["reverified"] == {"attempted": 0, "confirmed": 0}

    monkeypatch.delenv("DAST_REVERIFY")
    record = state.create_scan("https://app.example.com/", max_pages=2)
    await state.run_scan(record)
    assert calls == [1]
    assert record.status == "completed"
    assert record.result["reverified"] == {"attempted": 0, "confirmed": 0}
    assert any(f.check_id == "reflected-xss" for f in record.findings)
    assert state.audit.find("scan.reverify_failed")


@respx.mock
async def test_passive_scan_is_not_reverified(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _site()
    calls: list[int] = []

    async def spy(findings, prober, *, max_replays=50):  # type: ignore[no-untyped-def]
        calls.append(1)
        return findings

    monkeypatch.setattr(apistate, "reverify", spy)
    state = _state()
    record = state.create_scan("https://app.example.com/", max_pages=2, active=False)
    await state.run_scan(record)
    assert calls == []


# ----------------------------------------------------------------- exclusions
def test_excluded_path_is_never_fetched_and_rerun_reapplies(client: TestClient) -> None:
    created: list[ScanRecord] = []
    apimain.state.launch = created.append  # type: ignore[method-assign]
    r = client.post("/quickscan", json=_quick(
        exclude_paths=["^/admin"], max_pages=10, profile="light",
    ))
    assert r.status_code == 201, r.text
    assert r.json()["exclude_paths"] == ["^/admin"]
    rule = next(x for x in apimain.state.scope.config.rules if x.host == "app.example.com")
    assert rule.exclude_paths == ("^/admin",)

    with respx.mock:
        _site()
        admin = respx.get(host="app.example.com", path__startswith="/admin").mock(
            return_value=httpx.Response(200, text="secret", headers=HTML))
        asyncio.run(apimain.state.run_scan(created[0]))
    assert created[0].status == "completed", created[0].error
    assert admin.call_count == 0

    # A re-run carries the exclusions (persisted on the scan row).
    rerun = client.post(f"/scans/{created[0].id}/rerun")
    assert rerun.status_code == 201 and rerun.json()["exclude_paths"] == ["^/admin"]
    assert apimain.state.repo.get_scan(rerun.json()["id"])["exclude_paths"] == ["^/admin"]


def test_exclusions_on_scan_start_and_validation(client: TestClient) -> None:
    client.post("/quickscan", json=_quick())
    r = client.post("/scans", json={"seed_url": "https://app.example.com/",
                                    "exclude_paths": ["/logout$"]})
    assert r.status_code == 201 and r.json()["exclude_paths"] == ["/logout$"]
    rule = next(x for x in apimain.state.scope.config.rules if x.host == "app.example.com")
    assert "/logout$" in rule.exclude_paths
    bad = client.post("/scans", json={"seed_url": "https://app.example.com/",
                                      "exclude_paths": ["[unclosed"]})
    assert bad.status_code == 422
    too_many = client.post("/quickscan", json=_quick(exclude_paths=[f"/p{i}" for i in range(51)]))
    assert too_many.status_code == 422


# ----------------------------------------------------- FindingOut triage fields
def test_scan_findings_carry_triage_note_assignee_due(client: TestClient) -> None:
    st = apimain.state
    f = _high()
    st.repo.create_scan({"id": "s1", "seed_url": "https://app.example.com/",
                         "target": "app.example.com", "status": "completed",
                         "created_at": datetime.now(UTC)})
    st.repo.save_findings("s1", [f])
    due = datetime(2030, 1, 1, tzinfo=UTC)
    st.set_triage(f.fingerprint, "confirmed", note="repro'd", updated_by="me",
                  assignee="dev@corp", due_at=due)
    out = client.get("/scans/s1/findings").json()[0]
    assert out["status"] == "confirmed" and out["note"] == "repro'd"
    assert out["assignee"] == "dev@corp" and out["due_at"].startswith("2030-01-01")
    st.repo.create_scan({"id": "s2", "seed_url": "https://app.example.com/",
                         "target": "app.example.com", "status": "completed",
                         "created_at": datetime.now(UTC)})
    other = _high("https://app.example.com/other")
    st.repo.save_findings("s2", [other])
    fresh = client.get("/scans/s2/findings").json()[0]
    assert fresh["status"] == "new" and fresh["note"] == "" and fresh["assignee"] is None


# ------------------------------------------------------ verification wording
def test_unverified_target_refusal_wording(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REQUIRE_TARGET_VERIFICATION", "1")
    r = client.post("/quickscan", json=_quick())
    assert r.status_code == 422
    # The dashboard recognises this refusal by the phrase "has not been verified" in
    # the detail. Changing the wording breaks its "verify this target" prompt.
    assert "has not been verified" in r.json()["detail"]


# ------------------------------------------------ the browser gets the engine's token
@respx.mock
async def test_browser_crawl_carries_the_token_the_login_step_minted(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """A dynamic token lived only on the HTTP engine. The browser crawl was handed the
    record's fixed headers — none, for this mode — and crawled the SPA logged out,
    so a token-authenticated single-page app yielded one page."""
    seen: dict = {}

    class FakeDynamicCrawler:
        def __init__(self, scope, config, **kwargs):  # type: ignore[no-untyped-def]
            seen.update(kwargs)

        async def crawl(self, seed_url, **_):  # type: ignore[no-untyped-def]
            return CrawlResult(seed_url=seed_url, pages_crawled=1, urls_visited=[seed_url])

    monkeypatch.setattr(apistate, "DynamicCrawler", FakeDynamicCrawler)
    respx.post(host="app.example.com", path="/auth/login").mock(
        return_value=httpx.Response(200, json={"access_token": "T0K"}))
    _site()
    state = _state()
    record = state.create_scan(
        "https://app.example.com/", max_pages=2, active=False, dynamic=True,
        dynamic_token=DynamicTokenConfig(
            token_url="https://app.example.com/auth/login", method="POST",
            body="username=scanner&password=pw", extract_kind="json",
            extract_expr="access_token", apply_location="header",
            apply_name="Authorization", apply_prefix="Bearer ",
        ),
    )
    await state.run_scan(record)
    assert record.status == "completed", record.error
    assert seen["headers"]["Authorization"] == "Bearer T0K"
    assert "T0K" in seen["local_storage"].values()
