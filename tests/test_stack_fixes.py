"""Stack detection and the fix snippets written for it: every snippet rests on
evidence the scan saw, and nothing is offered for a stack it did not see."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

import api.main as apimain
import api.state as apistate
from api.state import AppState
from detection import Finding, Severity
from reports import ScanReport, render_html, to_json
from reports.fixes import fixes_for, stack_from_findings, topic_for
from scanner.scope import ScopeConfig, ScopeRule
from scanner.stack import StackObserver, detect_stack
from scanner.transport import HttpTransaction

HOST = "app.example.com"


def _techs(detected) -> dict[str, list[str]]:  # type: ignore[no-untyped-def]
    return {d.tech: list(d.evidence) for d in detected}


# ------------------------------------------------------------------ detection
def test_headers_cookies_and_markers() -> None:
    obs = StackObserver()
    obs.observe({"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2.1",
                 "Content-Type": "text/html"},
                '<link href="/wp-content/themes/x/style.css">', ["PHPSESSID"])
    techs = _techs(obs.detected())
    assert techs["nginx"] == ["Server: nginx/1.24.0"]
    assert techs["wordpress"] == ["page contains '/wp-content/'"]
    assert "X-Powered-By: PHP/8.2.1" in techs["php"] and "cookie PHPSESSID" in techs["php"]
    assert "implied by WordPress" in techs["php"]


def test_layers_are_ordered_server_first() -> None:
    detected = detect_stack([({"Server": "cloudflare", "CF-Ray": "abc"}, "")],
                            cookie_names=["csrftoken"])
    assert [(d.tech, d.layer) for d in detected] == [
        ("cloudflare", "cdn"), ("django", "platform"), ("python", "platform"),
    ]


@pytest.mark.parametrize(
    ("headers", "body", "cookies", "expect", "absent"),
    [
        ({"Server": "Apache-Coyote/1.1"}, "", [], {"tomcat", "java"}, {"apache"}),
        ({"Link": '<https://x/wp-json/>; rel="https://api.w.org/"'}, "", [], {"wordpress"}, set()),
        ({"X-AspNet-Version": "4.0.30319"}, "", [], {"aspnet"}, set()),
        ({}, '<input name="csrfmiddlewaretoken">', [], {"django"}, set()),
        ({}, "", ["laravel_session"], {"laravel", "php"}, set()),
        ({}, "", ["connect.sid"], {"express", "node"}, set()),
        ({"X-Powered-By": "Next.js"}, "", [], {"nextjs", "node", "react"}, set()),
    ],
)
def test_signals(headers, body, cookies, expect, absent) -> None:  # type: ignore[no-untyped-def]
    found = {d.tech for d in detect_stack([(headers, body)], cookie_names=cookies)}
    assert expect <= found and not (absent & found)


def test_nothing_seen_nothing_claimed() -> None:
    assert detect_stack([({"Content-Type": "text/html"}, "<p>hello</p>")]) == []


# ------------------------------------------------------------------- fixes
def _finding(check: str, *, title: str = "x", evidence: dict | None = None) -> Finding:
    return Finding(check_id=check, title=title, severity=Severity.LOW, confidence=1.0,
                   cwe="CWE-693", target_url=f"https://{HOST}/", evidence=evidence or {})


def _stack(*pairs: tuple[dict, str], cookies: tuple[str, ...] = ()) -> list[dict]:
    return [d.to_dict() for d in detect_stack(list(pairs), cookie_names=cookies)]


NGINX = ({"Server": "nginx/1.24.0"}, "")
WORDPRESS = ({"Content-Type": "text/html"}, '<script src="/wp-includes/js/x.js">')


def test_header_fix_sets_exactly_the_missing_headers() -> None:
    f = _finding("security-headers", evidence={
        "missing": ["Strict-Transport-Security", "Referrer-Policy"]})
    (fix,) = fixes_for(f, _stack(NGINX))
    assert fix.tech == "nginx" and fix.because == "Server: nginx/1.24.0"
    assert fix.code.splitlines() == [
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    ]
    assert "Report-Only" not in fix.note  # no CSP asked for, no CSP caveat


def test_config_topic_gets_platform_and_server_fixes() -> None:
    f = _finding("security-headers", evidence={"missing": ["Content-Security-Policy"]})
    fixes = fixes_for(f, _stack(NGINX, WORDPRESS))
    assert [x.tech for x in fixes] == ["wordpress", "nginx"]
    assert "add_action('send_headers'" in fixes[0].code
    assert "Report-Only" in fixes[0].note


def test_code_topic_uses_the_platform_only() -> None:
    sqli = _finding("sql-injection")
    assert fixes_for(sqli, _stack(NGINX)) == []  # nginx cannot fix a query
    (fix,) = fixes_for(sqli, _stack(NGINX, cookies=("csrftoken",)))
    assert fix.tech == "django" and "cursor.execute" in fix.code


def test_framework_without_its_own_snippet_falls_back_to_its_language() -> None:
    drupal = _stack(({"X-Generator": "Drupal 10 (https://www.drupal.org)"}, ""))
    (fix,) = fixes_for(_finding("sql-injection"), drupal)
    assert fix.tech == "php" and fix.because.startswith("Drupal: X-Generator")


def test_cookie_fix_trims_to_missing_attributes() -> None:
    f = _finding("insecure-cookie", evidence={"missing_attributes": ["Secure"]})
    (fix,) = fixes_for(f, _stack(cookies=("PHPSESSID",)))
    assert "session.cookie_secure = 1" in fix.code
    assert "session.cookie_httponly" not in fix.code


def test_server_config_titles_pick_their_topic() -> None:
    listing = _finding("server-config", title="Directory listing enabled")
    robots = _finding("server-config", title="robots.txt discloses paths")
    assert topic_for(listing) == "dir-listing" and topic_for(robots) is None
    apache = _stack(({"Server": "Apache/2.4.58 (Ubuntu)"}, ""))
    (fix,) = fixes_for(listing, apache)
    assert fix.code == "Options -Indexes"


def test_dom_xss_needs_no_backend() -> None:
    fixes = fixes_for(_finding("dom-xss"), [])
    assert [x.tech for x in fixes] == ["javascript"]
    react = _stack(({}, '<div data-reactroot="">'))
    assert [x.tech for x in fixes_for(_finding("dom-xss"), react)] == ["react", "javascript"]


def test_unknown_stack_or_check_gives_nothing() -> None:
    assert fixes_for(_finding("reflected-xss"), []) == []
    assert fixes_for(_finding("idor-bola"), _stack(NGINX, WORDPRESS)) == []


# ------------------------------------------------ fallback, reports and API
def _tx(headers: dict[str, str], text: str = "") -> HttpTransaction:
    return HttpTransaction(method="GET", url=f"https://{HOST}/", status_code=200,
                           response_headers=headers, text=text, elapsed_ms=1.0)


def test_fallback_reads_stored_responses_but_not_masked_cookies() -> None:
    f = Finding(check_id="security-headers", title="t", severity=Severity.LOW,
                confidence=1.0, cwe="CWE-693", target_url=f"https://{HOST}/",
                transaction=_tx({"server": "nginx", "set-cookie": "PHPSESSID=abc; path=/"}))
    techs = {d["tech"] for d in stack_from_findings([f])}
    assert techs == {"nginx"}


def _report(findings: list[Finding], stack: list[dict] | None) -> ScanReport:
    stats = {"stack": stack} if stack is not None else {}
    return ScanReport(scan_id="s1", target=HOST, seed_url=f"https://{HOST}/",
                      status="completed", started_at=None, finished_at=None,
                      generated_at=datetime.now(UTC), findings=findings, stats=stats)


def test_reports_carry_stack_and_fixes() -> None:
    f = _finding("security-headers", evidence={"missing": ["Referrer-Policy"]})
    report = _report([f], _stack(NGINX))
    doc = to_json(report)
    assert doc["stack"][0]["tech"] == "nginx"
    assert doc["findings"][0]["fixes"][0]["code"].startswith("add_header Referrer-Policy")
    html = render_html(report)
    assert "Fix for this stack" in html and "Technology detected" in html
    assert "detected from Server: nginx/1.24.0" in html


def test_report_without_stack_shows_no_fix_section() -> None:
    html = render_html(_report([_finding("sql-injection")], []))
    assert "Fix for this stack" not in html and "Technology detected" not in html


def test_scan_findings_api_returns_fixes() -> None:
    apimain.state = AppState(audit_path=None)
    st = apimain.state
    f = _finding("security-headers", evidence={"missing": ["Referrer-Policy"]})
    st.repo.create_scan({"id": "s1", "seed_url": f"https://{HOST}/", "target": HOST,
                         "status": "completed", "created_at": datetime.now(UTC),
                         "result": {"stack": _stack(NGINX)}})
    st.repo.save_findings("s1", [f])
    body = TestClient(apimain.app).get("/scans/s1/findings").json()
    assert body[0]["fixes"][0]["tech"] == "nginx"


# ------------------------------------------------------------- end to end
class _FakeEngine:
    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings

    async def run(self, prober, inputs, endpoints, on_progress=None):  # type: ignore[no-untyped-def]
        return list(self.findings)


@respx.mock
async def test_scan_records_the_stack_it_saw(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REVERIFY", "0")
    respx.get(host=HOST, path="/").mock(return_value=httpx.Response(
        200, text='<html><form><input name="csrfmiddlewaretoken" value="x"></form></html>',
        headers={"content-type": "text/html", "server": "nginx/1.24.0",
                 "set-cookie": "csrftoken=abc; Path=/"}))
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: _FakeEngine([]))
    st = AppState(audit_path=None)
    st.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host=HOST, schemes=frozenset({"https"})),))
    )
    st.authorize(HOST, authorized_by="tester@corp")
    record = st.create_scan(f"https://{HOST}/", max_pages=1)
    await st.run_scan(record)
    assert record.status == "completed", record.error
    stack = {d["tech"]: d["evidence"] for d in record.result["stack"]}
    assert stack["nginx"] == ["Server: nginx/1.24.0"]
    assert "cookie csrftoken" in stack["django"]
    assert any("csrfmiddlewaretoken" in e for e in stack["django"])
