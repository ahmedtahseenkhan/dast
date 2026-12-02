"""The executive brief: a management summary written from templates over the scan's
own data — every claim traceable, nothing claimed that the scan did not record."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from reports import ScanDiff, ScanReport, to_json
from reports.executive import build_brief, category_for, render_executive_html

HOST = "shop.example.com"
T0 = datetime(2026, 10, 1, 9, 0, tzinfo=UTC)
NOW = datetime(2026, 10, 20, 9, 0, tzinfo=UTC)


def _f(check: str, sev: Severity = Severity.HIGH, path: str = "/", *, param: str | None = None,
       verified: bool = True, title: str | None = None, owasp: str = "",
       rem: str = "Fix it. Then test it.") -> Finding:
    return Finding(check_id=check, title=title or check, severity=sev, confidence=0.9,
                   cwe="CWE-0", target_url=f"https://{HOST}{path}", param=param,
                   location="query", verified=verified, remediation=rem, owasp=owasp)


def _report(findings: list[Finding], *, stats: dict | None = None, triage: dict | None = None,
            diff: ScanDiff | None = None, **kw) -> ScanReport:  # type: ignore[no-untyped-def]
    return ScanReport(scan_id="s1", target=HOST, seed_url=f"https://{HOST}/",
                      status="completed", started_at=T0, finished_at=T0, generated_at=NOW,
                      findings=findings, stats=stats or {}, triage=triage or {}, diff=diff,
                      **kw)


def test_categories() -> None:
    assert category_for("sql-injection").key == "injection"
    assert category_for("command-injection").key == "code-exec"
    assert category_for("email-dmarc-missing").key == "email"
    assert category_for("something-new").key == "other"


def test_clean_scan() -> None:
    b = build_brief(_report([], stats={"pages_crawled": 12, "injectable_inputs": 30}))
    assert b.posture == "clean" and b.actions == [] and b.categories == []
    assert b.headline.startswith(f"No exploitable weaknesses were confirmed on {HOST}")
    assert b.overview == ["The scan tested 12 pages and 30 inputs on 01 October 2026 and "
                          "found no open issues."]


def test_serious_headline_and_logged_out_claim() -> None:
    findings = [_f("sql-injection", path="/search", param="q"),
                _f("security-headers", Severity.LOW)]
    b = build_brief(_report(findings, stats={"authenticated": None}))
    assert b.posture == "high" and b.posture_label == "High risk"
    assert b.headline == (
        f"{HOST} has 1 serious weakness that should be fixed now, led by database and query "
        "injection (GET /search · q). An attacker would not need an account to reach it."
    )
    assert "Only the logged-out part of the site was tested" in b.not_covered[0]


def test_no_reachability_claim_the_scan_did_not_record() -> None:
    for stats in ({}, {"authenticated": True}):
        b = build_brief(_report([_f("sql-injection")], stats=stats))
        assert "account" not in b.headline
        assert not any("logged-out" in x for x in b.not_covered)


def test_only_low_risk() -> None:
    b = build_brief(_report([_f("security-headers", Severity.LOW),
                             _f("insecure-cookie", Severity.LOW)]))
    assert b.posture == "low"
    assert b.headline == (f"{HOST} has no critical or high-risk weaknesses; 2 lower-risk "
                          "issues remain, mostly missing defensive hardening.")


def test_triaged_findings_are_excluded_and_counted() -> None:
    sqli, xss = _f("sql-injection"), _f("reflected-xss", Severity.MEDIUM)
    b = build_brief(_report([sqli, xss],
                            triage={sqli.fingerprint: {"status": "false_positive"}}))
    assert b.counts["open"] == 1 and b.counts["closed"] == 1 and b.posture == "medium"
    assert any("1 further finding already triaged" in x for x in b.overview)
    assert [a.check_id for a in b.actions] == ["reflected-xss"]


def test_actions_grouped_ranked_and_dated() -> None:
    findings = [_f("security-headers", Severity.LOW, p) for p in ("/", "/a", "/b", "/c")]
    findings.append(_f("sql-injection", path="/search", param="q"))
    b = build_brief(_report(findings), now=NOW)
    assert [a.check_id for a in b.actions] == ["sql-injection", "security-headers"]
    sqli, headers = b.actions
    assert sqli.due == "2026-10-31" and not sqli.overdue  # high: 30 days from T0
    assert headers.count == 4 and headers.where == ["GET /", "GET /a", "GET /b"]
    assert sqli.what == "Fix it."


def test_overdue_is_flagged() -> None:
    b = build_brief(_report([_f("command-injection", Severity.CRITICAL)]),
                    now=datetime(2026, 10, 30, tzinfo=UTC))
    assert b.actions[0].due == "2026-10-08" and b.actions[0].overdue
    assert "past remediation SLA" in b.actions[0].reasons


def test_unverified_grammar() -> None:
    one = build_brief(_report([_f("sql-injection"), _f("ssrf", verified=False)]))
    assert "1 needs a short manual check before anyone acts on it." in one.overview[1]
    two = build_brief(_report([_f("ssrf", verified=False), _f("xxe", verified=False)]))
    assert "2 need a short manual check before anyone acts on them." in two.overview[1]


def test_change_since_last_scan() -> None:
    gone, new, back = _f("xxe"), _f("ssrf"), _f("open-redirect", Severity.MEDIUM)
    diff = ScanDiff(current_scan_id="s1", baseline_scan_id="s0", new=[new], fixed=[gone],
                    unchanged=[], regressed=[back])
    b = build_brief(_report([new, back], diff=diff))
    assert b.change == ("Since the previous scan: 1 issue fixed, 1 new and 1 came back "
                        "after being closed.")
    first = ScanDiff(current_scan_id="s1", baseline_scan_id=None, new=[new], fixed=[],
                     unchanged=[])
    assert build_brief(_report([new], diff=first)).change is None


def test_coverage_gaps() -> None:
    stats = {"stop_reason": "time limit reached", "waf_challenge": "Cloudflare",
             "coverage_warnings": [f"Gap number {i}. Details follow." for i in range(5)]}
    gaps = build_brief(_report([], stats=stats)).not_covered
    assert gaps[0].startswith("The scan stopped before it finished (time limit reached)")
    assert "Cloudflare bot challenge" in gaps[1]
    assert gaps[2:5] == ["Gap number 0.", "Gap number 1.", "Gap number 2."]
    assert gaps[5] == "…and 2 further coverage limits, listed in the technical report."


def test_deterministic() -> None:
    findings = [_f("sql-injection"), _f("reflected-xss", Severity.MEDIUM, verified=False)]
    assert build_brief(_report(findings)).to_dict() == build_brief(_report(findings)).to_dict()


def test_html_escapes_and_refuses_unsafe_logo() -> None:
    f = _f("reflected-xss", title="<script>alert(1)</script>")
    html = render_executive_html(_report([f], org_logo_url="javascript:alert(1)",
                                         prepared_for="ACME <Board>"))
    assert "<script>alert" not in html and "&lt;script&gt;" in html
    assert "javascript:" not in html
    assert "ACME &lt;Board&gt;" in html and "What to do first" in html


def test_json_report_carries_the_brief() -> None:
    doc = to_json(_report([_f("sql-injection")]))
    assert doc["executive"]["posture"] == "high"
    assert doc["executive"]["actions"][0]["check_id"] == "sql-injection"


def test_routes(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from reports import pdf_report

    apimain.state = AppState(audit_path=None)
    st = apimain.state
    st.repo.create_scan({"id": "s1", "seed_url": f"https://{HOST}/", "target": HOST,
                         "status": "completed", "created_at": T0, "result": {}})
    st.repo.save_findings("s1", [_f("sql-injection")])
    client = TestClient(apimain.app)
    r = client.get("/scans/s1/report/executive.html")
    assert r.status_code == 200 and "Executive summary" in r.text and "High risk" in r.text
    j = client.get("/scans/s1/report/executive.json")
    assert j.status_code == 200
    assert j.json()["posture"] == "high" and j.json()["actions"][0]["check_id"] == "sql-injection"
    assert client.get("/scans/nope/report/executive.json").status_code == 404
    monkeypatch.setattr(pdf_report, "available", lambda: False)
    assert client.get("/scans/s1/report/executive.pdf").status_code == 501
    assert client.get("/scans/nope/report/executive.html").status_code == 404


def test_equal_priority_puts_wider_fix_first_and_dates_read_naturally() -> None:
    findings = [_f("insecure-cookie", Severity.LOW)]
    findings += [_f("security-headers", Severity.LOW, p) for p in ("/", "/a", "/b")]
    report = _report(findings)
    b = build_brief(report, now=NOW)
    assert b.actions[0].priority == b.actions[1].priority
    assert [a.check_id for a in b.actions] == ["security-headers", "insecure-cookie"]
    assert "due 30 Mar 2027" in render_executive_html(report, b)  # low: 180 days
