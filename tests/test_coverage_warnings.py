"""Coverage warnings — a scan must declare the check classes it could not run.

Silent partial coverage is the dangerous failure mode: a clean report that never ran
a check class looks identical to one that ran it and found nothing.
"""

from __future__ import annotations

import httpx
import respx

from api.state import AppState
from detection import Finding, Severity
from reports import ScanReport, render_html
from scanner.scope import ScopeConfig, ScopeRule


def _state(oast: str = "http://localhost:8010/oast") -> AppState:
    return AppState(audit_path=None, oast_base_url=oast)


def test_remote_target_with_local_collaborator_warns_about_oob() -> None:
    state = _state()
    record = state.create_scan("https://client.example.com/", active=True, dynamic=True)
    warnings = state.coverage_warnings(record)
    assert any("Out-of-band" in w for w in warnings)
    assert any("DAST_OAST_BASE_URL" in w for w in warnings)


def test_local_target_does_not_warn_about_oob() -> None:
    state = _state()
    record = state.create_scan("http://localhost:4280/", active=True, dynamic=True)
    assert not any("Out-of-band" in w for w in state.coverage_warnings(record))


def test_manual_only_categories_are_always_declared() -> None:
    # The residual (non-automatable) slices of MFA and business logic must be declared.
    state = _state()
    record = state.create_scan("http://localhost:4280/", active=True, dynamic=True)
    warnings = state.coverage_warnings(record)
    assert any("MFA bypass" in w for w in warnings)
    assert any("Business-logic" in w for w in warnings)


def test_public_collaborator_does_not_warn_about_oob() -> None:
    state = _state(oast="https://oast.example.com/oast")
    record = state.create_scan("https://client.example.com/", active=True, dynamic=True)
    assert not any("Out-of-band" in w for w in state.coverage_warnings(record))


def test_passive_scan_warns_that_injection_was_not_tested() -> None:
    state = _state()
    record = state.create_scan("https://client.example.com/", active=False)
    warnings = state.coverage_warnings(record)
    assert len(warnings) == 1 and "Passive scan only" in warnings[0]


def test_non_dynamic_scan_warns_about_spa_routes() -> None:
    state = _state()
    record = state.create_scan("http://localhost:4280/", active=True, dynamic=False)
    assert any("JavaScript rendering" in w for w in state.coverage_warnings(record))


def test_report_renders_a_coverage_limitations_panel() -> None:
    from datetime import UTC, datetime

    finding = Finding(
        check_id="security-headers", title="Missing headers", severity=Severity.LOW,
        confidence=1.0, cwe="CWE-693", target_url="https://client.example.com/",
    )
    report = ScanReport(
        scan_id="s1", target="client.example.com", seed_url="https://client.example.com/",
        status="completed", started_at=None, finished_at=None,
        generated_at=datetime.now(UTC), findings=[finding],
        stats={
            "coverage_warnings": [
                "Out-of-band checks could not run: collaborator unreachable."
            ]
        },
    )
    html = render_html(report)
    assert "Coverage limitations" in html
    assert "Out-of-band checks could not run" in html


def test_report_omits_the_panel_when_coverage_is_complete() -> None:
    from datetime import UTC, datetime

    report = ScanReport(
        scan_id="s1", target="x", seed_url="https://x/", status="completed",
        started_at=None, finished_at=None, generated_at=datetime.now(UTC),
        findings=[], stats={},
    )
    assert "Coverage limitations" not in render_html(report)


def test_lost_session_is_surfaced_as_a_coverage_warning() -> None:
    """A scan whose authenticated session died mid-run must say so — otherwise the
    half of the scan that tested a logged-out app reads as a clean result."""
    state = _state()
    record = state.create_scan("https://app.example.com/", active=True)
    assert not any("session was lost" in w for w in state.coverage_warnings(record))
    # The active pass sets this when SessionKeeper could not restore the session.
    record.session_lost = True
    warnings = state.coverage_warnings(record)
    assert any("authenticated session was lost" in w for w in warnings)


def test_healthy_scan_does_not_warn_about_session() -> None:
    state = _state()
    record = state.create_scan("https://app.example.com/", active=True)
    assert not any("session was lost" in w for w in state.coverage_warnings(record))


def test_spa_without_rendering_gets_a_specific_warning() -> None:
    state = _state()
    record = state.create_scan("https://client.example.com/", active=True, dynamic=False)
    record.spa_suspected, record.links_found = True, 0
    warnings = state.coverage_warnings(record)
    spa = [w for w in warnings if "single-page application" in w]
    assert len(spa) == 1 and "crawl stopped at the seed page" in spa[0]
    # The specific message replaces the generic rendering-off one.
    assert not any(w.startswith("JavaScript rendering was off") for w in warnings)


def test_waf_challenge_warns_that_results_describe_the_waf() -> None:
    state = _state()
    record = state.create_scan("https://client.example.com/", active=True, dynamic=True)
    record.waf_challenge = "Cloudflare"
    warnings = state.coverage_warnings(record)
    assert any("Cloudflare bot-challenge page" in w for w in warnings)


@respx.mock
async def test_waf_challenge_withholds_http_findings() -> None:
    """A Cloudflare interstitial as the seed: no header/path findings about it."""
    state = _state()
    state.set_scope_config(
        ScopeConfig(rules=(ScopeRule(host="waf.example.com", schemes=frozenset({"https"})),))
    )
    state.authorize("waf.example.com", authorized_by="tester@corp")
    respx.route(host="waf.example.com").mock(
        return_value=httpx.Response(
            403,
            text="<title>Just a moment...</title><div id='cf-chl-widget'></div>",
            headers={"content-type": "text/html", "cf-mitigated": "challenge"},
        )
    )
    record = state.create_scan("https://waf.example.com/", max_depth=0)
    await state.run_scan(record)
    assert record.status == "completed"
    assert record.result is not None
    assert record.result["waf_challenge"] == "Cloudflare"
    # The missing-security-headers findings the interstitial would have produced
    # are withheld and counted, and the warning says so.
    assert record.result["withheld_findings"] >= 1
    assert not any(f.check_id.startswith("security-headers") for f in record.findings)
    assert any("withheld" in w for w in record.result["coverage_warnings"])
