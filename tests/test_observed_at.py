"""Findings say whether the CDN edge or the application was observed (audit RC8).

Behind Cloudflare the TLS probe handshakes with Cloudflare's edge, whose default
minimum is TLS 1.0, and NexusLine's report called that the application's
misconfiguration; smuggling and cache findings measure the edge the same way. The
report never named the edge and the origin was never tested. detection/attribution.py
records ``observed_at`` from the stack detector; these tests hold it to that.
"""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import respx

import api.state as apistate
from api.state import AppState
from detection import Finding, Severity
from detection.attribution import APPLICATION, EDGE, attribute, edge_vendor
from reports import ScanReport, render_html, to_json
from scanner.scope import ScopeConfig, ScopeRule
from scanner.transport import HttpTransaction
from tests._fake_engine import FixedFindingsEngine

HOST = "app.example.com"
SEED = f"https://{HOST}/"
CLOUDFLARE = [{"tech": "cloudflare", "label": "Cloudflare", "layer": "cdn",
               "evidence": ["CF-Ray: 8a1b2c3d4e5f-AMS"]}]
NGINX = [{"tech": "nginx", "label": "nginx", "layer": "server", "evidence": ["Server: nginx"]}]


def _tx(url: str = f"{SEED}search", **headers: str) -> HttpTransaction:
    return HttpTransaction(method="GET", url=url, status_code=200,
                           response_headers={"content-type": "text/html", **headers},
                           text="<html>ok</html>", elapsed_ms=10)


def _f(check: str, *, url: str = SEED, tx: HttpTransaction | None = None,
       sev: Severity = Severity.MEDIUM) -> Finding:
    return Finding(check_id=check, title=f"{check} title", severity=sev, confidence=0.9,
                   cwe="CWE-327", target_url=url, location="transport" if tx is None else "query",
                   transaction=tx)


def _at(findings: list[Finding]) -> dict[str, tuple[str, str | None]]:
    return {f.check_id: (f.observed_at, f.evidence.get("edge")) for f in findings}


# --------------------------------------------------------------------- the rule
def test_tls_behind_a_cdn_is_the_edges() -> None:
    out = attribute([_f("tls-configuration"), _f("tls-untrusted-certificate", sev=Severity.LOW),
                     _f("http-request-smuggling", sev=Severity.HIGH)], CLOUDFLARE, SEED)
    assert set(_at(out).values()) == {(EDGE, "Cloudflare")}


def test_without_a_cdn_nothing_is_claimed_for_a_handshake() -> None:
    (tls,) = attribute([_f("tls-configuration")], NGINX, SEED)
    assert tls.observed_at == "" and "edge" not in tls.evidence
    assert edge_vendor(NGINX) is None and edge_vendor(CLOUDFLARE) == "Cloudflare"


def test_a_response_the_app_wrote_is_the_applications_even_behind_a_cdn() -> None:
    (xss,) = attribute([_f("reflected-xss", tx=_tx(**{"cf-ray": "8a1b-AMS"}),
                           sev=Severity.HIGH)], CLOUDFLARE, SEED)
    assert (xss.observed_at, xss.evidence.get("edge")) == (APPLICATION, None)


def test_a_cache_finding_reads_its_own_response_on_any_host() -> None:
    other = "https://cdn.example.com/a"
    cached = _f("web-cache-poisoning", url=other,
                tx=_tx(other, **{"x-amz-cf-id": "abc==", "via": "1.1 x.cloudfront.net"}))
    (out,) = attribute([cached], [], SEED)
    assert (out.observed_at, out.evidence["edge"]) == (EDGE, "Amazon CloudFront")


def test_the_scans_cdn_is_not_lent_to_another_host() -> None:
    (tls,) = attribute([_f("tls-configuration", url="https://other.example.com/")],
                       CLOUDFLARE, SEED)
    assert tls.observed_at == ""


def test_identity_is_unchanged() -> None:
    before = _f("tls-configuration")
    (after,) = attribute([before], CLOUDFLARE, SEED)
    assert (after.fingerprint, after.title, after.target_url) == (
        before.fingerprint, before.title, before.target_url)
    assert attribute([after], CLOUDFLARE, SEED)[0] is after  # already recorded: no-op


# -------------------------------------------------------------------- the report
def _report(findings: list[Finding]) -> ScanReport:
    t0 = datetime(2026, 11, 1, tzinfo=UTC)
    return ScanReport(scan_id="s1", target=HOST, seed_url=SEED, status="completed",
                      started_at=t0, finished_at=t0, generated_at=t0, findings=findings,
                      stats={"profile": "deep", "active": True})


def test_the_report_names_the_edge_and_says_the_origin_was_not_tested() -> None:
    tls, xss = attribute([_f("tls-configuration"),
                          _f("reflected-xss", tx=_tx(), sev=Severity.HIGH)], CLOUDFLARE, SEED)
    html = render_html(_report([tls, xss]))
    assert "observed at the Cloudflare edge in front of the application" in html
    assert html.count("<th>Observed at</th>") == 1  # the edge finding only
    assert "origin server behind it was not tested directly" in html
    rows = {r["check_id"]: r for r in to_json(_report([tls, xss]))["findings"]}
    assert (rows["tls-configuration"]["observed_at"], rows["tls-configuration"]["edge"]) == (
        EDGE, "Cloudflare")
    assert rows["reflected-xss"]["observed_at"] == APPLICATION


# ----------------------------------------------------------------- end to end
@respx.mock
async def test_a_scan_behind_cloudflare_attributes_its_tls_finding(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("DAST_REVERIFY", "0")
    respx.get(host=HOST, path="/").mock(return_value=httpx.Response(
        200, text="<html><body>hello</body></html>",
        headers={"content-type": "text/html", "server": "cloudflare", "cf-ray": "8a1b-AMS"}))
    fixed = [_f("tls-configuration")]
    monkeypatch.setattr(apistate, "build_default_engine", lambda **kw: FixedFindingsEngine(fixed))
    st = AppState(audit_path=None)
    st.set_scope_config(ScopeConfig(rules=(ScopeRule(host=HOST, schemes=frozenset({"https"})),)))
    st.authorize(HOST, authorized_by="tester@corp")
    record = st.create_scan(SEED, max_pages=1)
    await st.run_scan(record)
    assert record.status == "completed", record.error
    tls = next(f for f in record.findings if f.check_id == "tls-configuration")
    assert (tls.observed_at, tls.evidence["edge"]) == (EDGE, "Cloudflare")
