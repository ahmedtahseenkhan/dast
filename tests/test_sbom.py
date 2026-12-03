"""CycloneDX SBOM of what a scan observed (reports/sbom.py)."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from detection.checks import DependencyCheck
from detection.checks.dependencies import observed_components
from reports import ScanReport
from reports.sbom import SCOPE_NOTE, build_sbom, purl
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

HOST = "shop.example.com"
T0 = datetime(2026, 10, 1, 9, 0, tzinfo=UTC)


def _component_finding(product: str, version: str, cves: list[tuple[str, str]], *,
                       location: str = "body", **extra) -> Finding:  # type: ignore[no-untyped-def]
    return Finding(
        check_id="known-vulnerable-component", title=f"Known-vulnerable component: {product}",
        severity=Severity.MEDIUM, confidence=0.8, cwe="CWE-1035",
        target_url=f"https://{HOST}/static/app.js", location=location, verified=False,
        evidence={"product": product, "version": version, "cves": [c for c, _ in cves],
                  "cve_details": [{"cve": c, "severity": s, "summary": f"{c} summary"}
                                  for c, s in cves], **extra})


def _report(findings: list[Finding], stats: dict, triage: dict | None = None) -> ScanReport:
    return ScanReport(scan_id="s1", target=HOST, seed_url=f"https://{HOST}/",
                      status="completed", started_at=T0, finished_at=T0, generated_at=T0,
                      findings=findings, stats=stats, triage=triage or {})


STATS = {
    "components": [
        {"ecosystem": "npm", "name": "jquery", "version": "3.4.1", "dev": False,
         "via": ["script banner"], "found_in": [f"https://{HOST}/static/app.js"]},
        {"ecosystem": "npm", "name": "@angular/core", "version": "12.2.0", "dev": False,
         "via": ["script banner"], "found_in": [f"https://{HOST}/static/app.js"]},
        {"ecosystem": "Packagist", "name": "laravel/framework", "version": "10.48.0",
         "dev": None, "via": ["lockfile"], "found_in": [f"https://{HOST}/composer.lock"]},
        {"ecosystem": "Packagist", "name": "phpunit/phpunit", "version": "10.0.0", "dev": True,
         "via": ["lockfile"], "found_in": [f"https://{HOST}/composer.lock"]},
    ],
    "stack": [
        {"tech": "laravel", "label": "Laravel", "layer": "platform",
         "evidence": ["cookie laravel_session"]},
        {"tech": "cloudflare", "label": "Cloudflare", "layer": "cdn",
         "evidence": ["header cf-ray"]},
        {"tech": "nginx", "label": "nginx", "layer": "server", "evidence": ["Server: nginx"]},
    ],
}


def _by_name(doc: dict) -> dict[str, dict]:
    return {c["name"]: c for c in doc["components"]}


def test_purls() -> None:
    assert purl("npm", "@angular/core", "12.2.0") == "pkg:npm/%40angular/core@12.2.0"
    assert purl("Packagist", "Laravel/Framework", "10.48.0") == \
        "pkg:composer/laravel/framework@10.48.0"
    assert purl("PyPI", "Django_REST.framework", "3.0") == "pkg:pypi/django-rest-framework@3.0"
    assert purl("RubyGems", "rails", None) == "pkg:gem/rails"
    assert purl("", "nginx", "1.24.0") is None


def test_observed_components_with_their_vulnerabilities() -> None:
    finding = _component_finding("jQuery", "3.4.1", [("CVE-2020-11022", "medium"),
                                                     ("GHSA-jpcq-cgw6-v4j6", "medium")],
                                 fixed_in="3.5.0")
    headers = Finding(check_id="server-version-disclosure", title="Server version disclosed",
                      severity=Severity.LOW, confidence=0.9, cwe="CWE-200",
                      target_url=f"https://{HOST}/", location="header",
                      evidence={"headers": {"server": "nginx/1.24.0"}})
    doc = build_sbom(_report([finding, headers], STATS))

    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5"
    assert doc["serialNumber"].startswith("urn:uuid:")
    assert {"name": "novascan:sbom_scope", "value": SCOPE_NOTE} in doc["metadata"]["properties"]
    assert doc["metadata"]["component"]["name"] == HOST

    comps = _by_name(doc)
    # One jQuery: the banner read and the finding name the same package.
    assert [c["name"] for c in doc["components"]].count("jquery") == 1
    jq = comps["jquery"]
    assert jq["purl"] == "pkg:npm/jquery@3.4.1" and jq["type"] == "library"
    assert jq["evidence"]["occurrences"] == [{"location": f"https://{HOST}/static/app.js"}]
    assert comps["@angular/core"]["purl"] == "pkg:npm/%40angular/core@12.2.0"
    laravel = comps["laravel/framework"]
    assert laravel["evidence"]["identity"]["methods"][0]["technique"] == "manifest-analysis"
    assert {"name": "novascan:scope", "value": "development status not stated"} in \
        laravel["properties"]
    # Development-only packages were never shipped: not in the bill of materials.
    assert "phpunit/phpunit" not in comps
    # A version from a header beats the versionless stack entry for the same software.
    assert comps["nginx"]["version"] == "1.24.0" and comps["nginx"]["type"] == "application"
    assert [c["name"] for c in doc["components"]].count("nginx") == 1
    # Recognised without a version: listed, and said to be.
    assert "version" not in comps["Laravel"]
    assert {"name": "novascan:version", "value": "not disclosed"} in comps["Laravel"]["properties"]
    # A CDN is a service in front of the site, not a component of it.
    assert "Cloudflare" not in comps
    assert [s["name"] for s in doc["services"]] == ["Cloudflare"]

    vulns = {v["id"]: v for v in doc["vulnerabilities"]}
    assert set(vulns) == {"CVE-2020-11022", "GHSA-jpcq-cgw6-v4j6"}
    assert vulns["CVE-2020-11022"]["source"]["name"] == "NVD"
    assert vulns["GHSA-jpcq-cgw6-v4j6"]["source"]["url"].startswith("https://osv.dev/")
    assert vulns["CVE-2020-11022"]["affects"] == [{"ref": "pkg:npm/jquery@3.4.1"}]
    assert vulns["CVE-2020-11022"]["ratings"] == [{"severity": "medium", "method": "other"}]
    assert vulns["CVE-2020-11022"]["recommendation"] == "Upgrade jQuery to 3.5.0 or later."
    refs = {c["bom-ref"] for c in doc["components"]}
    assert set(doc["dependencies"][0]["dependsOn"]) == refs


def test_triage_verdicts_become_analysis_states() -> None:
    fp = _component_finding("lodash", "4.17.15", [("CVE-2020-8203", "high")])
    doc = build_sbom(_report([fp], {}, triage={fp.fingerprint: {"status": "false_positive"}}))
    assert doc["vulnerabilities"][0]["analysis"] == {"state": "false_positive"}


def test_empty_scan_is_a_valid_empty_bom() -> None:
    doc = build_sbom(_report([], {}))
    assert doc["components"] == [] and "vulnerabilities" not in doc


class _Server:
    def __init__(self, files: dict[str, str]) -> None:
        self.files = files

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        path = probe.url.split(HOST, 1)[1].lstrip("/")
        body = self.files.get(path)
        tx = HttpTransaction("GET", probe.url, 200 if body is not None else 404, {},
                             body if body is not None else "Not Found", 1.0)
        return ProbeResult(probe, tx)


async def test_scan_to_sbom() -> None:
    """The check's own inventory reaches the SBOM, vulnerable or not."""
    check = DependencyCheck()
    server = _Server({
        "": '<html><script src="/app.js"></script></html>',
        "app.js": "/*!\n * Bootstrap v5.3.3 (https://getbootstrap.com/)\n */\n"
                  "/*! jQuery v3.4.1 | (c) OpenJS Foundation */",
    })
    findings = await check.scan(f"https://{HOST}/", [f"https://{HOST}/"], server)

    class _Engine:
        site_checks = [check]

    stats = {"components": observed_components(_Engine())}
    comps = _by_name(build_sbom(_report(findings, stats)))
    assert comps["bootstrap"]["version"] == "5.3.3"  # no advisories: still listed
    assert comps["jquery"]["version"] == "3.4.1"


def test_route() -> None:
    apimain.state = AppState(audit_path=None)
    st = apimain.state
    st.repo.create_scan({"id": "s1", "seed_url": f"https://{HOST}/", "target": HOST,
                         "status": "completed", "created_at": T0, "result": STATS})
    client = TestClient(apimain.app)
    r = client.get("/scans/s1/report/sbom.cdx.json")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    assert ".cdx.json" in r.headers["content-disposition"]
    assert r.json()["bomFormat"] == "CycloneDX"
    assert "jquery" in {c["name"] for c in r.json()["components"]}
    assert client.get("/scans/nope/report/sbom.cdx.json").status_code == 404
