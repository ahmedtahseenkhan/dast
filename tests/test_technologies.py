"""The technology inventory: what runs on which host, from each host's newest scan,
with "outdated" claimed only where the CVE feed matched a disclosed version."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

import api.main as apimain
from api.state import AppState
from detection import Finding, Severity
from reports.technologies import HostScan, build_inventory

T0 = datetime(2026, 10, 1, 9, 0, tzinfo=UTC)
T1 = datetime(2026, 11, 1, 9, 0, tzinfo=UTC)
NGINX = {"tech": "nginx", "label": "nginx", "layer": "server", "evidence": ["Server: nginx/1.18.0"]}
PHP = {"tech": "php", "label": "PHP", "layer": "platform", "evidence": ["cookie PHPSESSID"]}


def _component(host: str, product: str, version: str, sev: Severity = Severity.HIGH,
               *, distro: bool = False) -> Finding:
    ev: dict = {"product": product, "version": version, "cves": ["CVE-2021-1", "CVE-2021-2"]}
    if distro:
        ev["upstream_worst_severity"] = "high"
    return Finding(check_id="known-vulnerable-component", title=f"{product} {version}",
                   severity=Severity.LOW if distro else sev, confidence=0.8, cwe="CWE-1035",
                   target_url=f"https://{host}/", location="header", evidence=ev)


def test_outdated_only_where_the_feed_matched_a_disclosed_version() -> None:
    rows = build_inventory([
        HostScan("a.example.test", "s1", None, [NGINX, PHP], [_component("a.example.test", "nginx", "1.18.0")],
                 {"high": 1}),
        HostScan("b.example.test", "s2", None, [NGINX], []),
        HostScan("c.example.test", "s3", None, [], [_component("c.example.test", "jQuery", "1.12.4", Severity.MEDIUM)]),
    ])
    by = {r["tech"]: r for r in rows}
    assert rows[0]["tech"] in {"nginx", "jquery"}  # outdated technologies sort first
    nginx = by["nginx"]
    assert nginx["host_count"] == 2 and nginx["outdated_hosts"] == 1
    assert nginx["versions"] == ["1.18.0"] and nginx["worst"] == "high"
    hosts = {h["host"]: h for h in nginx["hosts"]}
    assert hosts["a.example.test"]["status"] == "outdated" and hosts["a.example.test"]["cves"] == 2
    # Seen, but no version disclosed: no verdict, not "unknown = old".
    assert hosts["b.example.test"]["status"] is None and hosts["b.example.test"]["versions"] == []
    assert by["php"]["outdated_hosts"] == 0 and by["php"]["versions"] == []
    # A library the stack detector does not name still gets a row.
    assert by["jquery"]["layer"] == "library" and by["jquery"]["outdated_hosts"] == 1


def test_a_distribution_build_is_unconfirmed_not_outdated() -> None:
    (row, *_) = build_inventory([HostScan("a.example.test", "s1", None, [
        {"tech": "apache", "label": "Apache httpd", "layer": "server", "evidence": []}],
        [_component("a.example.test", "Apache httpd", "2.4.58", distro=True)])])
    assert row["tech"] == "apache"
    assert row["outdated_hosts"] == 0 and row["unconfirmed_hosts"] == 1
    assert row["hosts"][0]["status"] == "unconfirmed"


def test_route_reads_each_hosts_newest_scan_and_skips_closed_findings() -> None:
    apimain.state = AppState(audit_path=None)
    st = apimain.state
    host = "shop.example.test"
    st.repo.create_scan({"id": "old", "seed_url": f"https://{host}/", "target": host,
                         "status": "completed", "created_at": T0, "result": {"stack": [NGINX]}})
    st.repo.save_findings("old", [_component(host, "nginx", "1.18.0")])
    st.repo.create_scan({"id": "new", "seed_url": f"https://{host}/", "target": host,
                         "status": "completed", "created_at": T1, "result": {"stack": [NGINX, PHP]}})
    php = _component(host, "PHP", "7.4.3")
    st.repo.save_findings("new", [php])
    client = TestClient(apimain.app)

    rows = {r["tech"]: r for r in client.get("/technologies").json()}
    # The old scan's nginx 1.18.0 is not reported: the newest scan did not see it.
    assert rows["nginx"]["outdated_hosts"] == 0
    assert rows["php"]["outdated_hosts"] == 1 and rows["php"]["hosts"][0]["scan_id"] == "new"
    assert rows["php"]["hosts"][0]["open_counts"] == {"high": 1}

    st.set_triage(php.fingerprint, "fixed", "upgraded")
    rows = {r["tech"]: r for r in client.get("/technologies").json()}
    assert rows["php"]["outdated_hosts"] == 0 and rows["php"]["host_count"] == 1
