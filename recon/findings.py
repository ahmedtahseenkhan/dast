"""Turn network-layer observations into report findings.

Port-scan output on its own is an inventory, not an assessment. This converts it into
the same :class:`~detection.engine.Finding` type the web checks emit, so network issues
flow through the existing severity model, triage, retest and report rendering rather
than living in a separate silo.

Only defensible conclusions are raised: an exposed database or admin service is a real
finding; an open 443 is not. Version banners are cross-referenced against the component
intelligence feed, which is what surfaces "this nginx has 6 known CVEs" from a port scan.
"""

from __future__ import annotations

from detection.engine import Finding, Severity
from detection.intel import default_feed, parse_version

from .portscan import HostScan, OpenPort

# Services that should not be internet-reachable, and how bad it is when they are.
_EXPOSURE = {
    3306: ("MySQL database", Severity.HIGH),
    5432: ("PostgreSQL database", Severity.HIGH),
    1433: ("Microsoft SQL Server", Severity.HIGH),
    1521: ("Oracle database", Severity.HIGH),
    27017: ("MongoDB database", Severity.HIGH),
    6379: ("Redis", Severity.HIGH),
    11211: ("Memcached", Severity.HIGH),
    9200: ("Elasticsearch", Severity.HIGH),
    2375: ("Docker daemon API", Severity.CRITICAL),
    23: ("Telnet", Severity.HIGH),
    3389: ("Remote Desktop (RDP)", Severity.MEDIUM),
    5900: ("VNC", Severity.MEDIUM),
    445: ("SMB file sharing", Severity.MEDIUM),
    21: ("FTP", Severity.MEDIUM),
}

# nmap service/product names → the product names the intelligence feed uses.
_FEED_PRODUCT = {
    "apache httpd": "Apache httpd",
    "apache": "Apache httpd",
    "nginx": "nginx",
    "openssl": "OpenSSL",
    "apache tomcat": "Apache Tomcat",
    "tomcat": "Apache Tomcat",
    "microsoft iis httpd": "IIS",
    "php": "PHP",
}


def _service_label(port: OpenPort) -> str:
    return port.software or port.service or f"port {port.port}"


def exposure_findings(scan: HostScan) -> list[Finding]:
    """Sensitive services reachable from where the scanner ran."""
    findings: list[Finding] = []
    for port in scan.open_ports:
        entry = _EXPOSURE.get(port.port)
        if entry is None:
            continue
        label, severity = entry
        findings.append(Finding(
            check_id="exposed-service",
            title=f"{label} exposed on port {port.port}",
            severity=severity,
            confidence=0.9,
            cwe="CWE-668",
            target_url=f"tcp://{scan.host}:{port.port}",
            location="network",
            method="TCP",
            owasp="A05:2021 Security Misconfiguration",
            evidence={
                "host": scan.host,
                "port": port.port,
                "service": _service_label(port),
                "banner": port.banner,
                "detected_by": scan.backend,
            },
            remediation=(
                f"{label} should not be reachable from untrusted networks. Bind it to a "
                "private interface, restrict it with a firewall/security group to known "
                "sources, and require authentication and TLS."
            ),
        ))
    return findings


def service_cve_findings(scan: HostScan) -> list[Finding]:
    """Cross-reference banner versions against the component intelligence feed."""
    feed = default_feed()
    findings: list[Finding] = []
    for port in scan.open_ports:
        product = _FEED_PRODUCT.get((port.product or "").strip().lower())
        if not product or not port.version:
            continue
        matches = feed.matches(product, parse_version(port.version))
        if not matches:
            continue
        ranked = sorted(
            matches,
            key=lambda r: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(r.severity, 4)),
        )
        worst = ranked[0]
        severity = {
            "critical": Severity.CRITICAL, "high": Severity.HIGH,
            "medium": Severity.MEDIUM, "low": Severity.LOW,
        }.get(worst.severity, Severity.MEDIUM)
        notable = [r.cve for r in ranked if r.severity in ("critical", "high")][:20]
        findings.append(Finding(
            check_id="network-vulnerable-service",
            title=f"Outdated network service: {product} {port.version} on port {port.port}",
            severity=severity,
            confidence=0.75,  # banner versions can be back-patched by distributions
            cwe="CWE-1035",
            target_url=f"tcp://{scan.host}:{port.port}",
            location="network",
            method="TCP",
            owasp="A06:2021 Vulnerable and Outdated Components",
            evidence={
                "host": scan.host,
                "port": port.port,
                "product": product,
                "version": port.version,
                "cve_count": len(matches),
                "critical_and_high": notable,
                "note": (
                    "Version taken from the service banner. Distributions often "
                    "back-port fixes without changing the banner — confirm before "
                    "treating as exploitable."
                ),
            },
            remediation=(
                f"Upgrade {product} from {port.version} to a supported release. "
                f"{len(matches)} known CVE(s) affect this version."
            ),
        ))
    return findings


def findings_for(scans: list[HostScan]) -> list[Finding]:
    """All network findings for a set of host scans."""
    out: list[Finding] = []
    for scan in scans:
        out.extend(exposure_findings(scan))
        out.extend(service_cve_findings(scan))
    return out
