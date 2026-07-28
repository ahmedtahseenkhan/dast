"""Reconnaissance — asset discovery and network-layer scanning.

Closes the gap between "scan this URL" and "assess this client's estate": discover the
hosts (passively, from certificate transparency), confirm which are live, then — only
for hosts that pass the scope + authorization gate — enumerate exposed services and
raise findings for what should not be reachable.
"""

from .discovery import DiscoveredHost, DiscoveryResult, discover, normalise_hosts, resolve_host
from .findings import exposure_findings, findings_for, service_cve_findings
from .guard import ReconGuard
from .portscan import (
    DEFAULT_PORTS,
    HostScan,
    OpenPort,
    nmap_available,
    parse_nmap_xml,
    scan_hosts,
)

__all__ = [
    "DEFAULT_PORTS",
    "DiscoveredHost",
    "DiscoveryResult",
    "HostScan",
    "OpenPort",
    "ReconGuard",
    "discover",
    "exposure_findings",
    "findings_for",
    "nmap_available",
    "normalise_hosts",
    "parse_nmap_xml",
    "resolve_host",
    "scan_hosts",
    "service_cve_findings",
]
