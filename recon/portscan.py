"""Port and service scanning for authorized engagements.

Produces the network-layer section a client pentest report is expected to carry: which
ports are open, what is listening, and which versions are exposed. Two backends:

* **nmap** (preferred) — service/version detection via ``-sV``, parsed from its XML
  output. Used when the binary is present.
* **asyncio TCP connect** (fallback) — pure Python, no root, no dependency. Confirms
  reachability and grabs a banner, without version fingerprinting.

Deliberate limits
-----------------
Every scan is a plain, attributable **TCP connect** scan. This tool does not implement
stealth/evasion (SYN half-open, fragmentation, decoy or spoofed source addresses,
timing games): the goal is an accurate inventory for a client who has authorized the
assessment, not evading their monitoring. Scans are rate-limited and bounded, and each
host passes :class:`recon.guard.ReconGuard` before a single packet is sent.
"""

from __future__ import annotations

import asyncio
import shutil
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

# Ports worth checking for a web-application engagement: the web stack plus the
# adjacent services whose exposure is routinely a finding (databases, admin, mail).
DEFAULT_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995,
    1433, 1521, 2375, 3000, 3306, 3389, 5432, 5601, 5900, 6379, 7001,
    8000, 8008, 8080, 8081, 8443, 8888, 9000, 9200, 9300, 11211, 27017,
)

# Services that should essentially never be reachable from the public internet.
_SENSITIVE = {
    3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
    11211: "Memcached", 9200: "Elasticsearch", 3389: "RDP", 5900: "VNC",
    445: "SMB", 23: "Telnet", 2375: "Docker API", 1433: "MSSQL", 1521: "Oracle DB",
}


@dataclass(frozen=True)
class OpenPort:
    port: int
    protocol: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""

    @property
    def is_sensitive(self) -> bool:
        return self.port in _SENSITIVE

    @property
    def software(self) -> str:
        return " ".join(p for p in (self.product, self.version) if p).strip()

    def to_dict(self) -> dict:
        return {
            "port": self.port, "protocol": self.protocol, "service": self.service,
            "product": self.product, "version": self.version, "banner": self.banner,
            "sensitive": self.is_sensitive,
        }


@dataclass
class HostScan:
    host: str
    open_ports: list[OpenPort] = field(default_factory=list)
    backend: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "host": self.host, "backend": self.backend, "error": self.error,
            "open_ports": [p.to_dict() for p in self.open_ports],
        }


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def parse_nmap_xml(xml_text: str) -> dict[str, list[OpenPort]]:
    """Parse nmap XML into open ports per host. Pure transform (unit-testable).

    Indexed under *every* identifier nmap reports for the host — each address and each
    resolved hostname. nmap answers a scan of ``127.0.0.1`` under the PTR name
    ``localhost``, so keying on one identifier alone silently loses the results.
    """
    out: dict[str, list[OpenPort]] = {}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for host_el in root.findall("host"):
        keys: list[str] = [
            addr.get("addr", "") for addr in host_el.findall("address") if addr.get("addr")
        ]
        hostnames = host_el.find("hostnames")
        if hostnames is not None:
            keys.extend(
                hn.get("name", "") for hn in hostnames.findall("hostname") if hn.get("name")
            )
        keys = [k for k in keys if k]
        if not keys:
            continue
        ports: list[OpenPort] = []
        ports_el = host_el.find("ports")
        for port_el in [] if ports_el is None else ports_el.findall("port"):
            state = port_el.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port_el.find("service")
            ports.append(OpenPort(
                port=int(port_el.get("portid", "0") or 0),
                protocol=port_el.get("protocol", "tcp"),
                service="" if svc is None else svc.get("name", ""),
                product="" if svc is None else svc.get("product", ""),
                version="" if svc is None else svc.get("version", ""),
            ))
        ordered = sorted(ports, key=lambda p: p.port)
        for key in keys:
            out[key] = ordered
    return out


async def scan_with_nmap(
    hosts: list[str], ports: tuple[int, ...], *, timeout: float = 300.0
) -> dict[str, list[OpenPort]]:
    """Run nmap with service detection. Plain TCP connect scan — no evasion flags."""
    port_arg = ",".join(str(p) for p in sorted(ports))
    args = [
        "nmap",
        "-sT",            # TCP connect: works unprivileged, and is plainly attributable
        "-sV",            # service/version detection — the point of using nmap
        "--version-light",
        "-Pn",            # hosts often drop ping; do not skip them for that
        "-T3",            # polite default timing; never -T5 against client infra
        "-p", port_arg,
        "-oX", "-",       # XML to stdout
        *hosts,
    ]
    proc = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise
    return parse_nmap_xml(stdout.decode("utf-8", "replace"))


async def probe_port(
    host: str, port: int, *, timeout: float = 3.0, grab_banner: bool = True
) -> OpenPort | None:
    """TCP-connect to one port; return an :class:`OpenPort` if it accepts."""
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
    except (TimeoutError, OSError):
        return None
    banner = ""
    try:
        if grab_banner:
            try:
                data = await asyncio.wait_for(reader.read(160), timeout=1.5)
                banner = data.decode("utf-8", "replace").strip()
            except (TimeoutError, OSError):
                banner = ""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, asyncio.CancelledError):  # pragma: no cover — best effort
            pass
    return OpenPort(port=port, service=_SENSITIVE.get(port, ""), banner=banner[:160])


async def scan_host_tcp(
    host: str, ports: tuple[int, ...], *, concurrency: int = 20, timeout: float = 3.0
) -> list[OpenPort]:
    """Pure-Python fallback scan of one host, bounded by ``concurrency``."""
    semaphore = asyncio.Semaphore(concurrency)

    async def _one(port: int) -> OpenPort | None:
        async with semaphore:
            return await probe_port(host, port, timeout=timeout)

    found = await asyncio.gather(*(_one(p) for p in ports))
    return sorted([p for p in found if p is not None], key=lambda p: p.port)


async def scan_hosts(
    hosts: list[str],
    *,
    ports: tuple[int, ...] = DEFAULT_PORTS,
    prefer_nmap: bool = True,
    timeout: float = 300.0,
) -> list[HostScan]:
    """Scan every (already authorized) host. Callers must gate hosts beforehand."""
    if not hosts:
        return []
    if prefer_nmap and nmap_available():
        try:
            by_host = await scan_with_nmap(hosts, ports, timeout=timeout)
            results: list[HostScan] = []
            single = list(by_host.values())[0] if len(set(map(id, by_host.values()))) == 1 else None
            for host in hosts:
                # Results are indexed by address and by resolved hostname; when only
                # one host was scanned, fall back to that entry regardless of naming.
                found = by_host.get(host)
                if found is None and len(hosts) == 1 and single is not None:
                    found = single
                results.append(HostScan(host=host, open_ports=found or [], backend="nmap"))
            return results
        except Exception as exc:  # noqa: BLE001 — fall back rather than fail the run
            fallback_note = f"nmap failed ({type(exc).__name__}); used TCP-connect fallback"
    else:
        fallback_note = ""

    out: list[HostScan] = []
    for host in hosts:
        try:
            ports_found = await scan_host_tcp(host, ports)
            out.append(HostScan(
                host=host, open_ports=ports_found, backend="tcp-connect", error=fallback_note
            ))
        except Exception as exc:  # noqa: BLE001
            out.append(HostScan(host=host, backend="tcp-connect", error=str(exc)))
    return out
