"""Asset discovery — find the hosts an engagement actually needs to cover.

A DAST run is only as complete as its target list, and clients rarely have an accurate
inventory. This module builds one from **passive** sources first (certificate
transparency logs are public records, so enumerating them never touches the client's
infrastructure), then optionally resolves each candidate over DNS to see which are
live.

Nothing here probes an application. Discovered hosts are *candidates*: they are
reported, and must still pass :class:`recon.guard.ReconGuard` before any active scan.

Sources
-------
* **crt.sh** — certificate transparency. Every publicly-trusted TLS certificate is
  logged, so subdomains that were ever issued a certificate are discoverable. This is
  the highest-yield passive source and requires no API key.
* **DNS resolution** — confirms which candidates currently resolve, and to what, so a
  long-decommissioned name is not carried into the scan list.
* **Certificate organisation** (``fetch_crtsh_organisation``) — certificates whose
  subject names the organisation (OV/EV certificates carry it). Finds hosts under
  *other* domains the organisation owns, which a per-domain search never sees.
* **Reverse DNS** (``reverse_names``) — the PTR names of a discovered host's addresses.
  DNS only: no third-party "reverse IP" service is asked, since it would be sent the
  organisation's addresses and mostly answers with strangers on shared hosting.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field

import httpx

_CRTSH_URL = "https://crt.sh/"
_CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
_WILDCARD = re.compile(r"^\*\.")
_VALID_HOST = re.compile(r"^[a-z0-9]([a-z0-9\-_.]*[a-z0-9])?$")

# Names worth probing over DNS when CT sources are unavailable or incomplete. DNS
# lookups do not touch the client's web infrastructure, so this stays passive.
COMMON_SUBDOMAINS: tuple[str, ...] = (
    "www", "api", "app", "admin", "portal", "dev", "test", "staging", "stage", "uat",
    "qa", "demo", "beta", "mail", "webmail", "smtp", "imap", "vpn", "remote", "git",
    "gitlab", "jenkins", "ci", "jira", "confluence", "grafana", "kibana", "prometheus",
    "db", "database", "mysql", "postgres", "redis", "backup", "files", "ftp", "sftp",
    "cdn", "static", "assets", "img", "media", "shop", "store", "pay", "payment",
    "login", "auth", "sso", "id", "account", "accounts", "dashboard", "internal",
    "intranet", "support", "help", "docs", "status", "monitor", "legacy", "old",
)


@dataclass(frozen=True)
class DiscoveredHost:
    """A candidate asset. ``addresses`` is empty until/unless DNS resolution ran."""

    host: str
    source: str
    addresses: tuple[str, ...] = ()
    resolves: bool | None = None  # None = not checked

    @property
    def is_live(self) -> bool:
        return bool(self.addresses)


@dataclass
class DiscoveryResult:
    root: str
    hosts: list[DiscoveredHost] = field(default_factory=list)
    sources_used: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def live_hosts(self) -> list[str]:
        return [h.host for h in self.hosts if h.is_live]

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "sources_used": self.sources_used,
            "errors": self.errors,
            "total": len(self.hosts),
            "live": len(self.live_hosts),
            "hosts": [
                {
                    "host": h.host,
                    "source": h.source,
                    "addresses": list(h.addresses),
                    "resolves": h.resolves,
                }
                for h in self.hosts
            ],
        }


def normalise_hosts(raw_names: list[str], root: str) -> list[str]:
    """Clean CT-log name values into scannable hostnames.

    CT entries arrive newline-joined, sometimes wildcarded, sometimes with unrelated
    SAN entries. Wildcards are stripped (``*.x.com`` → ``x.com``) and anything outside
    the requested root is dropped, so discovery cannot silently wander to another
    organisation's domain.
    """
    root = root.strip().lower().lstrip(".")
    out: set[str] = set()
    for raw in raw_names:
        for candidate in str(raw).split("\n"):
            host = _WILDCARD.sub("", candidate.strip().lower().rstrip("."))
            if not host or not _VALID_HOST.match(host):
                continue
            if host == root or host.endswith("." + root):
                out.add(host)
    return sorted(out)


async def fetch_crtsh(root: str, *, timeout: float = 30.0) -> list[str]:
    """Query crt.sh certificate transparency for names certified under ``root``."""
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(
            _CRTSH_URL,
            params={"q": f"%.{root}", "output": "json"},
            headers={"user-agent": "NovaScan-recon"},
        )
        resp.raise_for_status()
        entries = resp.json() or []
    names: list[str] = []
    for entry in entries:
        if isinstance(entry, dict):
            for key in ("name_value", "common_name"):
                value = entry.get(key)
                if value:
                    names.append(str(value))
    return names


async def fetch_certspotter(root: str, *, timeout: float = 30.0) -> list[str]:
    """Query Cert Spotter — a second CT source.

    crt.sh is frequently overloaded; relying on it alone makes discovery
    unpredictable, and silently returning fewer assets is the worst failure mode for
    an inventory tool.
    """
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(
            _CERTSPOTTER_URL,
            params={
                "domain": root,
                "include_subdomains": "true",
                "expand": "dns_names",
            },
            headers={"user-agent": "NovaScan-recon"},
        )
        resp.raise_for_status()
        entries = resp.json() or []
    names: list[str] = []
    for entry in entries:
        if isinstance(entry, dict):
            names.extend(str(n) for n in entry.get("dns_names", []) or [])
    return names


async def probe_common_subdomains(
    root: str, *, names: tuple[str, ...] = COMMON_SUBDOMAINS, concurrency: int = 30
) -> list[str]:
    """Resolve a wordlist of common subdomains under ``root``.

    A DNS-only fallback that works when the CT services are down or slow, and catches
    internal-looking names that were never issued a public certificate.
    """
    semaphore = asyncio.Semaphore(concurrency)

    async def _one(label: str) -> str | None:
        host = f"{label}.{root}"
        async with semaphore:
            return host if await resolve_host(host) else None

    found = await asyncio.gather(*(_one(label) for label in names))
    return sorted([h for h in found if h])


async def resolve_host(host: str, *, timeout: float = 5.0) -> tuple[str, ...]:
    """Resolve a hostname to its A/AAAA addresses. Empty tuple if it does not resolve."""
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, proto=6), timeout=timeout  # proto 6 = TCP
        )
    except (TimeoutError, OSError, UnicodeError):
        return ()
    addresses = {info[4][0] for info in infos if info[4]}
    return tuple(sorted(addresses))


async def discover(
    root: str,
    *,
    resolve: bool = True,
    max_hosts: int = 500,
    concurrency: int = 20,
    include_ct: bool = True,
    include_dns_wordlist: bool = True,
) -> DiscoveryResult:
    """Enumerate candidate hosts under ``root`` from passive sources.

    ``max_hosts`` bounds the result so a large estate cannot produce an unbounded scan
    list; the cap being hit is reported in ``errors`` rather than silently truncating.
    """
    root = root.strip().lower().lstrip(".").rstrip(".")
    result = DiscoveryResult(root=root)
    candidates: dict[str, str] = {root: "seed"}

    if include_ct:
        # Query both CT sources concurrently: crt.sh has the deepest history but is
        # often slow/overloaded, Cert Spotter is faster but returns less. Whatever
        # each returns is merged; a failure of one is recorded, not fatal.
        ct_sources = (
            ("certificate-transparency (crt.sh)", fetch_crtsh(root)),
            ("certificate-transparency (certspotter)", fetch_certspotter(root)),
        )
        outcomes = await asyncio.gather(
            *(coro for _, coro in ct_sources), return_exceptions=True
        )
        for (label, _), outcome in zip(ct_sources, outcomes, strict=True):
            if isinstance(outcome, BaseException):
                result.errors.append(f"{label} failed: {type(outcome).__name__}")
                continue
            for host in normalise_hosts(list(outcome), root):
                candidates.setdefault(host, label)
            result.sources_used.append(label)

    if include_dns_wordlist:
        try:
            for host in await probe_common_subdomains(root):
                candidates.setdefault(host, "dns-wordlist")
            result.sources_used.append("dns-wordlist")
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"dns-wordlist probe failed: {type(exc).__name__}")

    ordered = sorted(candidates)
    if len(ordered) > max_hosts:
        result.errors.append(
            f"discovered {len(ordered)} hosts; truncated to the first {max_hosts}"
        )
        ordered = ordered[:max_hosts]

    if not resolve:
        result.hosts = [DiscoveredHost(host=h, source=candidates[h]) for h in ordered]
        return result

    result.sources_used.append("dns-resolution")
    semaphore = asyncio.Semaphore(concurrency)

    async def _one(host: str) -> DiscoveredHost:
        async with semaphore:
            addresses = await resolve_host(host)
        return DiscoveredHost(
            host=host, source=candidates[host], addresses=addresses, resolves=bool(addresses)
        )

    result.hosts = list(await asyncio.gather(*(_one(h) for h in ordered)))
    return result


async def fetch_crtsh_organisation(organisation: str, *, timeout: float = 30.0) -> list[str]:
    """Names on certificates whose subject organisation is ``organisation`` (crt.sh's
    ``O=`` search). Wildcards and malformed names are dropped; any domain is kept."""
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(
            _CRTSH_URL,
            params={"O": organisation, "output": "json"},
            headers={"user-agent": "NovaScan-recon"},
        )
        resp.raise_for_status()
        entries = resp.json() or []
    out: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for key in ("name_value", "common_name"):
            for raw in str(entry.get(key) or "").splitlines():
                host = _WILDCARD.sub("", raw.strip().lower()).rstrip(".")
                if host and "." in host and _VALID_HOST.match(host):
                    out.add(host)
    return sorted(out)


async def reverse_names(address: str, *, timeout: float = 5.0) -> list[str]:
    """The PTR names of ``address``, lower-case, without the trailing dot. ``[]`` when
    there are none or the lookup failed. DNS only. Never raises."""
    try:
        import dns.asyncresolver  # lazy: soft dependency
        import dns.reversename
    except ImportError:
        return []
    try:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = timeout
        answer = await resolver.resolve(dns.reversename.from_address(address), "PTR")
    except Exception:  # noqa: BLE001 — no PTR, timeout, a malformed address: nothing known
        return []
    return sorted({str(r.target).rstrip(".").lower() for r in answer})

