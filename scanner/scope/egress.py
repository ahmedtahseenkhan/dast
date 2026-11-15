"""Egress policy: addresses the scanner must never be pointed at.

A DAST's core function is "fetch the URL the operator typed", which is SSRF by
design. The scope gate keeps requests on the authorized host, but nothing stops an
operator (or a caller holding an operator token) from authorizing the cloud
metadata service itself and reading the scanner's own instance credentials — and a
target whose DNS resolves to such an address gets there without naming it.

Policy, from safest to widest:

* **Always blocked** (unless ``DAST_ALLOW_PRIVATE_TARGETS`` is set): link-local
  ranges (``169.254.0.0/16``, ``fe80::/10``) and the well-known metadata endpoints
  (``169.254.169.254``, ``fd00:ec2::254``, ``168.63.129.16``, ``100.100.100.200``,
  ``metadata.google.internal`` …). No legitimate web application lives there.
* **Strict mode** (``DAST_BLOCK_PRIVATE_TARGETS=1``, for hosted or multi-tenant
  deployments): additionally loopback, RFC 1918, CGNAT and ULA ranges. Off by
  default because scanning internal applications (a staging app on the corporate
  LAN, the bundled DVWA/Juice Shop targets) is a primary use of a self-hosted DAST.
* **Override** (``DAST_ALLOW_PRIVATE_TARGETS=1``): disables both — for a scanner
  deliberately deployed to test link-local or metadata-style infrastructure.

Two entry points: :func:`egress_refusal` is synchronous and judges what is in the
URL (an IP literal, a metadata hostname). :func:`egress_refusal_resolved` also
resolves a hostname and judges every address it maps to, so ``evil.example`` with an
A record of ``169.254.169.254`` is refused too. Resolution results are cached per
process; a lookup failure is *not* a refusal (the connect will fail on its own).
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network

_LINK_LOCAL = (ip_network("169.254.0.0/16"), ip_network("fe80::/10"))
_METADATA_ADDRESSES = frozenset(
    ip_address(a)
    for a in (
        "169.254.169.254",  # AWS, GCP, Azure, OpenStack, DigitalOcean …
        "169.254.170.2",  # AWS ECS task metadata
        "fd00:ec2::254",  # AWS IMDS over IPv6
        "168.63.129.16",  # Azure wire server
        "100.100.100.200",  # Alibaba Cloud
    )
)
_METADATA_HOSTS = frozenset(
    {"metadata.google.internal", "metadata", "instance-data", "metadata.azure.internal"}
)
_PRIVATE = (
    ip_network("127.0.0.0/8"),
    ip_network("::1/128"),
    ip_network("0.0.0.0/8"),
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
    ip_network("100.64.0.0/10"),  # CGNAT
    ip_network("fc00::/7"),  # ULA
)

_RESOLVE_TIMEOUT_SECONDS = 2.0
#: host -> (addresses, loop time resolved). Entries expire after
#: :func:`_cache_ttl` seconds: without a TTL a long-lived worker kept the address a
#: host had when the worker started, through a CDN or failover change, and a restart
#: changed which edge every scan hit (scan-reproducibility V24). Expiry keeps the
#: rebinding defence intact: :func:`pinned_address` only picks addresses
#: :func:`refusal_for_address` permits, whatever the cache holds.
_resolved_cache: dict[str, tuple[tuple[str, ...], float]] = {}
_CACHE_LIMIT = 4096


def _cache_ttl() -> float:
    """``DAST_DNS_CACHE_SECONDS``, default 300 (a typical CDN record's TTL)."""
    try:
        return max(0.0, float(os.environ.get("DAST_DNS_CACHE_SECONDS", "") or 300))
    except ValueError:
        return 300.0


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _normalise_ip(addr: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
    # ::ffff:169.254.169.254 is the same place as 169.254.169.254.
    mapped = getattr(addr, "ipv4_mapped", None)
    return mapped if mapped is not None else addr


def refusal_for_address(addr: str) -> str | None:
    """Why this IP address may not be contacted, or None if it may."""
    if _flag("DAST_ALLOW_PRIVATE_TARGETS"):
        return None
    try:
        ip = _normalise_ip(ip_address(addr))
    except ValueError:
        return None
    if ip in _METADATA_ADDRESSES:
        return "cloud_metadata_endpoint"
    if any(ip in net for net in _LINK_LOCAL):
        return "link_local_address"
    if _flag("DAST_BLOCK_PRIVATE_TARGETS") and any(ip in net for net in _PRIVATE):
        return "private_address"
    return None


def egress_refusal(host: str) -> str | None:
    """Synchronous judgement on the host as written — an IP literal or a known
    metadata hostname. Returns the reason, or None when nothing forbids it."""
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        return None
    if _flag("DAST_ALLOW_PRIVATE_TARGETS"):
        return None
    if host in _METADATA_HOSTS:
        return "cloud_metadata_endpoint"
    return refusal_for_address(host)


async def _resolve(host: str) -> tuple[str, ...]:
    loop = asyncio.get_running_loop()
    cached = _resolved_cache.get(host)
    if cached is not None and loop.time() - cached[1] < _cache_ttl():
        return cached[0]
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
            timeout=_RESOLVE_TIMEOUT_SECONDS,
        )
    except Exception:  # noqa: BLE001 — NXDOMAIN, timeout, no network: not a refusal
        return ()
    addresses = tuple(sorted({str(info[4][0]) for info in infos}))
    if len(_resolved_cache) >= _CACHE_LIMIT:
        _resolved_cache.clear()
    _resolved_cache[host] = (addresses, loop.time())
    return addresses


async def egress_refusal_resolved(host: str) -> str | None:
    """:func:`egress_refusal`, then the same judgement on every address the
    hostname resolves to. ``DAST_EGRESS_RESOLVE=0`` skips resolution (test suites
    with mocked transports and fictional hosts)."""
    reason = egress_refusal(host)
    if reason is not None:
        return reason
    host = (host or "").strip().lower().rstrip(".")
    if not host or _flag("DAST_ALLOW_PRIVATE_TARGETS"):
        return None
    if not resolution_enabled():
        return None
    if is_ip_literal(host):
        return None  # a literal was already judged above
    for addr in await _resolve(host):
        reason = refusal_for_address(addr)
        if reason is not None:
            return f"{reason} (resolves to {addr})"
    return None


def resolution_enabled() -> bool:
    """Whether hostname resolution (and therefore IP pinning) is in effect.
    ``DAST_EGRESS_RESOLVE=0`` turns it off for test suites with mocked transports."""
    return os.environ.get("DAST_EGRESS_RESOLVE", "1").strip().lower() not in {
        "0", "false", "no", "off"
    }


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip().lower().strip("[]"))
    except ValueError:
        return False
    return True


async def pinned_address(host: str) -> str | None:
    """The one address the transport must connect to for ``host`` — the DNS
    rebinding defence. :func:`egress_refusal_resolved` judges what a name resolves
    to, but a second lookup at connect time could return a different (blocked)
    address; the engine's transport therefore connects to the address chosen here,
    from the same per-process cache, so there is exactly one resolution per host.

    Returns None when pinning does not apply: an IP literal (nothing to rebind),
    resolution disabled, the private-target override, or a lookup that returned
    nothing (the connect will fail on its own). Only permitted addresses are
    candidates; IPv4 is preferred for reachability. Callers judge refusals with
    :func:`egress_refusal_resolved` first, which shares the cache.
    """
    host = (host or "").strip().lower().rstrip(".")
    if not host or is_ip_literal(host) or not resolution_enabled():
        return None
    if _flag("DAST_ALLOW_PRIVATE_TARGETS"):
        return None
    allowed = [a for a in await _resolve(host) if refusal_for_address(a) is None]
    if not allowed:
        return None
    allowed.sort(key=lambda a: (":" in a, a))  # IPv4 first, then stable
    return allowed[0]


def clear_resolution_cache() -> None:
    _resolved_cache.clear()


__all__ = [
    "clear_resolution_cache",
    "egress_refusal",
    "egress_refusal_resolved",
    "is_ip_literal",
    "pinned_address",
    "refusal_for_address",
    "resolution_enabled",
]
