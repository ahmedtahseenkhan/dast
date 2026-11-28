"""Related hosts seen but not tested.

A scan reaches only its target and the addresses named for it. That is the right
default — the scope is what was authorized — but it leaves a blind spot the report
must state plainly: the other hosts of the same domain. In a client engagement
(2026-11-28) a second vendor found a critical SQL injection on a subdomain, a host the
public site never links to; nothing in our report said it existed, so the client read
the two reports as disagreeing about the same scope.

After a scan of a domain name this lists the target's sibling hosts that were not part
of the scan, from two sources:

  * **linked pages** — origins of the same site the crawled pages linked to (already
    recorded by the crawl as ``linked_origins_skipped``);
  * **public certificate logs and DNS** — :func:`recon.discover` (crt.sh, Cert Spotter,
    and DNS lookups of common names), keeping only hosts that resolve today.

Listing a host tests nothing on it; it only tells the reader where the scan stopped.

The certificate-log lookup sends the target's registrable domain to those public
services. It is on by default (product decision, 2026-11-28) and an admin can turn it
off in Settings — or a deployment with ``DAST_RELATED_HOST_LOOKUP=0`` — for clients
whose policy forbids third-party lookups. IP addresses, ``localhost`` and names with
no registrable domain are never looked up.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable, Iterable
from typing import Any
from urllib.parse import urlsplit

SETTING_KEY = "related_hosts"
ENV = "DAST_RELATED_HOST_LOOKUP"
#: A cap on what a report lists; a large estate says how many more there were.
MAX_LISTED = 50
#: crt.sh is often slow; the scan never waits on it for longer than this.
LOOKUP_TIMEOUT_SECONDS = 45.0

SOURCE_LINKED = "linked from the scanned pages"
SOURCE_CT = "public certificate logs"
SOURCE_DNS = "DNS (common host name)"


def _env_enabled() -> bool | None:
    raw = os.environ.get(ENV, "").strip().lower()
    if raw in {"0", "false", "no", "off"}:
        return False
    if raw in {"1", "true", "yes", "on"}:
        return True
    return None


def lookup_setting(st: Any) -> dict[str, Any]:
    """``{"enabled": bool, "source": "settings" | "env" | "default"}``. A stored
    setting wins over the environment, which wins over the default (on)."""
    try:
        row = st.repo.get_setting(SETTING_KEY)
    except Exception:  # noqa: BLE001 — no settings table: env or default
        row = None
    stored = (row or {}).get("value") or {}
    if isinstance(stored.get("lookup_enabled"), bool):
        return {"enabled": stored["lookup_enabled"], "source": "settings"}
    env = _env_enabled()
    if env is not None:
        return {"enabled": env, "source": "env"}
    return {"enabled": True, "source": "default"}


def lookup_root(seed_url: str) -> str:
    """The registrable domain to look up for ``seed_url``, or ``""`` when there is
    nothing to look up: an IP address, ``localhost``, a single label, a public suffix."""
    from recon.psl import registrable_domain

    host = (urlsplit(seed_url).hostname or "").lower()
    if not host or host == "localhost" or host.endswith(".localhost"):
        return ""
    return registrable_domain(host)


def _host(origin_or_host: str) -> str:
    if "://" in origin_or_host:
        return (urlsplit(origin_or_host).hostname or "").lower()
    return origin_or_host.strip().lower().rstrip(".")


def _source_label(source: str) -> str:
    if source.startswith("certificate-transparency"):
        return SOURCE_CT
    if source == "dns-wordlist":
        return SOURCE_DNS
    return source


DiscoverFn = Callable[..., Awaitable[Any]]


async def lookup(
    seed_url: str,
    *,
    enabled: bool,
    discover: DiscoverFn | None = None,
    timeout: float = LOOKUP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Look up the target domain's live hosts. Started when the scan starts, so the
    certificate logs answer while the crawl runs; :func:`assemble` reads it at the end.

    ``{"root", "status": "done" | "partial: …" | "off" | "not applicable" | "failed: …",
       "hosts": [(host, source label, addresses)]}``. Never raises."""
    root = lookup_root(seed_url)
    if not root:
        return {"root": "", "status": "not applicable", "hosts": []}
    if not enabled:
        return {"root": root, "status": "off", "hosts": []}
    if discover is None:
        from recon import discover as discover  # noqa: PLC0415 — heavy import
    try:
        result = await asyncio.wait_for(
            discover(root, resolve=True, max_hosts=500), timeout=timeout)
    except TimeoutError:
        return {"root": root, "hosts": [],
                "status": f"failed: no answer from the certificate logs within {int(timeout)}s"}
    except Exception as exc:  # noqa: BLE001 — never fail a scan over a listing
        return {"root": root, "status": f"failed: {type(exc).__name__}", "hosts": []}
    hosts = [(h.host, _source_label(h.source), list(h.addresses))
             for h in result.hosts if h.is_live]  # a dead name is not a host to test
    ct_failed = [e for e in result.errors if "certificate-transparency" in e]
    return {"root": root, "hosts": hosts,
            "status": "done" if not ct_failed else "partial: " + "; ".join(ct_failed)}


def assemble(
    scanned_hosts: Iterable[str],
    linked_origins: Iterable[str],
    looked_up: dict[str, Any],
) -> dict[str, Any]:
    """The hosts of the target's domain this scan did not test.

    ``{"root", "lookup", "hosts": [{"host", "sources", "addresses"}], "more"}``, linked
    hosts first (the app itself points at them), then by name."""
    scanned = {_host(h) for h in scanned_hosts if h}
    found: dict[str, dict[str, Any]] = {}

    def add(host: str, source: str, addresses: Iterable[str] = ()) -> None:
        host = _host(host)
        if not host or host in scanned:
            return
        entry = found.setdefault(host, {"host": host, "sources": [], "addresses": []})
        if source not in entry["sources"]:
            entry["sources"].append(source)
        for a in addresses:
            if a not in entry["addresses"]:
                entry["addresses"].append(a)

    for origin in linked_origins:
        add(origin, SOURCE_LINKED)
    for host, source, addresses in looked_up.get("hosts", []):
        add(host, source, addresses)
    ordered = sorted(found.values(),
                     key=lambda e: (SOURCE_LINKED not in e["sources"], e["host"]))
    return {"root": looked_up.get("root", ""), "lookup": looked_up.get("status", ""),
            "hosts": ordered[:MAX_LISTED], "more": max(0, len(ordered) - MAX_LISTED)}
