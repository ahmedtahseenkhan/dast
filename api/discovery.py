"""The discovery workspace: hosts found under the organisation's domains, kept and ranked.

A run looks up each root domain — the seeds an admin entered, plus (by default) the
registrable domains of every saved target and scanned host — in the public certificate
logs and DNS (recon/discovery.py), resolves each name's CNAME, and records what it
finds (storage ``discovered_hosts``). Hosts that match an exclusion are skipped; dead
names with no address and no CNAME are not recorded.

Sending the domain to the certificate logs is governed by the same switch as the
report's related-hosts lookup (api/related_hosts.py): with it off, only DNS is used.
Nothing is sent to a discovered host itself. The exposure score (reports/exposure.py)
reads DNS and what earlier scans know, so a host nobody attested to is never touched.
"""

from __future__ import annotations

import asyncio
import fnmatch
from collections.abc import Awaitable, Callable, Iterable
from datetime import datetime
from typing import Any

from scanner.scope import host_of

from . import related_hosts

SETTING_KEY = "discovery"
RUN_KEY = "discovery_run"
#: A root that takes longer than this is reported as failed, not waited on.
ROOT_TIMEOUT_S = 90.0
_CNAME_CONCURRENCY = 20


def settings(st: Any) -> dict[str, Any]:
    row = st.repo.get_setting(SETTING_KEY) or {}
    value = row.get("value") or {}
    return {
        "seeds": list(value.get("seeds") or []),
        "exclusions": list(value.get("exclusions") or []),
        "include_targets": bool(value.get("include_targets", True)),
        "updated_by": row.get("updated_by"), "updated_at": row.get("updated_at"),
    }


def save_settings(st: Any, *, seeds: list[str], exclusions: list[str],
                  include_targets: bool, actor: str) -> dict[str, Any]:
    st.repo.set_setting(SETTING_KEY, {
        "seeds": sorted({s.strip().lower().strip(".") for s in seeds if s.strip()}),
        "exclusions": sorted({e.strip().lower() for e in exclusions if e.strip()}),
        "include_targets": include_targets,
    }, updated_by=actor)
    st.audit.record("discovery.settings_changed", actor=actor, seeds=len(seeds),
                    exclusions=len(exclusions))
    return settings(st)


def run_status(st: Any) -> dict[str, Any] | None:
    row = st.repo.get_setting(RUN_KEY)
    return dict(row["value"]) if row else None


def excluded(host: str, patterns: Iterable[str]) -> bool:
    """``*.dev.example.com`` style patterns, or an exact host."""
    return any(fnmatch.fnmatch(host, p) for p in patterns)


def roots(st: Any) -> list[str]:
    """The registrable domains a run looks up: the seeds, plus those of saved targets
    and scanned hosts when ``include_targets`` is on."""
    cfg = settings(st)
    out = {s for s in cfg["seeds"] if s}
    if cfg["include_targets"]:
        urls = [t["seed_url"] for t in st.repo.list_targets()]
        urls += [d["seed_url"] for d in st.repo.list_scans() if d.get("seed_url")]
        out |= {r for r in (related_hosts.lookup_root(u) for u in urls) if r}
    return sorted(out)


async def run(
    st: Any,
    *,
    discover: Callable[..., Awaitable[Any]] | None = None,
    resolve_cname: Callable[[str], Awaitable[list[str] | None]] | None = None,
    actor: str | None = None,
) -> dict[str, Any]:
    """One discovery run over every root; records hosts and the run's outcome."""
    from datetime import UTC
    from datetime import datetime as _dt

    if discover is None:
        from recon import discover as discover  # noqa: PLC0415 — heavy import
    if resolve_cname is None:
        from recon.dns_records import resolve_cname_chain as resolve_cname
    cfg = settings(st)
    ct = bool(related_hosts.lookup_setting(st)["enabled"])
    started = _dt.now(UTC)
    status: dict[str, Any] = {"started_at": started.isoformat(), "state": "running",
                              "roots": roots(st), "certificate_logs": ct, "errors": [],
                              "hosts": 0, "new_hosts": 0, "actor": actor}
    st.repo.set_setting(RUN_KEY, status, updated_by=actor)
    known = {h["host"] for h in st.repo.list_discovered()}
    gate = asyncio.Semaphore(_CNAME_CONCURRENCY)

    async def cname_of(host: str) -> list[str]:
        async with gate:
            try:
                return list(await resolve_cname(host) or [])
            except Exception:  # noqa: BLE001 — a lookup failure is "no CNAME known"
                return []

    for root in status["roots"]:
        try:
            result = await asyncio.wait_for(
                discover(root, resolve=True, max_hosts=500, include_ct=ct),
                timeout=ROOT_TIMEOUT_S)
        except TimeoutError:
            status["errors"].append(f"{root}: no answer within {int(ROOT_TIMEOUT_S)}s")
            continue
        except Exception as exc:  # noqa: BLE001 — one root must not stop the run
            status["errors"].append(f"{root}: {type(exc).__name__}")
            continue
        status["errors"].extend(f"{root}: {e}" for e in getattr(result, "errors", []))
        hosts = [h for h in result.hosts if not excluded(h.host, cfg["exclusions"])]
        chains = await asyncio.gather(*(cname_of(h.host) for h in hosts))
        for found, chain in zip(hosts, chains, strict=True):
            if not found.addresses and not chain:
                continue  # a dead name: nothing there, nothing dangling
            st.repo.upsert_discovered(found.host, root=root, source=found.source,
                                      addresses=list(found.addresses), cname=chain)
            status["hosts"] += 1
            status["new_hosts"] += found.host not in known
            known.add(found.host)
    status.update(state="done", finished_at=_dt.now(UTC).isoformat())
    st.repo.set_setting(RUN_KEY, status, updated_by=actor)
    st.audit.record("discovery.run", actor=actor, roots=len(status["roots"]),
                    hosts=status["hosts"], new_hosts=status["new_hosts"])
    return status


def ranked(st: Any, scans: list[dict], *, now: datetime) -> list[dict[str, Any]]:
    """Every discovered host with its exposure score, highest first. ``scans`` are the
    scans the caller may see: what they found is part of the score, so a host's open
    issues count only where the caller can see them."""
    from reports.exposure import score_host
    from reports.trends import OPEN_STATUSES

    finished = [d for d in scans if d.get("status") in {"completed", "stopped"}]
    last_scan: dict[str, datetime] = {}
    for d in finished:
        host = (d.get("target") or host_of(d.get("seed_url") or "") or "").lower()
        at = d.get("finished_at") or d.get("created_at")
        if host and at is not None and (host not in last_scan or at > last_scan[host]):
            last_scan[host] = at
    targets = {(host_of(t["seed_url"]) or "").lower() for t in st.repo.list_targets()}
    open_by_host: dict[str, dict[str, int]] = {}
    for issue in st.list_issues(finished):
        if str(issue.get("status")).lower() not in OPEN_STATUSES:
            continue
        host = (host_of(issue.get("target_url") or "") or "").lower()
        sev = str(issue.get("severity")).lower()
        counts = open_by_host.setdefault(host, {})
        counts[sev] = counts.get(sev, 0) + 1
    out = []
    for row in st.repo.list_discovered():
        host = row["host"]
        exposure = score_host(
            host, addresses=row["addresses"], cname_chain=row["cname"],
            last_scanned=last_scan.get(host), open_issues=open_by_host.get(host), now=now)
        out.append({**row, **exposure.to_dict(), "is_target": host in targets,
                    "last_scanned": last_scan.get(host)})
    out.sort(key=lambda r: (-r["score"], r["host"]))
    return out
