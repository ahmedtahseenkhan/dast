"""Technology inventory across targets: what runs where, and which of it is outdated.

Each scan already records the stack it saw (``scanner/stack.py``: server, CDN,
platform, frontend, each with the evidence that named it) and files a
``known-vulnerable-component`` finding for every product version the CVE feed
matches. This folds the newest scan of each host into one row per technology:
the hosts that run it, the versions observed, and how many of those hosts run a
version with known CVEs.

Honesty rules, the same as the reports:

* A version is only shown where a response disclosed it. A technology seen without
  a version (a cookie name, a page marker) has no version, not "unknown = old".
* "Outdated" means the feed matched the disclosed version and the finding is still
  open. A distribution build (``Apache/2.4.58 (Ubuntu)``) is **unconfirmed**, not
  outdated: distributions backport fixes without changing the number.
* A host's newest scan is the one read. Older scans would report software the host
  has since upgraded.

Pure: rows in, rows out. The API picks the scans and the triage state.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
#: Component product names (detection/checks/_components.py, known_components.py)
#: that differ from the stack's technology id or label.
_ALIASES = {"iis": "iis", "aspnetmvc": "aspnet", "reactdom": "react", "angularjs": "angular"}
_COMPONENT_CHECK = "known-vulnerable-component"
_DISCLOSURE_CHECK = "server-version-disclosure"


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


@dataclass
class HostScan:
    """The newest scan of one host, as the inventory needs it."""

    host: str
    scan_id: str
    scanned_at: str | None
    #: ``scanner.stack.DetectedTech.to_dict()`` rows: tech, label, layer, evidence.
    stack: list[dict]
    #: The scan's findings that are not closed by triage (fixed, false positive,
    #: accepted risk). Anything with ``check_id``, ``severity``, ``evidence``.
    findings: list[Any]
    #: Open issues on this host by severity, for "issues on hosts running X".
    open_counts: Mapping[str, int] = field(default_factory=dict)


@dataclass
class _HostRow:
    host: str
    scan_id: str
    scanned_at: str | None
    evidence: list[str] = field(default_factory=list)
    versions: list[str] = field(default_factory=list)
    #: "outdated" (feed match, upstream build), "unconfirmed" (distribution build),
    #: or None (no match, or no version disclosed).
    status: str | None = None
    cves: int = 0
    worst: str | None = None
    open_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host, "scan_id": self.scan_id, "scanned_at": self.scanned_at,
            "evidence": self.evidence, "versions": self.versions, "status": self.status,
            "cves": self.cves, "worst": self.worst, "open_counts": self.open_counts,
        }


def _components(findings: Iterable[Any]) -> list[dict]:
    """(product, version, status, cves, worst) for every disclosed component."""
    out: list[dict] = []
    for f in findings:
        ev = getattr(f, "evidence", None) or {}
        if f.check_id == _COMPONENT_CHECK and ev.get("product") and ev.get("version"):
            unconfirmed = "upstream_worst_severity" in ev
            worst = str(ev.get("upstream_worst_severity") or f.severity).lower()
            out.append({
                "product": str(ev["product"]), "version": str(ev["version"]),
                "status": "unconfirmed" if unconfirmed else "outdated",
                "cves": len(ev.get("cves") or []), "worst": worst,
            })
        elif f.check_id == _DISCLOSURE_CHECK:
            # "nginx 1.24.0" strings, present only when the feed matched; the
            # component finding carries the verdict, this only adds the version.
            for item in ev.get("components") or []:
                product, _, version = str(item).rpartition(" ")
                if product and version:
                    out.append({"product": product, "version": version, "status": None,
                                "cves": 0, "worst": None})
    return out


def _worse(a: str | None, b: str | None) -> str | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if _SEV_ORDER.get(a, 9) <= _SEV_ORDER.get(b, 9) else b


_STATUS_RANK = {"outdated": 0, "unconfirmed": 1, None: 2}


def build_inventory(hosts: Iterable[HostScan]) -> list[dict[str, Any]]:
    """One row per technology, most-exposed first: outdated hosts, then host count."""
    techs: dict[str, dict[str, Any]] = {}

    def entry(key: str, label: str, layer: str) -> dict[str, Any]:
        return techs.setdefault(key, {"tech": key, "label": label, "layer": layer, "hosts": {}})

    for h in hosts:
        index: dict[str, str] = {}
        for t in h.stack or []:
            key = str(t.get("tech") or _norm(t.get("label", "")))
            if not key:
                continue
            e = entry(key, str(t.get("label") or key), str(t.get("layer") or "other"))
            row = e["hosts"].setdefault(h.host, _HostRow(h.host, h.scan_id, h.scanned_at,
                                                         open_counts=dict(h.open_counts)))
            row.evidence = list(dict.fromkeys([*row.evidence, *(t.get("evidence") or [])]))
            index[_norm(key)] = key
            index[_norm(str(t.get("label") or ""))] = key
        for c in _components(h.findings):
            n = _norm(c["product"])
            key = index.get(_ALIASES.get(n, n)) or index.get(n)
            if key is None:
                # A library the stack detector does not name (jQuery, lodash…).
                key = _ALIASES.get(n, n)
                e = entry(key, c["product"], "library")
                index[n] = key
            e = techs[key]
            row = e["hosts"].setdefault(h.host, _HostRow(h.host, h.scan_id, h.scanned_at,
                                                         open_counts=dict(h.open_counts)))
            if c["version"] not in row.versions:
                row.versions.append(c["version"])
            if _STATUS_RANK[c["status"]] < _STATUS_RANK[row.status]:
                row.status = c["status"]
            row.cves = max(row.cves, c["cves"])
            row.worst = _worse(row.worst, c["worst"])

    out: list[dict[str, Any]] = []
    for e in techs.values():
        rows = sorted(e["hosts"].values(), key=lambda r: (_STATUS_RANK[r.status], r.host))
        versions = sorted({v for r in rows for v in r.versions})
        open_counts: dict[str, int] = {}
        for r in rows:
            for sev, n in r.open_counts.items():
                open_counts[sev] = open_counts.get(sev, 0) + int(n or 0)
        worst = None
        for r in rows:
            worst = _worse(worst, r.worst)
        out.append({
            "tech": e["tech"], "label": e["label"], "layer": e["layer"],
            "host_count": len(rows),
            "outdated_hosts": sum(r.status == "outdated" for r in rows),
            "unconfirmed_hosts": sum(r.status == "unconfirmed" for r in rows),
            "versions": versions, "worst": worst, "open_counts": open_counts,
            "hosts": [r.to_dict() for r in rows],
        })
    out.sort(key=lambda t: (-t["outdated_hosts"], -t["unconfirmed_hosts"], -t["host_count"],
                            t["label"].lower()))
    return out
