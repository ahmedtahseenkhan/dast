"""A CycloneDX 1.5 SBOM of the components a scan observed.

This is an *observed* bill of materials: what the target showed from outside — the
server and platform it announced, the libraries in the JavaScript it served, the
packages in any lockfile it left public, the versions its headers disclosed. It is not
the application's full dependency tree; only a build-time SBOM from the source can be.
The document says so in its metadata, so it cannot be mistaken for one.

Sources, from a finished scan's report:

* ``stats["components"]`` — every package the dependency check read
  (detection/checks/dependencies.py), with an exact version and where it was read;
* ``known-vulnerable-component`` findings — a version matched to advisories (these
  also become the ``vulnerabilities`` section);
* ``server-version-disclosure`` findings — a version in a ``Server`` /
  ``X-Powered-By`` header;
* ``stats["stack"]`` — technologies recognised without a version (a framework's
  cookie, a CDN's header). CDNs are listed as services, not components.

Findings triage has closed stay in, with CycloneDX's own analysis states
(``false_positive``, ``resolved``, ``exploitable`` + ``will_not_fix``), so the SBOM
and the report agree about what is open.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

from detection.checks._components import header_components
from detection.intel.advisories import advisory_url
from detection.intel.packages import OSV_PRODUCTS

SPEC_VERSION = "1.5"
SCOPE_NOTE = (
    "Components observed from outside by a dynamic scan: what the target's responses, "
    "served JavaScript and any publicly reachable lockfiles disclosed. Not the "
    "application's complete dependency tree; a build-time SBOM from the source code is "
    "needed for that.")

#: OSV ecosystem -> purl type.
_PURL_TYPE = {"npm": "npm", "Packagist": "composer", "PyPI": "pypi", "RubyGems": "gem"}
#: Feed product -> (ecosystem, package), for findings that name a product only.
_PACKAGE_FOR_PRODUCT = {p: v for p, v in OSV_PRODUCTS.items()}
#: Stack layer -> CycloneDX component type.
_TYPE_FOR_LAYER = {"server": "application", "platform": "framework",
                   "frontend": "framework"}
#: How a package was read -> CycloneDX identity-evidence technique.
_TECHNIQUE = {"lockfile": "manifest-analysis", "script banner": "source-code-analysis",
              "source map": "source-code-analysis"}
_CLOSED_ANALYSIS = {
    "false_positive": {"state": "false_positive"},
    "fixed": {"state": "resolved"},
    "accepted_risk": {"state": "exploitable", "response": ["will_not_fix"]},
}
_RATING = {"critical", "high", "medium", "low", "info", "none", "unknown"}


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def purl(ecosystem: str, name: str, version: str | None) -> str | None:
    """The package URL for a registry package, or None outside the four registries."""
    kind = _PURL_TYPE.get(ecosystem)
    if kind is None:
        return None
    if kind == "npm" and name.startswith("@") and "/" in name:
        scope, _, pkg = name.partition("/")
        path = f"{quote(scope, safe='')}/{quote(pkg, safe='')}"
    elif kind == "composer" and "/" in name:
        vendor, _, pkg = name.partition("/")
        path = f"{quote(vendor.lower(), safe='')}/{quote(pkg.lower(), safe='')}"
    elif kind == "pypi":
        path = quote(re.sub(r"[-_.]+", "-", name.lower()), safe="")
    else:
        path = quote(name, safe="")
    return f"pkg:{kind}/{path}" + (f"@{quote(version, safe='')}" if version else "")


class _Bom:
    def __init__(self) -> None:
        self.components: dict[tuple[str, str], dict] = {}
        self.services: dict[str, dict] = {}

    def add(self, *, name: str, version: str | None, ecosystem: str | None = None,
            package: str | None = None, ctype: str = "library", technique: str = "other",
            how: str, where: list[str] | None = None, confidence: float = 0.7,
            properties: dict[str, str] | None = None) -> str:
        """Add (or merge into) a component and return its bom-ref."""
        if ecosystem is None and name in _PACKAGE_FOR_PRODUCT:
            ecosystem, package = _PACKAGE_FOR_PRODUCT[name]
        package = package or name
        key = (_norm(f"{ecosystem or ''}:{package}"), version or "")
        comp = self.components.get(key)
        if comp is None:
            ref = purl(ecosystem or "", package, version) or (
                f"component:{_norm(package)}" + (f"@{version}" if version else ""))
            comp = {"type": ctype, "bom-ref": ref, "name": package}
            if version:
                comp["version"] = version
            p = purl(ecosystem or "", package, version)
            if p:
                comp["purl"] = p
            comp["evidence"] = {"identity": {"field": "purl" if p else "name",
                                             "confidence": confidence, "methods": []},
                                "occurrences": []}
            comp["properties"] = []
            self.components[key] = comp
        identity = comp["evidence"]["identity"]
        identity["confidence"] = max(identity["confidence"], confidence)
        method = {"technique": technique, "confidence": confidence, "value": how}
        if method not in identity["methods"]:
            identity["methods"].append(method)
        for loc in where or []:
            occ = {"location": loc}
            if occ not in comp["evidence"]["occurrences"] and len(
                    comp["evidence"]["occurrences"]) < 10:
                comp["evidence"]["occurrences"].append(occ)
        for k, v in (properties or {}).items():
            prop = {"name": f"novascan:{k}", "value": v}
            if prop not in comp["properties"]:
                comp["properties"].append(prop)
        return comp["bom-ref"]

    def has_name(self, name: str) -> bool:
        n = _norm(name)
        return any(_norm(c["name"]) == n for c in self.components.values())


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()
    return datetime.now(UTC).isoformat()


def build_sbom(report: Any) -> dict:
    """The CycloneDX JSON document for ``report`` (a :class:`reports.model.ScanReport`)."""
    stats = report.stats or {}
    bom = _Bom()
    vulnerabilities: dict[str, dict] = {}

    for row in stats.get("components") or []:
        if row.get("dev") is True:
            continue  # development-only: never shipped
        vias = row.get("via") or []
        bom.add(name=row["name"], version=row.get("version"), ecosystem=row.get("ecosystem"),
                technique=_TECHNIQUE.get(vias[0] if vias else "", "other"),
                how="read from " + ", ".join(vias or ["the target"]),
                where=row.get("found_in") or [],
                confidence=0.9 if "lockfile" in vias else 0.8,
                properties={"scope": "development status not stated"}
                if row.get("dev") is None else None)

    for f in report.findings:
        ev = f.evidence or {}
        if f.check_id == "known-vulnerable-component" and ev.get("version"):
            ref = bom.add(name=ev.get("package") or ev.get("product") or "",
                          version=str(ev["version"]), ecosystem=ev.get("ecosystem"),
                          ctype="application" if f.location == "header" else "library",
                          technique="other", how="version disclosed by the target",
                          where=ev.get("affected_urls") or [f.target_url], confidence=0.7)
            _add_vulnerabilities(vulnerabilities, ref, f, ev, report)
        elif f.check_id == "server-version-disclosure":
            for product, version in header_components(ev.get("headers") or {}):
                bom.add(name=product, version=version, ctype="application",
                        technique="other", how="version in a response header",
                        where=ev.get("affected_urls") or [f.target_url], confidence=0.7)

    for tech in stats.get("stack") or []:
        label = tech.get("label") or tech.get("tech") or ""
        if not label or bom.has_name(label) or bom.has_name(tech.get("tech", "")):
            continue
        if tech.get("layer") == "cdn":
            bom.services.setdefault(label, {
                "bom-ref": f"service:{_norm(label)}", "name": label,
                "properties": [{"name": "novascan:evidence",
                                "value": "; ".join(tech.get("evidence") or [])}]})
            continue
        bom.add(name=label, version=None, ctype=_TYPE_FOR_LAYER.get(tech.get("layer"),
                                                                     "framework"),
                technique="other", how="; ".join(tech.get("evidence") or [])
                or "recognised in responses", confidence=0.5,
                properties={"version": "not disclosed"})

    host = urlsplit(report.seed_url or "").hostname or report.target or "target"
    components = sorted(bom.components.values(), key=lambda c: (c["name"].lower(),
                                                                c.get("version", "")))
    for c in components:
        if not c["properties"]:
            del c["properties"]
        if not c["evidence"]["occurrences"]:
            del c["evidence"]["occurrences"]
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'novascan:{report.scan_id}')}",
        "version": 1,
        "metadata": {
            "timestamp": _iso(report.finished_at or report.generated_at),
            "tools": {"components": [{
                "type": "application", "name": report.tool_name or "NovaScan",
                "version": report.tool_version or "0"}]},
            "component": {"type": "application", "bom-ref": "target", "name": host,
                          "externalReferences": [{"type": "website",
                                                  "url": report.seed_url}]
                          if report.seed_url else []},
            "lifecycles": [{"phase": "operations"}],
            "properties": [
                {"name": "novascan:scan_id", "value": report.scan_id},
                {"name": "novascan:scan_status", "value": report.status},
                {"name": "novascan:sbom_scope", "value": SCOPE_NOTE},
            ],
        },
        "components": components,
        "dependencies": [{"ref": "target",
                          "dependsOn": [c["bom-ref"] for c in components]}],
    }
    if not doc["metadata"]["component"]["externalReferences"]:
        del doc["metadata"]["component"]["externalReferences"]
    if bom.services:
        doc["services"] = list(bom.services.values())
    if vulnerabilities:
        doc["vulnerabilities"] = list(vulnerabilities.values())
    return doc


def _add_vulnerabilities(out: dict[str, dict], ref: str, finding: Any, ev: dict,
                         report: Any) -> None:
    details = {d.get("cve"): d for d in ev.get("cve_details") or [] if d.get("cve")}
    closed = report.closed_status(finding) if hasattr(report, "closed_status") else None
    for vid in ev.get("cves") or []:
        d = details.get(vid, {})
        vuln = out.get(vid)
        if vuln is None:
            severity = str(d.get("severity") or "unknown").lower()
            is_cve = vid.upper().startswith("CVE-")
            vuln = {
                "bom-ref": f"vuln:{vid}",
                "id": vid,
                "source": {"name": "NVD" if is_cve else "OSV", "url": advisory_url(vid)},
                "ratings": [{"severity": severity if severity in _RATING else "unknown",
                             "method": "other"}],
                "description": d.get("summary") or "",
                "affects": [],
            }
            if ev.get("fixed_in"):
                vuln["recommendation"] = (f"Upgrade {ev.get('package') or ev.get('product')}"
                                          f" to {ev['fixed_in']} or later.")
            if closed in _CLOSED_ANALYSIS:
                vuln["analysis"] = dict(_CLOSED_ANALYSIS[closed])
            out[vid] = vuln
        if {"ref": ref} not in vuln["affects"]:
            vuln["affects"].append({"ref": ref})
