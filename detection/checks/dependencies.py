"""Site check: third-party dependencies the site gives away (CWE-1035, CWE-538).

Software composition analysis from outside: the scanner has no source tree, so it
reads the dependencies off what the site serves.

1. **Exposed lockfiles and manifests** in the web root (``composer.lock``,
   ``package-lock.json``, ``yarn.lock``, ``vendor/composer/installed.json`` …). Each is
   a finding of its own (``sensitive-file-exposure``): it hands an attacker the exact
   version of every package. Its packages are then matched against advisories.
2. **The site's own JavaScript**: library banners in the scripts its pages load, the
   ``*.LICENSE.txt`` files webpack moves those banners into, and source maps, whether
   the script points at one or not (``main.js`` → ``main.js.map``). A public source map
   is reported as exposed source code; the packages it shows are matched too.

A vulnerable package is reported as ``known-vulnerable-component``, the id the header
and filename fingerprints use, with the product spelled the same way ("jQuery"), so a
library found both ways is one finding per host.

What is not reported as shipped: packages a lockfile marks development-only (build
tools, test runners). Packages whose file does not say (``yarn.lock``,
``Gemfile.lock``) are reported at Low with the advisories' own rating in the evidence:
the lockfile proves the version is installed somewhere, not that it runs in production.

Every request goes to the target through the scope-guarded prober. The advisory lookup
is a collaborator (:mod:`detection.intel.advisories`): it sends package names and
versions to OSV.dev, never the target's address.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from urllib.parse import urljoin, urlsplit

from detection.intel.advisories import (
    AdvisoryLookup,
    AdvisoryResult,
    Query,
    advisory_url,
    bundled_lookup,
)
from detection.intel.packages import product_for
from scanner.transport import HttpTransaction, Prober, ProbeRequest

from ..cvss import MINOR_EXPOSURE
from ..engine import Finding, Severity
from ..responder import is_application, same_page
from ._components import CVE_VERIFICATION_NOTE, cvss_for_band, worst_severity
from ._dependencies import (
    MANIFESTS,
    VIA_BANNER,
    VIA_LOCKFILE,
    VIA_SOURCE_MAP,
    Dependency,
    Manifest,
    SourceMap,
    app_sources,
    banner_dependencies,
    inline_source_map,
    license_file_ref,
    map_dependencies,
    map_packages,
    parse_source_map,
    source_map_ref,
)
from .base import SiteCheck
from .sensitive_files import SensitiveFilesCheck

#: Pages read for <script> tags. Scripts repeat across a site's pages; a handful of
#: distinct pages finds its bundles.
MAX_PAGES = 6
MAX_SCRIPTS = 30
MAX_LICENSE_FILES = 10
MAX_SOURCE_MAPS = 30
#: Text scanned per script / source map. Bundles past this are cut, not skipped.
MAX_SCRIPT_CHARS = 8_000_000
MAX_MAP_CHARS = 40_000_000
#: Vulnerable packages reported per host; the rest are counted on the lockfile finding.
MAX_VULNERABLE = 60

_SCRIPT_SRC = re.compile(r"<script\b[^>]*?\bsrc\s*=\s*[\"']([^\"'>\s]+)", re.I)
_MODULE_PRELOAD = re.compile(
    r"<link\b(?=[^>]*\brel\s*=\s*[\"']?modulepreload)[^>]*?\bhref\s*=\s*[\"']([^\"'>\s]+)", re.I)
_PAGE_PATH = re.compile(r"(?:/|\.(?:html?|php|aspx?|jsp|cfm))$|/[^./]*$", re.I)

_EXPOSURE_ID = "sensitive-file-exposure"
_EXPOSURE_CWE = "CWE-538"
_EXPOSURE_OWASP = "A05:2021 Security Misconfiguration"
_COMPONENT_ID = "known-vulnerable-component"
_COMPONENT_OWASP = "A06:2021 Vulnerable and Outdated Components"

_SOURCE_LABEL = {VIA_LOCKFILE: "an exposed lockfile", VIA_BANNER: "a script's licence banner",
                 VIA_SOURCE_MAP: "a source map"}


class DependencyCheck(SiteCheck):
    check_id = "dependency-analysis"
    name = "Third-party dependencies (exposed lockfiles, bundled libraries, source maps)"
    cwe = "CWE-1035"
    also_cwes = ("CWE-538", "CWE-540")
    owasp = _COMPONENT_OWASP
    severity = Severity.LOW
    cvss = MINOR_EXPOSURE

    def __init__(self, lookup: AdvisoryLookup | None = None) -> None:
        self._lookup = lookup or bundled_lookup
        #: Every package this check read, vulnerable or not, across the scan's hosts:
        #: the inventory the SBOM export lists (reports/sbom.py).
        self.observed: list[Dependency] = []

    async def scan(self, base_url: str, endpoints: list[str], prober: Prober) -> list[Finding]:
        parts = urlsplit(base_url)
        root = f"{parts.scheme}://{parts.netloc}/"
        absent = await SensitiveFilesCheck._absent_page(root, prober)
        findings: list[Finding] = []
        deps: list[Dependency] = []

        lockfile_findings: list[Finding] = []
        for manifest in MANIFESTS:
            got = await self._manifest(root, manifest, absent, prober)
            if got is not None:
                finding, found = got
                lockfile_findings.append(finding)
                deps.extend(found)
        findings.extend(lockfile_findings)

        maps: list[tuple[str, SourceMap, bool]] = []
        licences: set[str] = set()
        for script in await self._scripts(root, parts.netloc, endpoints, prober):
            deps.extend(await self._read_script(script, root, absent, prober, maps, licences))
        if maps:
            findings.append(self._source_map_finding(maps))
            for url, smap, _ in maps:
                deps.extend(map_dependencies(smap, url))

        self.observed.extend(deps)
        findings.extend(await self._vulnerable(deps, lockfile_findings))
        return findings

    # ------------------------------------------------------------ lockfiles

    async def _manifest(self, root: str, manifest: Manifest, absent: HttpTransaction | None,
                        prober: Prober) -> tuple[Finding, list[Dependency]] | None:
        url = urljoin(root, manifest.path)
        tx = await _get(prober, url)
        if tx is None or (absent is not None and same_page(absent, tx)):
            return None
        found = manifest.parse(tx.text, url)  # type: ignore[operator]
        if found is None:
            return None  # not this file: a catch-all page, an error, a different format
        dev = sum(1 for d in found if d.dev)
        names = list(dict.fromkeys(d.name for d in found))
        what = ("every installed package at its exact version" if manifest.lockfile
                else "the packages the application depends on")
        return Finding(
            check_id=_EXPOSURE_ID,
            title=f"Dependency file exposed: {manifest.path} ({manifest.label})",
            severity=Severity.LOW,
            cvss=MINOR_EXPOSURE,
            confidence=0.9,
            cwe=_EXPOSURE_CWE,
            target_url=url,
            location="path",
            method="GET",
            owasp=_EXPOSURE_OWASP,
            evidence={
                "path": manifest.path,
                "status": tx.status_code,
                "file_kind": manifest.label,
                "package_count": len(names),
                "development_only": dev,
                "packages_sample": names[:25],
                "snippet": tx.text[:160],
            },
            remediation=(
                f"Remove {manifest.path} from the web root or deny it at the web server "
                f"or CDN. It lists {what}, which tells an attacker exactly which published "
                "vulnerabilities to try. Deploy build output only, not the project root."),
            verified=True,
        ), found

    # -------------------------------------------------------------- scripts

    async def _scripts(self, root: str, netloc: str, endpoints: Sequence[str],
                       prober: Prober) -> list[str]:
        """Same-origin scripts the host's pages load, root page first."""
        pages = [root]
        for url in endpoints:
            p = urlsplit(url)
            if p.netloc == netloc and _PAGE_PATH.search(p.path or "/"):
                page = f"{p.scheme}://{p.netloc}{p.path or '/'}"
                if page not in pages:
                    pages.append(page)
        scripts: list[str] = []
        read = 0
        while pages and read < MAX_PAGES:
            page = pages.pop(0)
            read += 1
            result = await prober.send(ProbeRequest("GET", page))
            tx = result.transaction if result.ok else None
            location = (tx.response_headers.get("location") or tx.response_headers.get("Location")
                        if tx is not None and 300 <= tx.status_code < 400 else None)
            if location:
                # "/" answering with a redirect to /login is the usual shape of an
                # app behind a sign-in: the page it sends to loads the same bundles.
                target = urljoin(page, location).split("#", 1)[0]
                if urlsplit(target).netloc == netloc and target not in pages:
                    pages.insert(0, target)
                continue
            if (tx is None or tx.status_code != 200 or not is_application(tx)
                    or "<" not in (tx.text or "")[:2048]):
                continue
            for pattern in (_SCRIPT_SRC, _MODULE_PRELOAD):
                for m in pattern.finditer(tx.text):
                    src = urljoin(page, m.group(1).replace("&amp;", "&")).split("#", 1)[0]
                    if urlsplit(src).netloc == netloc and src not in scripts:
                        scripts.append(src)
        return scripts[:MAX_SCRIPTS]

    async def _read_script(self, url: str, root: str, absent: HttpTransaction | None,
                           prober: Prober, maps: list[tuple[str, SourceMap, bool]],
                           licences: set[str]) -> list[Dependency]:
        tx = await _get(prober, url)
        if tx is None or _looks_like_html(tx.text):
            return []
        text = tx.text[:MAX_SCRIPT_CHARS]
        deps = banner_dependencies(text, url)
        licence = license_file_ref(text)
        lic_url = urljoin(url, licence) if licence else ""
        if (lic_url and lic_url not in licences and len(licences) < MAX_LICENSE_FILES
                and _same_host(lic_url, root)):
            licences.add(lic_url)
            lic = await _get(prober, lic_url)
            if lic is not None and not _looks_like_html(lic.text):
                # The banners webpack extracted from this bundle ship with it.
                deps.extend(banner_dependencies(lic.text, url))
        if len(maps) < MAX_SOURCE_MAPS:
            await self._source_map(url, tx, root, absent, prober, maps)
        return deps

    async def _source_map(self, script_url: str, tx: HttpTransaction, root: str,
                          absent: HttpTransaction | None, prober: Prober,
                          maps: list[tuple[str, SourceMap, bool]]) -> None:
        ref = source_map_ref(tx.text, tx.response_headers)
        if ref is not None and ref.startswith("data:"):
            text = inline_source_map(ref)
            smap = parse_source_map(text) if text else None
            if smap is not None:
                maps.append((script_url, smap, True))
            return
        referenced = ref is not None
        map_url = urljoin(script_url, ref) if ref else _default_map_url(script_url)
        if not map_url or not _same_host(map_url, root):
            return
        if any(u == map_url for u, _, _ in maps):
            return
        got = await _get(prober, map_url)
        if got is None or (absent is not None and same_page(absent, got)):
            return
        smap = parse_source_map(got.text[:MAX_MAP_CHARS])
        if smap is not None:
            maps.append((map_url, smap, referenced))

    def _source_map_finding(self, maps: list[tuple[str, SourceMap, bool]]) -> Finding:
        app = list(dict.fromkeys(s for _, m, _ in maps for s in app_sources(m)))
        packages = list(dict.fromkeys(p for _, m, _ in maps for p in map_packages(m)))
        with_content = sum(m.with_content for _, m, _ in maps)
        unreferenced = [u for u, _, ref in maps if not ref]
        if with_content:
            title = "JavaScript source maps expose the application's original source code"
            detail = (f"{with_content} original source file(s) are readable in full, "
                      "including comments and code the minified bundle does not show.")
        else:
            title = "JavaScript source maps exposed"
            detail = "The maps list the original file names but carry no source text."
        return Finding(
            check_id=_EXPOSURE_ID,
            title=title,
            severity=Severity.LOW,
            cvss=MINOR_EXPOSURE,
            confidence=0.9,
            cwe="CWE-540",
            target_url=maps[0][0],
            location="path",
            method="GET",
            owasp=_EXPOSURE_OWASP,
            evidence={
                "source_maps": [u for u, _, _ in maps][:20],
                "map_count": len(maps),
                "served_without_reference": unreferenced[:20],
                "application_files": len(app),
                "application_files_sample": app[:20],
                "files_with_source_text": with_content,
                "packages": packages[:50],
                "package_count": len(packages),
                "detail": detail,
            },
            remediation=(
                "Do not deploy source maps to the public web server. Build without them "
                "(webpack devtool: false / hidden-source-map, Vite build.sourcemap: false "
                "or 'hidden') or upload them only to your error-tracking service, and "
                "delete any *.map files already deployed. Removing the sourceMappingURL "
                "comment alone does not help: the file is still served at its "
                "predictable name."),
            verified=True,
        )

    # --------------------------------------------------------- advisories

    async def _vulnerable(self, deps: list[Dependency],
                          lockfile_findings: list[Finding]) -> list[Finding]:
        merged: dict[Query, list[Dependency]] = {}
        for dep in deps:
            merged.setdefault((dep.ecosystem, dep.name, dep.version), []).append(dep)
        # Development-only in every file that names it, and seen nowhere it ships.
        shipped = {q: ds for q, ds in merged.items() if not all(d.dev is True for d in ds)}
        if not shipped:
            return []
        result = await self._lookup(list(shipped))
        findings = [self._component_finding(q, shipped[q], result)
                    for q in shipped if result.matches.get(q)]
        findings.sort(key=lambda f: (_RANK.get(str(f.severity), 9), f.title))
        if len(findings) > MAX_VULNERABLE:
            for f in lockfile_findings:
                f.evidence["vulnerable_packages_not_listed"] = len(findings) - MAX_VULNERABLE
            findings = findings[:MAX_VULNERABLE]
        if result.note:
            for f in lockfile_findings:
                f.evidence["advisory_lookup"] = result.note
        return findings

    def _component_finding(self, q: Query, deps: list[Dependency],
                           result: AdvisoryResult) -> Finding:
        ecosystem, package, version = q
        matches = result.matches[q]
        product = product_for(ecosystem, package)
        ranked = sorted(matches, key=lambda r: (_RANK.get(r.severity, 9), r.cve))
        advisory_band = worst_severity(ranked)
        vias = list(dict.fromkeys(d.via for d in deps))
        # Shipped: a banner or source map read it out of served code, or a lockfile
        # marks it a production dependency. Unknown: only a lockfile that does not say.
        unknown = all(d.dev is None for d in deps if d.dev is not True)
        severity = Severity.LOW if unknown else advisory_band
        fixed = result.fixed_in.get(q)
        ids = [r.cve for r in ranked]
        found_in = list(dict.fromkeys(d.origin for d in deps))
        evidence = {
            "product": product,
            "version": version,
            "ecosystem": ecosystem,
            "package": package,
            "detected_from": [_SOURCE_LABEL[v] for v in vias],
            "found_in": found_in[:10],
            "cves": ids,
            "cve_count": len(ids),
            "highest_severity": ranked[0].severity,
            "cve_details": [{"cve": r.cve, "severity": r.severity, "summary": r.summary}
                            for r in ranked[:25]],
            "critical_and_high": [r.cve for r in ranked
                                  if r.severity in ("critical", "high")][:20],
            "references": list(dict.fromkeys(
                [advisory_url(c) for c in ids[:8]] + list(ranked[0].references)[:4])),
            "feed_version": result.source,
            "advisory_source": result.source,
            "verification": CVE_VERIFICATION_NOTE if vias != [VIA_LOCKFILE] else (
                "Read from a lockfile: the version is installed, but whether the vulnerable "
                "code path is reachable in this application is not shown."),
        }
        if fixed:
            evidence["fixed_in"] = fixed
        if unknown:
            evidence["advisory_worst_severity"] = str(advisory_band)
            evidence["dev_status"] = ("The lockfile does not say whether this package is "
                                      "development-only; rated Low until confirmed.")
        worst_ids = evidence["critical_and_high"]
        target = (f"{fixed} or later" if fixed
                  else "a release that fixes the listed advisories")
        rebuild = (" Then rebuild and redeploy the front-end bundle."
                   if ecosystem == "npm" and vias != [VIA_LOCKFILE] else "")
        return Finding(
            check_id=_COMPONENT_ID,
            title=f"Known-vulnerable component: {product} {version}",
            severity=severity,
            cvss=cvss_for_band(severity),
            confidence=0.5 if unknown else 0.8,
            cwe="CWE-1035",
            target_url=found_in[0],
            location="body",
            method="GET",
            owasp=_COMPONENT_OWASP,
            evidence=evidence,
            remediation=(
                f"Upgrade {package} ({ecosystem}) from {version} to {target}. "
                f"{len(ids)} published advisor{'y affects' if len(ids) == 1 else 'ies affect'}"
                f" this version" + (f", including {', '.join(worst_ids[:3])}." if worst_ids
                                    else ".") + rebuild),
            verified=False,
        )


_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


async def _get(prober: Prober, url: str) -> HttpTransaction | None:
    result = await prober.send(ProbeRequest("GET", url))
    tx = result.transaction if result.ok else None
    if tx is None or tx.status_code != 200 or not tx.text or not is_application(tx):
        return None
    return tx


def _looks_like_html(text: str) -> bool:
    head = (text or "")[:512].lstrip().lower()
    return head.startswith(("<!doctype", "<html", "<head", "<body"))


def _same_host(url: str, root: str) -> bool:
    return urlsplit(url).netloc == urlsplit(root).netloc


def _default_map_url(script_url: str) -> str | None:
    """Where bundlers put a script's map when the script does not say: next to it."""
    path = urlsplit(script_url).path
    if not path.endswith((".js", ".mjs", ".cjs")):
        return None
    return script_url.split("?", 1)[0] + ".map"


#: Components kept in a scan's result. A lockfile can list thousands; the SBOM says
#: when the list was cut.
MAX_OBSERVED = 5000


def observed_components(engine: object) -> list[dict]:
    """The packages the engine's dependency checks read, one row per ecosystem, name
    and version, with every place each was read from. Empty for an engine without
    one (a passive-only scan)."""
    rows: dict[tuple[str, str, str], dict] = {}
    for check in getattr(engine, "site_checks", []) or []:
        for dep in getattr(check, "observed", None) or []:
            row = rows.setdefault(dep.key, {
                "ecosystem": dep.ecosystem, "name": dep.name, "version": dep.version,
                "dev": dep.dev, "via": [], "found_in": []})
            if dep.via not in row["via"]:
                row["via"].append(dep.via)
            if dep.origin not in row["found_in"] and len(row["found_in"]) < 10:
                row["found_in"].append(dep.origin)
            # Shipped anywhere beats development-only somewhere.
            if dep.dev is False or (dep.dev is None and row["dev"] is True):
                row["dev"] = dep.dev
    return list(rows.values())[:MAX_OBSERVED]
