"""Reading third-party dependencies off what a site serves. Pure: no I/O.

Three sources, each a different kind of evidence:

* **Lockfiles and manifests** left in the web root (``composer.lock``,
  ``package-lock.json``, ``yarn.lock``, ``vendor/composer/installed.json`` …). A
  lockfile names every installed package at its exact version, and most say which are
  development-only. Each parser returns None for text that is not that file, so a
  catch-all 200 page never parses as one.
* **Licence banners** in JavaScript. Minifiers keep ``/*!`` and ``@license`` comments,
  and libraries put their name and version there (``/*! jQuery v3.4.1``). webpack moves
  them to a ``main.js.LICENSE.txt`` next to the bundle and leaves a pointer to it. The
  banner list is curated: a generic "name vN" rule would read version strings out of
  unrelated comments, so every entry below is a library's own banner wording.
* **Source maps**, which list the original files a bundle was built from, including
  ``node_modules/<package>/…`` paths, and usually carry their full source text.

A ``Dependency`` records where it was read and whether it is development-only, which
decides whether it can be reported as shipped to production at all.
"""

from __future__ import annotations

import base64
import json
import re
import tomllib
from dataclasses import dataclass
from urllib.parse import unquote

NPM = "npm"
PACKAGIST = "Packagist"
PYPI = "PyPI"
RUBYGEMS = "RubyGems"

#: How a dependency was read; it sets the finding's wording and confidence.
VIA_LOCKFILE = "lockfile"
VIA_BANNER = "script banner"
VIA_SOURCE_MAP = "source map"


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    #: True: the file marks it development-only (never shipped). False: marked as a
    #: production dependency. None: the file does not say (yarn.lock, Gemfile.lock).
    dev: bool | None
    via: str
    #: The URL it was read from (the lockfile, the script, the source map).
    origin: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name.lower(), self.version)


_EXACT = re.compile(r"^v?(\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?)$")


def exact_version(raw: object) -> str | None:
    """``raw`` as a version when it names exactly one release (``1.2.3``, ``v1.2.3``,
    ``==1.2.3``); None for ranges, branches (``dev-main``) and anything else."""
    if not isinstance(raw, str):
        return None
    m = _EXACT.match(raw.strip().removeprefix("=="))
    return m.group(1) if m else None


def _json(text: str) -> object | None:
    if not text or text.lstrip()[:1] not in "{[":
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


# ------------------------------------------------------------------ manifests


def parse_package_json(text: str, origin: str) -> list[Dependency] | None:
    """npm ``package.json``: declared ranges, so only exact pins are versions."""
    doc = _json(text)
    if not isinstance(doc, dict):
        return None
    sections = {k: doc.get(k) for k in ("dependencies", "devDependencies")}
    if not any(isinstance(v, dict) for v in sections.values()):
        return None
    out = []
    for section, deps in sections.items():
        for name, spec in (deps or {}).items() if isinstance(deps, dict) else ():
            version = exact_version(spec)
            if version:
                out.append(Dependency(NPM, name, version, section == "devDependencies",
                                      VIA_LOCKFILE, origin))
    return out


def parse_package_lock(text: str, origin: str) -> list[Dependency] | None:
    """``package-lock.json`` / ``npm-shrinkwrap.json``, lockfile versions 1–3."""
    doc = _json(text)
    if not isinstance(doc, dict) or "lockfileVersion" not in doc:
        return None
    out: list[Dependency] = []
    packages = doc.get("packages")
    if isinstance(packages, dict):  # v2, v3
        for path, meta in packages.items():
            if not path or "node_modules/" not in path or not isinstance(meta, dict):
                continue
            version = exact_version(meta.get("version"))
            if version and not meta.get("link"):
                name = path.rsplit("node_modules/", 1)[1]
                out.append(Dependency(NPM, name, version, bool(meta.get("dev")),
                                      VIA_LOCKFILE, origin))
        return out

    def walk(deps: object) -> None:  # v1: nested "dependencies"
        if not isinstance(deps, dict):
            return
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = exact_version(meta.get("version"))
            if version:
                out.append(Dependency(NPM, name, version, bool(meta.get("dev")),
                                      VIA_LOCKFILE, origin))
            walk(meta.get("dependencies"))

    walk(doc.get("dependencies"))
    return out


_YARN_HEADER = re.compile(r'^(?!\s)("?)(@?[^@\s"]+)@[^\n]*:\s*$')
_YARN_VERSION = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?\s*$')


def parse_yarn_lock(text: str, origin: str) -> list[Dependency] | None:
    """``yarn.lock``, classic (v1) and Berry. Neither says which packages are dev-only."""
    if "yarn lockfile" not in text[:400] and "__metadata:" not in text[:2000]:
        return None
    out: list[Dependency] = []
    name: str | None = None
    for line in text.splitlines():
        header = _YARN_HEADER.match(line)
        if header:
            name = header.group(2)
            continue
        m = _YARN_VERSION.match(line) if name else None
        if m and name:
            version = exact_version(m.group(1))
            if version:
                out.append(Dependency(NPM, name, version, None, VIA_LOCKFILE, origin))
            name = None
    return out


_PNPM_ENTRY = re.compile(
    r"^  ['\"]?/?(@?[^@\s/'\"():]+(?:/[^@\s/'\"():]+)?)[@/](\d[^\s:('\"_]*)")


def parse_pnpm_lock(text: str, origin: str) -> list[Dependency] | None:
    """``pnpm-lock.yaml``: package keys carry name and version; ``dev:`` when present."""
    if not text.startswith("lockfileVersion"):
        return None
    out: list[Dependency] = []
    in_packages = False
    current: list = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.startswith(" "):
            in_packages = line.rstrip() in ("packages:", "snapshots:")
            continue
        if not in_packages:
            continue
        m = _PNPM_ENTRY.match(line)
        if m:
            version = exact_version(m.group(2))
            current = [m.group(1), version, None] if version else []
            if current:
                out.append(Dependency(NPM, current[0], current[1], None, VIA_LOCKFILE, origin))
            continue
        flag = re.match(r"^\s{4}dev:\s*(true|false)", line)
        if flag and current and out:
            last = out[-1]
            out[-1] = Dependency(last.ecosystem, last.name, last.version,
                                 flag.group(1) == "true", last.via, last.origin)
    return list(dict.fromkeys(out))


def _composer_packages(entries: object, dev: bool, origin: str,
                       dev_names: frozenset[str] = frozenset()) -> list[Dependency]:
    out = []
    for pkg in entries if isinstance(entries, list) else ():
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
            continue
        version = exact_version(pkg.get("version"))
        if version:
            out.append(Dependency(PACKAGIST, pkg["name"], version,
                                  dev or pkg["name"] in dev_names, VIA_LOCKFILE, origin))
    return out


def parse_composer_lock(text: str, origin: str) -> list[Dependency] | None:
    doc = _json(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("packages"), list):
        return None
    return (_composer_packages(doc.get("packages"), False, origin)
            + _composer_packages(doc.get("packages-dev"), True, origin))


def parse_composer_installed(text: str, origin: str) -> list[Dependency] | None:
    """``vendor/composer/installed.json``: the vendor directory itself is served."""
    doc = _json(text)
    if isinstance(doc, list):
        return _composer_packages(doc, False, origin) or None
    if not isinstance(doc, dict) or not isinstance(doc.get("packages"), list):
        return None
    dev_names = frozenset(n for n in doc.get("dev-package-names") or [] if isinstance(n, str))
    return _composer_packages(doc["packages"], False, origin, dev_names)


def parse_composer_json(text: str, origin: str) -> list[Dependency] | None:
    doc = _json(text)
    if not isinstance(doc, dict) or not any(
            isinstance(doc.get(k), dict) for k in ("require", "require-dev")):
        return None
    out = []
    for section in ("require", "require-dev"):
        for name, spec in (doc.get(section) or {}).items():
            version = exact_version(spec)
            if version and "/" in name:
                out.append(Dependency(PACKAGIST, name, version, section == "require-dev",
                                      VIA_LOCKFILE, origin))
    return out


_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)")


def parse_requirements(text: str, origin: str) -> list[Dependency] | None:
    """``requirements.txt``: only ``name==version`` pins. Every non-blank line must
    look like a requirement, so an HTML page or prose never parses as one."""
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-", "--")):
            continue
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._\[\],-]*\s*(?:[=<>!~]=|[<>]|@|;|$)", line):
            return None
        m = _REQUIREMENT.match(line)
        version = exact_version(m.group(2)) if m else None
        if m and version:
            out.append(Dependency(PYPI, m.group(1), version, False, VIA_LOCKFILE, origin))
    return out or None


def parse_pipfile_lock(text: str, origin: str) -> list[Dependency] | None:
    doc = _json(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("default"), dict):
        return None
    out = []
    for section, dev in (("default", False), ("develop", True)):
        for name, meta in (doc.get(section) or {}).items():
            version = exact_version(meta.get("version")) if isinstance(meta, dict) else None
            if version:
                out.append(Dependency(PYPI, name, version, dev, VIA_LOCKFILE, origin))
    return out


def parse_poetry_lock(text: str, origin: str) -> list[Dependency] | None:
    if "[[package]]" not in text:
        return None
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None
    out = []
    for pkg in doc.get("package") or []:
        version = exact_version(pkg.get("version")) if isinstance(pkg, dict) else None
        if version and isinstance(pkg.get("name"), str):
            category = pkg.get("category")
            dev = None if category is None else category == "dev"
            out.append(Dependency(PYPI, pkg["name"], version, dev, VIA_LOCKFILE, origin))
    return out


_GEM_SPEC = re.compile(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)\s*$")


def parse_gemfile_lock(text: str, origin: str) -> list[Dependency] | None:
    if "\n  specs:" not in text or not re.search(r"(?m)^(GEM|GIT|PATH)$", text):
        return None
    out = []
    for line in text.splitlines():
        m = _GEM_SPEC.match(line)
        if m:
            version = exact_version(m.group(2).split("-")[0])  # 1.13.10-x86_64-linux
            if version:
                out.append(Dependency(RUBYGEMS, m.group(1), version, None, VIA_LOCKFILE, origin))
    return out


@dataclass(frozen=True)
class Manifest:
    path: str
    #: What the file is, for the finding's title.
    label: str
    parse: object  # (text, origin) -> list[Dependency] | None
    #: A lockfile pins every installed package; a manifest declares ranges.
    lockfile: bool = True


MANIFESTS: tuple[Manifest, ...] = (
    Manifest("package.json", "npm package manifest", parse_package_json, lockfile=False),
    Manifest("package-lock.json", "npm lockfile", parse_package_lock),
    Manifest("npm-shrinkwrap.json", "npm lockfile", parse_package_lock),
    Manifest("yarn.lock", "Yarn lockfile", parse_yarn_lock),
    Manifest("pnpm-lock.yaml", "pnpm lockfile", parse_pnpm_lock),
    Manifest("composer.json", "Composer manifest", parse_composer_json, lockfile=False),
    Manifest("composer.lock", "Composer lockfile", parse_composer_lock),
    Manifest("vendor/composer/installed.json", "Composer vendor directory",
             parse_composer_installed),
    Manifest("requirements.txt", "Python requirements file", parse_requirements),
    Manifest("Pipfile.lock", "Pipenv lockfile", parse_pipfile_lock),
    Manifest("poetry.lock", "Poetry lockfile", parse_poetry_lock),
    Manifest("Gemfile.lock", "Bundler lockfile", parse_gemfile_lock),
)


# ------------------------------------------------------------------- banners

_V = r"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)"
#: The start of a comment line: where a banner begins. Names that other comments
#: mention in passing ("requires jQuery v1.9.1 or later") must start one.
_AT = r"(?m:(?:/\*!?\**|^[ \t]*\*|^[ \t]*//!?))[ \t]*"

#: (npm package, pattern with the version as group 1). Each is the library's own
#: banner or a string only that library contains.
BANNERS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern)) for name, pattern in (
        ("jquery", rf"{_AT}jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)\b(?![.+])"),
        ("jquery-ui", rf"{_AT}jQuery UI - {_V}"),
        ("jquery-migrate", rf"{_AT}jQuery Migrate - {_V}"),
        ("bootstrap", rf"\bBootstrap {_V} \(https?://getbootstrap\.com"),
        ("angular", rf"@license AngularJS {_V}"),
        ("@angular/core", rf"@license Angular {_V}"),
        ("react-dom", rf"@license React {_V}\s*\n?\s*\*?\s*react-dom\."),
        ("react", rf"@license React {_V}\s*\n?\s*\*?\s*react\."),
        ("vue", rf"\bVue\.js {_V}\s*\n?\s*\*?\s*\(c\)"),
        ("moment", rf"//! moment\.js\s*\n\s*//! version : {_V}"),
        # lodash's banner has no version; its VERSION constant sits next to a
        # constant and a message no other library has, in source and minified form.
        ("lodash", rf"VERSION = '{_V}';\s*(?:/\*\*[^*]*\*/\s*)?var LARGE_ARRAY_SIZE = 200"),
        ("lodash", rf"[\"']{_V}[\"'],\w{{1,3}}=200,\w{{1,3}}=[\"']Unsupported core-js use"),
        ("handlebars", rf"@license handlebars {_V}"),
        # lodash.min's banner credits "Underscore.js 1.8.3" mid-line: not a banner.
        ("underscore", rf"{_AT}Underscore\.js {_V}"),
        ("dompurify", rf"@license DOMPurify {_V}"),
        ("axios", rf"{_AT}Axios {_V} Copyright"),
        ("knockout", rf"{_AT}Knockout JavaScript library {_V}"),
        ("select2", rf"\bSelect2 {_V} \| https://github\.com/select2"),
        ("datatables.net", rf"{_AT}DataTables {_V}\s*\n?\s*\*?\s*(?:\(C\)|©|\d{{4}})"),
        ("chart.js", rf"{_AT}Chart\.js {_V}\s*\n?\s*\*?\s*https://www\.chartjs\.org"),
        ("highcharts", rf"\bHighcharts JS {_V} \("),
        ("sweetalert2", rf"{_AT}sweetalert2 {_V}\s*\n?\s*\*?\s*Released under the MIT License"),
        ("@popperjs/core", rf"@popperjs/core {_V} - MIT License"),
        ("backbone", rf"{_AT}Backbone\.js {_V}\s*\n"),
        ("socket.io-client", rf"{_AT}Socket\.IO {_V}\s*\n"),
        ("video.js", rf"@license\s*\n?\s*\*?\s*Video\.js {_V} <http"),
        ("tinymce", rf"\bTinyMCE version {_V} \("),
        # Vite/esbuild bundles drop licence comments; Alpine's version sits in its
        # exported object next to a method name only Alpine has.
        ("alpinejs", rf"version:\s*[`\"']{_V}[`\"'],\s*flushAndStopDeferringMutation"),
        ("core-js", rf"version:\s*[\"']{_V}[\"'],\s*mode:[^,]{{1,40}},\s*"
                    rf"copyright:\s*[\"']© (?:\d{{4}}[–-])?\d{{4}} Denis Pushkarev"),
    )
)


def banner_dependencies(text: str, origin: str, via: str = VIA_BANNER) -> list[Dependency]:
    """Libraries whose own banner is in ``text``, at the version it states. Banners
    ship with the code, so these are production dependencies."""
    found: dict[tuple[str, str], Dependency] = {}
    for name, pattern in BANNERS:
        for m in pattern.finditer(text):
            version = exact_version(m.group(1))
            if version:
                found.setdefault((name, version),
                                 Dependency(NPM, name, version, False, via, origin))
    return list(found.values())


_LICENSE_POINTER = re.compile(
    r"For license information please see ([^\s*]+?\.LICENSE(?:\.txt)?)\b")


def license_file_ref(text: str) -> str | None:
    """The ``*.LICENSE.txt`` webpack extracted this bundle's banners into."""
    m = _LICENSE_POINTER.search(text[:2048] if text else "")
    return m.group(1) if m else None


# --------------------------------------------------------------- source maps

_MAP_COMMENT = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"*]+)\s*(?:\*/)?\s*$")


def source_map_ref(text: str, headers: dict[str, str]) -> str | None:
    """Where a script says its source map is: the ``SourceMap`` header, else the
    trailing ``sourceMappingURL`` comment (which may be a ``data:`` URI)."""
    for name, value in (headers or {}).items():
        if name.lower() in ("sourcemap", "x-sourcemap") and value.strip():
            return value.strip()
    m = _MAP_COMMENT.search((text or "")[-1024:])
    return m.group(1) if m else None


def inline_source_map(ref: str) -> str | None:
    """The JSON text of a ``data:application/json;base64,`` source map reference."""
    if not ref.startswith("data:"):
        return None
    head, _, payload = ref.partition(",")
    try:
        if head.endswith(";base64"):
            return base64.b64decode(payload, validate=False).decode("utf-8", "replace")
        return unquote(payload)
    except ValueError:
        return None


@dataclass(frozen=True)
class SourceMap:
    sources: tuple[str, ...]
    contents: tuple[str | None, ...]

    @property
    def with_content(self) -> int:
        return sum(1 for c in self.contents if c)


def parse_source_map(text: str) -> SourceMap | None:
    """A version-3 source map (or an index map's sections), or None for anything else."""
    doc = _json(text.removeprefix(")]}'").lstrip() if text else "")
    if not isinstance(doc, dict) or doc.get("version") != 3:
        return None
    parts = [doc] + [s.get("map") for s in doc.get("sections") or []
                     if isinstance(s, dict) and isinstance(s.get("map"), dict)]
    sources: list[str] = []
    contents: list[str | None] = []
    for part in parts:
        src = part.get("sources")
        if not isinstance(src, list):
            continue
        body = part.get("sourcesContent")
        body = body if isinstance(body, list) else []
        for i, s in enumerate(src):
            if isinstance(s, str):
                sources.append(s)
                c = body[i] if i < len(body) else None
                contents.append(c if isinstance(c, str) else None)
    if not sources:
        return None
    return SourceMap(tuple(sources), tuple(contents))


_NODE_MODULES = re.compile(r"node_modules/((?:@[^/]+/)?[^/]+)/")


def map_packages(smap: SourceMap) -> list[str]:
    """npm packages a source map's files come from, by their ``node_modules`` path."""
    names: dict[str, None] = {}
    for source in smap.sources:
        matches = _NODE_MODULES.findall(source)
        if matches:
            names[matches[-1]] = None
    return list(names)


def app_sources(smap: SourceMap) -> list[str]:
    """The map's own application files (not dependencies, not bundler runtime)."""
    return [s for s in smap.sources
            if "node_modules/" not in s and not s.startswith(("webpack/", "(webpack)"))
            and "webpack/runtime" not in s and "/external " not in s]


def map_dependencies(smap: SourceMap, origin: str) -> list[Dependency]:
    """Packages a source map shows at a version: a banner in the package's own source
    text, or its bundled ``package.json``. A package with neither has no version to
    match and is only listed in the exposure finding."""
    found: dict[tuple[str, str], Dependency] = {}
    for source, content in zip(smap.sources, smap.contents, strict=False):
        if not content:
            continue
        matches = _NODE_MODULES.findall(source)
        if not matches:
            continue
        package = matches[-1]
        if source.endswith(f"node_modules/{package}/package.json"):
            doc = _json(content)
            version = exact_version(doc.get("version")) if isinstance(doc, dict) else None
            if version:
                found.setdefault((package, version), Dependency(
                    NPM, package, version, False, VIA_SOURCE_MAP, origin))
            continue
        for dep in banner_dependencies(content, origin, VIA_SOURCE_MAP):
            if dep.name == package:
                found.setdefault((dep.name, dep.version), dep)
    return list(found.values())
