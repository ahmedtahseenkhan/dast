"""Dependency check: exposed lockfiles, bundled-library banners, source maps → advisories."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from detection.aggregation import normalize
from detection.checks import DependencyCheck, KnownComponentsCheck
from detection.checks._dependencies import (
    banner_dependencies,
    parse_gemfile_lock,
    parse_package_lock,
    parse_pnpm_lock,
    parse_poetry_lock,
    parse_requirements,
    parse_yarn_lock,
)
from detection.intel import CveRecord, VersionRange, parse_version
from detection.intel.advisories import AdvisoryResult, OsvAdvisories, records_for
from detection.orchestrator import build_default_engine
from scanner.transport import HttpTransaction, ProbeRequest, ProbeResult

ROOT = "https://app.example.com/"
HTML = '<!doctype html><html><head><script src="/static/main.3f9a.js"></script></head></html>'


class _Server:
    """path -> body (200) or (body, headers); everything else 404s. Records requests."""

    def __init__(self, files: dict[str, object], catch_all: str | None = None) -> None:
        self._files = files
        self._catch_all = catch_all
        self.requested: list[str] = []

    async def send(self, probe: ProbeRequest) -> ProbeResult:
        self.requested.append(probe.url)
        path = urlsplit(probe.url).path.lstrip("/")
        entry = self._files.get(path)
        if entry is None and self._catch_all is not None:
            entry = self._catch_all
        if entry is None:
            return ProbeResult(probe, HttpTransaction("GET", probe.url, 404, {}, "Not Found", 1.0))
        body, headers = entry if isinstance(entry, tuple) else (entry, {})
        return ProbeResult(probe, HttpTransaction("GET", probe.url, 200, headers, body, 1.0))


def _record(product: str, cve: str, severity: str, fixed: str) -> CveRecord:
    return CveRecord(product, cve, severity, f"{cve} summary",
                     (VersionRange(fixed=parse_version(fixed)),))


class _FakeLookup:
    """Advisories for a fixed set of (ecosystem, name, version)."""

    def __init__(self, table: dict[tuple[str, str, str], list[CveRecord]]) -> None:
        self.table = table
        self.asked: list[tuple[str, str, str]] = []

    async def __call__(self, queries):  # type: ignore[no-untyped-def]
        self.asked = list(queries)
        res = AdvisoryResult(source="test advisories")
        for q in queries:
            if q in self.table:
                res.matches[q] = self.table[q]
                res.fixed_in[q] = "9.9.9"
        return res


def _by_id(findings, check_id):  # type: ignore[no-untyped-def]
    return [f for f in findings if f.check_id == check_id]


COMPOSER_LOCK = json.dumps({
    "packages": [{"name": "laravel/framework", "version": "v8.0.0"},
                 {"name": "guzzlehttp/guzzle", "version": "7.4.0"}],
    "packages-dev": [{"name": "phpunit/phpunit", "version": "9.5.0"}],
})


async def test_exposed_composer_lock_is_reported_and_its_packages_matched() -> None:
    lookup = _FakeLookup({
        ("Packagist", "laravel/framework", "8.0.0"): [
            _record("laravel/framework", "CVE-2021-21263", "high", "8.22.1")],
        ("Packagist", "phpunit/phpunit", "9.5.0"): [
            _record("phpunit/phpunit", "CVE-2099-0001", "critical", "9.6.0")],
    })
    server = _Server({"composer.lock": COMPOSER_LOCK})
    findings = await DependencyCheck(lookup=lookup).scan(ROOT, [], server)

    exposed = _by_id(findings, "sensitive-file-exposure")
    assert [f.title for f in exposed] == [
        "Dependency file exposed: composer.lock (Composer lockfile)"]
    assert exposed[0].severity == "low" and exposed[0].verified
    assert exposed[0].evidence["package_count"] == 3
    assert exposed[0].evidence["development_only"] == 1

    vulns = _by_id(findings, "known-vulnerable-component")
    assert [f.title for f in vulns] == ["Known-vulnerable component: laravel/framework 8.0.0"]
    v = vulns[0]
    assert v.severity == "high" and v.cwe == "CWE-1035" and not v.verified
    assert v.evidence["cves"] == ["CVE-2021-21263"]
    assert v.evidence["fixed_in"] == "9.9.9"
    assert "8.0.0 to 9.9.9 or later" in v.remediation
    # A development-only package is never asked about, let alone reported.
    assert ("Packagist", "phpunit/phpunit", "9.5.0") not in lookup.asked


async def test_catch_all_page_is_no_lockfile() -> None:
    """A site that answers 200 with the same page for every path has no lockfiles."""
    server = _Server({}, catch_all="<html><body>Welcome</body></html>")
    assert await DependencyCheck().scan(ROOT, [], server) == []


async def test_json_catch_all_is_no_lockfile() -> None:
    server = _Server({}, catch_all='{"error": "not found", "packages": "none"}')
    assert await DependencyCheck().scan(ROOT, [], server) == []


async def test_bundle_banner_is_matched_and_named_like_the_filename_check() -> None:
    """jQuery 3.4.1 inside a hashed bundle: the filename says nothing, the banner does.
    It is reported as "jQuery", the name the script-filename check uses, so the two
    merge into one finding per host."""
    bundle = "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */\n!function(){}"
    server = _Server({"": HTML, "static/main.3f9a.js": bundle})
    findings = await DependencyCheck().scan(ROOT, [ROOT], server)
    vulns = _by_id(findings, "known-vulnerable-component")
    assert [f.title for f in vulns] == ["Known-vulnerable component: jQuery 3.4.1"]
    assert vulns[0].evidence["detected_from"] == ["a script's licence banner"]
    assert vulns[0].evidence["cves"]  # from the bundled feed (lookup off in tests)
    assert vulns[0].evidence["advisory_source"].startswith("bundled feed")
    assert vulns[0].severity == "medium"

    page = HttpTransaction("GET", ROOT, 200, {"content-type": "text/html"},
                           '<script src="/js/jquery-3.4.1.min.js"></script>', 1.0)
    by_name = KnownComponentsCheck().inspect(page)
    merged = normalize([*by_name, *vulns])
    assert len([f for f in merged if f.check_id == "known-vulnerable-component"]) == 1


async def test_webpack_licence_file_banners_are_read() -> None:
    bundle = "/*! For license information please see main.3f9a.js.LICENSE.txt */\n!function(){}"
    licence = "/*!\n * Bootstrap v4.1.0 (https://getbootstrap.com/)\n */\n"
    server = _Server({"": HTML, "static/main.3f9a.js": bundle,
                      "static/main.3f9a.js.LICENSE.txt": licence})
    findings = await DependencyCheck().scan(ROOT, [ROOT], server)
    assert [f.title for f in _by_id(findings, "known-vulnerable-component")] == [
        "Known-vulnerable component: Bootstrap 4.1.0"]


async def test_unreferenced_source_map_is_exposed_source_and_its_packages_matched() -> None:
    """The bundle has no sourceMappingURL comment, but main.js.map is still served."""
    smap = json.dumps({
        "version": 3,
        "sources": ["webpack:///./src/api/client.ts", "webpack:///./src/App.tsx",
                    "webpack:///./node_modules/lodash/lodash.js",
                    "webpack:///./node_modules/@scope/widget/index.js"],
        "sourcesContent": [
            "export const API = '/api/v2'", "export default App",
            "var VERSION = '4.17.15';\n\n  /** Used as the size to enable large array "
            "optimizations. */\n  var LARGE_ARRAY_SIZE = 200;", None],
        "mappings": "",
    })
    server = _Server({"": HTML, "static/main.3f9a.js": "!function(){}",
                      "static/main.3f9a.js.map": smap})
    findings = await DependencyCheck().scan(ROOT, [ROOT], server)

    exposed = _by_id(findings, "sensitive-file-exposure")
    assert len(exposed) == 1
    e = exposed[0]
    assert e.title == "JavaScript source maps expose the application's original source code"
    assert e.cwe == "CWE-540" and e.severity == "low"
    assert e.evidence["served_without_reference"] == [ROOT + "static/main.3f9a.js.map"]
    assert e.evidence["application_files"] == 2
    assert e.evidence["packages"] == ["lodash", "@scope/widget"]

    vulns = _by_id(findings, "known-vulnerable-component")
    assert [f.title for f in vulns] == ["Known-vulnerable component: lodash 4.17.15"]
    assert vulns[0].evidence["detected_from"] == ["a source map"]


async def test_html_answer_for_a_map_is_not_a_map() -> None:
    server = _Server({"": HTML, "static/main.3f9a.js": "!function(){}"}, catch_all=HTML)
    findings = await DependencyCheck().scan(ROOT, [ROOT], server)
    assert _by_id(findings, "sensitive-file-exposure") == []


async def test_lockfile_that_does_not_mark_dev_packages_is_rated_low() -> None:
    yarn = ('# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n'
            '# yarn lockfile v1\n\n\n'
            'lodash@^4.17.11:\n  version "4.17.11"\n  resolved "https://r/lodash.tgz"\n')
    server = _Server({"yarn.lock": yarn})
    findings = await DependencyCheck().scan(ROOT, [], server)
    vulns = _by_id(findings, "known-vulnerable-component")
    assert [f.title for f in vulns] == ["Known-vulnerable component: lodash 4.17.11"]
    v = vulns[0]
    assert v.severity == "low"
    assert v.evidence["advisory_worst_severity"] in ("high", "critical")
    assert "development-only" in v.evidence["dev_status"]


async def test_a_root_that_redirects_to_the_sign_in_page_is_followed() -> None:
    """An app behind a sign-in answers "/" with a redirect to /login, whose page loads
    the bundles. The check follows one same-host hop to find them."""
    class _Redirecting(_Server):
        async def send(self, probe):  # type: ignore[no-untyped-def]
            if urlsplit(probe.url).path == "/":
                self.requested.append(probe.url)
                return ProbeResult(probe, HttpTransaction(
                    "GET", probe.url, 302, {"location": "/login"}, "", 1.0))
            return await super().send(probe)

    bundle = "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */"
    server = _Redirecting({"login": HTML, "static/main.3f9a.js": bundle})
    findings = await DependencyCheck().scan(ROOT, [ROOT], server)
    assert [f.title for f in _by_id(findings, "known-vulnerable-component")] == [
        "Known-vulnerable component: jQuery 3.4.1"]


async def test_scripts_on_other_hosts_are_not_fetched() -> None:
    page = '<script src="https://cdn.other.example/lib.js"></script><script src="/a.js"></script>'
    server = _Server({"": page, "a.js": "!function(){}"})
    await DependencyCheck().scan(ROOT, [ROOT], server)
    assert all(urlsplit(u).netloc == "app.example.com" for u in server.requested)


def test_check_is_in_the_default_and_light_engines() -> None:
    for profile in ("deep", "light"):
        engine = build_default_engine(profile=profile)
        assert any(isinstance(c, DependencyCheck) for c in engine.site_checks), profile


# ------------------------------------------------------------------ parsers


def test_package_lock_v1_and_v2_keep_the_dev_flag() -> None:
    v2 = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app"},
        "node_modules/express": {"version": "4.17.1"},
        "node_modules/jest": {"version": "29.0.0", "dev": True},
        "node_modules/a/node_modules/qs": {"version": "6.5.2"}}})
    got = {(d.name, d.version, d.dev) for d in parse_package_lock(v2, "u")}
    assert got == {("express", "4.17.1", False), ("jest", "29.0.0", True), ("qs", "6.5.2", False)}
    v1 = json.dumps({"lockfileVersion": 1, "dependencies": {
        "express": {"version": "4.17.1", "dependencies": {"qs": {"version": "6.7.0"}}}}})
    assert {(d.name, d.version) for d in parse_package_lock(v1, "u")} == {
        ("express", "4.17.1"), ("qs", "6.7.0")}
    assert parse_package_lock('{"name": "x"}', "u") is None


def test_yarn_berry_and_scoped_names() -> None:
    berry = ('__metadata:\n  version: 6\n\n'
             '"@babel/core@npm:^7.0.0, @babel/core@npm:^7.1.0":\n  version: 7.1.2\n')
    assert [(d.name, d.version) for d in parse_yarn_lock(berry, "u")] == [("@babel/core", "7.1.2")]


def test_pnpm_lock() -> None:
    text = ("lockfileVersion: '6.0'\n\npackages:\n\n"
            "  /lodash@4.17.15:\n    resolution: {integrity: x}\n    dev: false\n\n"
            "  /@types/node@20.1.0:\n    resolution: {integrity: y}\n    dev: true\n")
    assert {(d.name, d.version, d.dev) for d in parse_pnpm_lock(text, "u")} == {
        ("lodash", "4.17.15", False), ("@types/node", "20.1.0", True)}


def test_gemfile_and_poetry_and_requirements() -> None:
    gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (6.0.0)\n" \
          "      actioncable (= 6.0.0)\n    nokogiri (1.13.10-x86_64-linux)\n\nPLATFORMS\n"
    assert {(d.name, d.version) for d in parse_gemfile_lock(gem, "u")} == {
        ("rails", "6.0.0"), ("nokogiri", "1.13.10")}
    poetry = '[[package]]\nname = "django"\nversion = "3.2.0"\ncategory = "main"\n'
    assert [(d.name, d.version, d.dev) for d in parse_poetry_lock(poetry, "u")] == [
        ("django", "3.2.0", False)]
    assert [(d.name, d.version) for d in parse_requirements(
        "# deps\ndjango==3.2.0\nrequests>=2.0\n", "u")] == [("django", "3.2.0")]
    assert parse_requirements("<html><body>Not here</body></html>", "u") is None
    assert parse_requirements("Welcome to our site\n", "u") is None


def test_alpine_version_read_from_a_vite_bundle_without_banners() -> None:
    """Laravel Breeze's Vite bundle (precision app, 2026-12-03) keeps no licence
    comments; Alpine's own export names its version."""
    text = "e},get transaction(){return fe},version:`3.17.6`,flushAndStopDeferringMutation:x"
    assert [(d.name, d.version) for d in banner_dependencies(text, "u")] == [
        ("alpinejs", "3.17.6")]


def test_banners_ignore_mentions_that_are_not_banners() -> None:
    text = ("// requires jQuery v1.9.1 or later\n"
            "/** @license Lodash lodash.com/license | "
            "Underscore.js 1.8.3 underscorejs.org/LICENSE */")
    assert banner_dependencies(text, "u") == []


# ---------------------------------------------------------------- advisories


GHSA = {
    "id": "GHSA-jf85-cpcp-j695",
    "aliases": ["CVE-2019-10744"],
    "summary": "Prototype pollution in lodash",
    "database_specific": {"severity": "CRITICAL"},
    "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                  "ranges": [{"type": "SEMVER", "events": [
                      {"introduced": "0"}, {"fixed": "4.17.12"}]}]}],
    "references": [{"url": "https://github.com/lodash/lodash/pull/4336"}],
}


def test_osv_record_uses_the_cve_alias_and_maps_severity() -> None:
    rec = records_for(GHSA, ("npm", "lodash", "4.17.11"))
    assert rec is not None
    assert rec.cve == "CVE-2019-10744" and rec.severity == "critical"
    assert rec.product == "lodash"
    assert rec.affects(parse_version("4.17.11")) and not rec.affects(parse_version("4.17.12"))
    moderate = {**GHSA, "database_specific": {"severity": "MODERATE"}}
    assert records_for(moderate, ("npm", "lodash", "4.17.11")).severity == "medium"
    assert records_for(GHSA, ("npm", "underscore", "1.0.0")) is None


class _Resp:
    def __init__(self, status: int, body: object) -> None:
        self.status_code = status
        self._body = body

    def json(self) -> object:
        return self._body

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


class _Client:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.posts: list[dict] = []

    async def __aenter__(self):  # type: ignore[no-untyped-def]
        return self

    async def __aexit__(self, *exc) -> None:  # type: ignore[no-untyped-def]
        return None

    async def post(self, url, json):  # type: ignore[no-untyped-def]
        if self.fail:
            raise ConnectionError("offline")
        self.posts.append(json)
        return _Resp(200, {"results": [
            {"vulns": [{"id": GHSA["id"]}]} if q["package"]["name"] == "lodash" else {}
            for q in json["queries"]]})

    async def get(self, url):  # type: ignore[no-untyped-def]
        return _Resp(200, GHSA)


async def test_osv_lookup_sends_only_package_names_and_versions() -> None:
    client = _Client()
    lookup = OsvAdvisories(client_factory=lambda: client)
    res = await lookup([("npm", "lodash", "4.17.11"), ("npm", "left-pad", "1.0.0")])
    assert res.source == "OSV.dev"
    assert [r.cve for r in res.matches[("npm", "lodash", "4.17.11")]] == ["CVE-2019-10744"]
    assert res.fixed_in[("npm", "lodash", "4.17.11")] == "4.17.12"
    assert ("npm", "left-pad", "1.0.0") not in res.matches
    assert client.posts == [{"queries": [
        {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.11"},
        {"package": {"ecosystem": "npm", "name": "left-pad"}, "version": "1.0.0"}]}]
    await lookup([("npm", "lodash", "4.17.11")])  # cached: no second batch
    assert len(client.posts) == 1


async def test_osv_failure_falls_back_to_the_bundled_feed_and_says_so() -> None:
    lookup = OsvAdvisories(client_factory=lambda: _Client(fail=True))
    res = await lookup([("npm", "jquery", "3.4.1"), ("npm", "left-pad", "1.0.0")])
    assert res.source.startswith("bundled feed")
    assert "OSV.dev advisory lookup failed" in res.note
    assert ("npm", "jquery", "3.4.1") in res.matches
