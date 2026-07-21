"""Extract backend API endpoints from an APK and shape them for the web engine.

The big reuse win: an app's own backend URLs are usually sitting in its strings. We
pull them out, drop framework/schema noise, split first-party (the app's own backend,
inferred from the package domain) from third-party, and hand the first-party endpoints
back as an :class:`~scanner.importers.openapi.ImportResult` — the exact shape
``create_scan(imported_inputs=…, imported_endpoints=…)`` consumes. One APK upload can
therefore seed a full DAST scan of the app's backend, no crawl needed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from scanner.importers.openapi import ImportResult
from scanner.inputs import InjectableInput, InputLocation, canonical_endpoint

from .apk import Apk
from .axml import AxmlError, parse_axml

_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%\-\[\]]+")
_MAX_ENDPOINTS = 200
_MAX_INPUTS = 500

# Framework / schema / doc hosts that appear in every APK and are never the backend.
_NOISE_HOSTS = {
    "schemas.android.com", "www.w3.org", "www.apache.org", "apache.org",
    "xmlpull.org", "java.sun.com", "ns.adobe.com", "www.google.com/policies",
    "goo.gl", "developer.android.com", "play.google.com", "www.googleapis.com",
    "fonts.gstatic.com", "fonts.googleapis.com", "schemas.microsoft.com",
    "www.w3.org/2000/svg", "maven.apache.org",
}


@dataclass
class MobileEndpoints:
    package: str | None
    first_party_domain: str | None
    endpoints: list[str] = field(default_factory=list)  # first-party API URLs
    third_party_hosts: list[str] = field(default_factory=list)

    def to_import_result(self) -> ImportResult:
        """First-party endpoints as scan seeds (endpoints + query-param inputs)."""
        result = ImportResult()
        seen_ep: set[str] = set()
        seen_in: set[tuple] = set()
        for url in self.endpoints:
            canon = canonical_endpoint(url)
            if canon not in seen_ep:
                seen_ep.add(canon)
                result.endpoints.append(canon)
            for name, value in parse_qsl(urlsplit(url).query):
                inp = InjectableInput(
                    url=canon, method="GET", location=InputLocation.QUERY,
                    name=name, example_value=value,
                )
                if inp.key not in seen_in and len(result.inputs) < _MAX_INPUTS:
                    seen_in.add(inp.key)
                    result.inputs.append(inp)
        return result


def package_domain(package: str | None) -> str | None:
    """Guess the app's backend domain from its package name (com.example.app → example.com)."""
    if not package:
        return None
    labels = [p for p in package.split(".") if p]
    if len(labels) < 2:
        return None
    # Reverse the first two labels: com.example(.app) → example.com
    return f"{labels[1]}.{labels[0]}"


def _is_noise(host: str, path: str) -> bool:
    if host in _NOISE_HOSTS:
        return True
    # XML-namespace-looking URLs (schemas, DTDs) are not endpoints.
    return host.endswith((".w3.org", "android.com")) or path.endswith((".dtd", ".xsd"))


def extract_endpoints(apk: Apk, package: str | None) -> MobileEndpoints:
    domain = package_domain(package)
    first_party: list[str] = []
    seen_urls: set[str] = set()
    third_party: set[str] = set()

    for name, data in apk.entries():
        for s in apk.iter_strings(name, data):
            for m in _URL_RE.finditer(s):
                url = m.group(0).rstrip(".,);'\"")
                parts = urlsplit(url)
                host = parts.hostname or ""
                if not host or _is_noise(host, parts.path):
                    continue
                is_first_party = bool(domain) and (host == domain or host.endswith("." + domain))
                if is_first_party:
                    if url not in seen_urls and len(first_party) < _MAX_ENDPOINTS:
                        seen_urls.add(url)
                        first_party.append(url)
                else:
                    third_party.add(host)

    return MobileEndpoints(
        package=package,
        first_party_domain=domain,
        endpoints=first_party,
        third_party_hosts=sorted(third_party),
    )


def extract_scan_seeds(path: str | Path) -> ImportResult:
    """Open an APK and return its first-party backend endpoints as scan seeds, ready
    for ``create_scan(imported_inputs=…, imported_endpoints=…)``."""
    with Apk(path) as apk:
        package = None
        try:
            package = parse_axml(apk.read("AndroidManifest.xml")).package
        except (AxmlError, KeyError, OSError):
            pass
        return extract_endpoints(apk, package).to_import_result()
