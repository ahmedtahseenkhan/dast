"""Static analysis of an IPA — the iOS parallel of :mod:`mobile.static`.

Reuses the Android module's secret rules, cleartext/weak-crypto matchers and finding
builders so an iOS finding is identical in shape (severity, CWE, MASVS tag, redacted
secret preview) to its Android equivalent — only the target scheme (``ipa://``) and the
platform-specific checks differ. iOS-specific coverage:

  * **App Transport Security** (CWE-319, MSTG-NETWORK-2) — ``NSAllowsArbitraryLoads``
    (global cleartext) and per-domain ``NSExceptionAllowsInsecureHTTPLoads`` exceptions.
  * **Hardcoded secrets** (CWE-798) and **cleartext HTTP** / **weak crypto** in strings
    — the same detectors the APK scanner uses, run over the IPA's entries.
  * **Embedded provisioning** (CWE-489 / CWE-732, MSTG-CODE) — ``get-task-allow`` true
    (a debuggable build) and wildcard ``application-identifier`` entitlements.
"""

from __future__ import annotations

from pathlib import Path

from detection import Finding, Severity

from .endpoints import extract_ios_endpoints
from .ipa import Ipa
from .plist import InfoPlist, PlistError, parse_info_plist, parse_mobileprovision
from .static import (
    _CLEARTEXT,
    _SECRET_RULES,
    _WEAK_CRYPTO,
    _cleartext_finding,
    _endpoints_finding,
    _mobile_finding,
    _secret_finding,
    _weak_crypto_finding,
)


def analyze_ipa(path: str | Path) -> list[Finding]:
    findings: list[Finding] = []
    ipa_ref = f"ipa://{Path(path).name}"
    seen_secrets: set[tuple[str, str]] = set()
    cleartext_hosts: set[str] = set()
    weak_crypto: set[str] = set()

    with Ipa(path) as ipa:
        for name, data in ipa.entries():
            for s in ipa.iter_strings(name, data):
                for rule in _SECRET_RULES:
                    for m in rule.pattern.finditer(s):
                        secret = m.group(0)
                        key = (rule.rule_id, secret)
                        if key in seen_secrets:
                            continue
                        seen_secrets.add(key)
                        findings.append(_secret_finding(rule, name, secret, scheme="ipa"))
                for m in _CLEARTEXT.finditer(s):
                    cleartext_hosts.add(m.group(1))
                for m in _WEAK_CRYPTO.finditer(s):
                    weak_crypto.add(m.group(1).strip("/"))

        info: InfoPlist | None = None
        try:
            info = parse_info_plist(ipa.read(ipa.info_plist_name))
            findings.extend(_ats_findings(info, ipa_ref))
        except (PlistError, KeyError, OSError):
            pass  # unreadable/unparseable Info.plist — skip, never fail the scan

        for prov_name in ipa.mobileprovision_names:
            try:
                profile = parse_mobileprovision(ipa.read(prov_name))
            except (PlistError, KeyError, OSError):
                continue
            findings.extend(_provision_findings(profile, ipa_ref))

        bundle_id = info.bundle_id if info else None
        endpoints = extract_ios_endpoints(ipa, bundle_id)
        if endpoints.endpoints:
            findings.append(_endpoints_finding(ipa_ref, endpoints))

    if cleartext_hosts:
        findings.append(_cleartext_finding(ipa_ref, sorted(cleartext_hosts)))
    if weak_crypto:
        findings.append(_weak_crypto_finding(ipa_ref, sorted(weak_crypto)))
    return findings


def _ats_findings(info: InfoPlist, ipa_ref: str) -> list[Finding]:
    findings: list[Finding] = []
    ats = info.ats
    if not isinstance(ats, dict):
        return findings

    if ats.get("NSAllowsArbitraryLoads") is True:
        findings.append(_mobile_finding(
            ipa_ref, "mobile-ats-arbitrary-loads",
            "App Transport Security disabled (arbitrary loads)", Severity.MEDIUM, "CWE-319",
            {"masvs": "MSTG-NETWORK-2",
             "detail": "NSAppTransportSecurity.NSAllowsArbitraryLoads=true turns off ATS "
             "app-wide, permitting cleartext HTTP and weak TLS to any host."},
            "Remove NSAllowsArbitraryLoads (or set it false) and use HTTPS with TLS 1.2+. "
            "If a specific host truly needs an exception, scope it under NSExceptionDomains.",
        ))

    # Softer global relaxations worth noting even when arbitrary loads is not fully on.
    for key in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia"):
        if ats.get(key) is True:
            findings.append(_mobile_finding(
                ipa_ref, "mobile-ats-partial-relaxation",
                "App Transport Security relaxed for some content", Severity.LOW, "CWE-319",
                {"masvs": "MSTG-NETWORK-2", "key": key,
                 "detail": f"{key}=true allows cleartext/weak TLS for a subset of loads."},
                "Prefer HTTPS everywhere; remove the relaxation unless strictly required.",
            ))
            break

    exception_domains = ats.get("NSExceptionDomains")
    insecure_domains: list[str] = []
    if isinstance(exception_domains, dict):
        for domain, cfg in exception_domains.items():
            if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                insecure_domains.append(str(domain))
    if insecure_domains:
        findings.append(_mobile_finding(
            ipa_ref, "mobile-ats-exception-domain",
            "Cleartext HTTP allowed for specific domains (ATS exception)",
            Severity.LOW, "CWE-319",
            {"masvs": "MSTG-NETWORK-2", "domains": sorted(insecure_domains)[:15],
             "domain_count": len(insecure_domains),
             "detail": "NSExceptionAllowsInsecureHTTPLoads=true permits cleartext HTTP to "
             "these domains."},
            "Serve these domains over HTTPS and drop the per-domain insecure exception.",
        ))
    return findings


def _provision_findings(profile: dict, ipa_ref: str) -> list[Finding]:
    findings: list[Finding] = []
    entitlements = profile.get("Entitlements")
    if not isinstance(entitlements, dict):
        entitlements = {}

    if entitlements.get("get-task-allow") is True:
        findings.append(_mobile_finding(
            ipa_ref, "mobile-ios-debuggable", "App is debuggable (get-task-allow)",
            Severity.HIGH, "CWE-489",
            {"masvs": "MSTG-CODE-2",
             "detail": "get-task-allow=true in the embedded provisioning profile lets a "
             "debugger attach to the running app and extract memory/data."},
            "Ship release builds with get-task-allow=false (a distribution provisioning "
            "profile), never a development profile.",
        ))

    app_id = entitlements.get("application-identifier")
    if isinstance(app_id, str) and app_id.endswith("*"):
        findings.append(_mobile_finding(
            ipa_ref, "mobile-ios-wildcard-entitlement",
            "Wildcard application-identifier entitlement", Severity.MEDIUM, "CWE-732",
            {"masvs": "MSTG-CODE-3", "application_identifier": app_id,
             "detail": "A wildcard application-identifier means the app is not tied to a "
             "specific bundle id, weakening keychain/entitlement isolation."},
            "Provision the app with an explicit application-identifier, not a wildcard "
            "(``TEAMID.*``) App ID.",
        ))
    return findings
