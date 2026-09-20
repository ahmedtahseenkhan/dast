"""Static analysis of an APK — hardcoded secrets and insecure configuration.

Scans printable strings across every APK entry (dex, resources, assets) for:

  * **Hardcoded secrets** (CWE-798, MASVS MSTG-STORAGE-14) — high-signal patterns
    (AWS keys, Google API keys, private-key blocks, Slack tokens, Firebase DBs). Each
    reported once per distinct secret.
  * **Cleartext traffic** (CWE-319, MSTG-NETWORK-1) — non-local ``http://`` endpoints,
    reported as one aggregated finding with sample hosts.
  * **Weak cryptography** (CWE-327, MSTG-CRYPTO-4) — use of broken primitives
    (DES, RC4, ECB mode, MD5), one aggregated finding.

High-signal patterns keep false positives low; the noisy categories (cleartext, weak
crypto) are aggregated rather than emitted per occurrence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from detection import Finding, Severity

from .apk import Apk
from .axml import AndroidManifest, AxmlError, parse_axml
from .endpoints import MobileEndpoints, extract_endpoints

# Runtime ("dangerous") permissions worth surfacing — normal for many apps, so INFO.
_DANGEROUS_PERMISSIONS = {
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "RECORD_AUDIO", "CAMERA",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "READ_CONTACTS", "WRITE_CONTACTS",
    "READ_CALL_LOG", "READ_PHONE_STATE", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "BODY_SENSORS", "GET_ACCOUNTS",
}


@dataclass(frozen=True)
class _SecretRule:
    rule_id: str
    pattern: re.Pattern[str]
    title: str
    severity: Severity


_SECRET_RULES: tuple[_SecretRule, ...] = (
    _SecretRule("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
                "Hardcoded AWS access key", Severity.HIGH),
    _SecretRule("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
                "Hardcoded Google API key", Severity.MEDIUM),
    _SecretRule("private-key",
                re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
                "Embedded private key", Severity.HIGH),
    _SecretRule("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"),
                "Hardcoded Slack token", Severity.HIGH),
    _SecretRule("firebase-db", re.compile(r"\bhttps://[a-z0-9-]+\.firebaseio\.com"),
                "Firebase database URL", Severity.LOW),
)

_CLEARTEXT = re.compile(r"http://(?!localhost|127\.0\.0\.1|10\.|192\.168\.)([A-Za-z0-9.\-]+)")
_WEAK_CRYPTO = re.compile(r"\b(DES/|DESede|/ECB/|\bRC4\b|\bMD5\b|MD4|SHA1PRNG)\b")


def _preview(value: str) -> str:
    return value[:4] + "…" + value[-4:] if len(value) > 12 else value


def analyze_apk(path: str | Path) -> list[Finding]:
    findings: list[Finding] = []
    apk_ref = f"apk://{Path(path).name}"
    seen_secrets: set[tuple[str, str]] = set()
    cleartext_hosts: set[str] = set()
    weak_crypto: set[str] = set()

    with Apk(path) as apk:
        for name, data in apk.entries():
            for s in apk.iter_strings(name, data):
                for rule in _SECRET_RULES:
                    for m in rule.pattern.finditer(s):
                        secret = m.group(0)
                        key = (rule.rule_id, secret)
                        if key in seen_secrets:
                            continue
                        seen_secrets.add(key)
                        findings.append(_secret_finding(rule, name, secret))
                for m in _CLEARTEXT.finditer(s):
                    cleartext_hosts.add(m.group(1))
                for m in _WEAK_CRYPTO.finditer(s):
                    weak_crypto.add(m.group(1).strip("/"))
        package = None
        try:
            manifest = parse_axml(apk.read("AndroidManifest.xml"))
            package = manifest.package
            findings.extend(_manifest_findings(manifest, apk_ref))
        except (AxmlError, KeyError, OSError):
            pass  # unreadable/unparseable manifest — skip, never fail the scan
        endpoints = extract_endpoints(apk, package)
        if endpoints.endpoints:
            findings.append(_endpoints_finding(apk_ref, endpoints))

    if cleartext_hosts:
        findings.append(_cleartext_finding(apk_ref, sorted(cleartext_hosts)))
    if weak_crypto:
        findings.append(_weak_crypto_finding(apk_ref, sorted(weak_crypto)))
    return findings


def _secret_finding(rule: _SecretRule, entry: str, secret: str, scheme: str = "apk") -> Finding:
    return Finding(
        check_id=f"mobile-{rule.rule_id}",
        title=rule.title,
        severity=rule.severity,
        confidence=0.85,
        cwe="CWE-798",
        target_url=f"{scheme}://{entry}",
        location="mobile",
        method="STATIC",
        owasp="A02:2021 Cryptographic Failures",
        evidence={
            "entry": entry,
            "secret_preview": _preview(secret),
            "masvs": "MSTG-STORAGE-14",
        },
        remediation=(
            "Never ship secrets in the app package — clients can extract them trivially. "
            "Move secrets server-side, use short-lived tokens obtained at runtime, and "
            "rotate any key found here immediately."
        ),
    )


def _cleartext_finding(apk_ref: str, hosts: list[str]) -> Finding:
    return Finding(
        check_id="mobile-cleartext-traffic",
        title="Cleartext (HTTP) endpoints in the app",
        severity=Severity.LOW,
        confidence=0.8,
        cwe="CWE-319",
        target_url=apk_ref,
        location="mobile",
        method="STATIC",
        owasp="A02:2021 Cryptographic Failures",
        evidence={"sample_hosts": hosts[:10], "host_count": len(hosts), "masvs": "MSTG-NETWORK-1"},
        remediation=(
            "Use HTTPS for all endpoints. Set android:usesCleartextTraffic=\"false\" and a "
            "restrictive network-security-config so cleartext is blocked platform-wide."
        ),
    )


def _mobile_finding(
    apk_ref: str, check_id: str, title: str, severity: Severity, cwe: str,
    evidence: dict, remediation: str,
) -> Finding:
    return Finding(
        check_id=check_id, title=title, severity=severity, confidence=0.9, cwe=cwe,
        target_url=apk_ref, location="mobile", method="STATIC",
        owasp="A05:2021 Security Misconfiguration", evidence=evidence, remediation=remediation,
    )


def _endpoints_finding(apk_ref: str, eps: MobileEndpoints) -> Finding:
    return Finding(
        check_id="mobile-backend-endpoints",
        title="Backend API endpoints discovered in the app",
        severity=Severity.INFO,
        confidence=0.9,
        cwe="CWE-200",
        target_url=apk_ref,
        location="mobile",
        method="STATIC",
        owasp="A05:2021 Security Misconfiguration",
        evidence={
            "first_party_domain": eps.first_party_domain,
            "endpoints": [canonical for canonical in eps.endpoints[:20]],
            "endpoint_count": len(eps.endpoints),
            "third_party_hosts": eps.third_party_hosts[:15],
            "masvs": "MSTG-ARCH-2",
            "detail": (
                "These first-party backend endpoints are the app's attack surface. Seed a "
                "DAST scan against them (mobile.extract_scan_seeds) to test them directly."
            ),
        },
        remediation=(
            "Ensure every backend endpoint enforces authentication, authorization, and "
            "input validation server-side — the mobile client is not a trust boundary."
        ),
    )


def _manifest_findings(manifest: AndroidManifest, apk_ref: str) -> list[Finding]:
    findings: list[Finding] = []
    app = manifest.application()
    app_attrs = app.attrs if app else {}

    if app_attrs.get("debuggable") == "true":
        findings.append(_mobile_finding(
            apk_ref, "mobile-debuggable", "App is debuggable in release", Severity.HIGH,
            "CWE-489",
            {"masvs": "MSTG-CODE-2", "detail": "android:debuggable=\"true\" exposes the app "
             "to runtime tampering and data extraction via a debugger."},
            "Remove android:debuggable or set it to false for release builds.",
        ))
    if app_attrs.get("allowBackup") == "true":
        findings.append(_mobile_finding(
            apk_ref, "mobile-allow-backup", "Application data is backup-enabled",
            Severity.MEDIUM, "CWE-530",
            {"masvs": "MSTG-STORAGE-8", "detail": "android:allowBackup=\"true\" lets app data "
             "be extracted via adb backup on many devices."},
            "Set android:allowBackup=\"false\" (or use a strict backup rules config) so "
            "private data cannot be copied off-device.",
        ))
    if app_attrs.get("usesCleartextTraffic") == "true":
        findings.append(_mobile_finding(
            apk_ref, "mobile-cleartext-config", "Cleartext traffic permitted by manifest",
            Severity.MEDIUM, "CWE-319",
            {"masvs": "MSTG-NETWORK-2", "detail": "android:usesCleartextTraffic=\"true\" allows "
             "unencrypted HTTP across the app."},
            "Set usesCleartextTraffic=\"false\" and pin a restrictive network-security-config.",
        ))

    exported = [
        c.attrs.get("name", "?") for c in manifest.components()
        if c.attrs.get("exported") == "true" and "permission" not in c.attrs
    ]
    if exported:
        findings.append(_mobile_finding(
            apk_ref, "mobile-exported-component", "Exported components without permission",
            Severity.MEDIUM, "CWE-926",
            {"masvs": "MSTG-PLATFORM-11", "components": exported[:15],
             "detail": "Exported components with no permission can be invoked by any app."},
            "Set android:exported=\"false\" for components that need no external access, or "
            "guard them with a signature-level permission.",
        ))

    dangerous = sorted(
        p.rsplit(".", 1)[-1] for p in manifest.permissions
        if p.rsplit(".", 1)[-1] in _DANGEROUS_PERMISSIONS
    )
    if dangerous:
        findings.append(_mobile_finding(
            apk_ref, "mobile-dangerous-permissions", "App requests sensitive permissions",
            Severity.INFO, "CWE-250",
            {"masvs": "MSTG-PLATFORM-1", "permissions": dangerous},
            "Confirm each sensitive permission is necessary; request runtime permissions "
            "only when the feature is used, and drop any that are unused.",
        ))
    return findings


def _weak_crypto_finding(apk_ref: str, primitives: list[str]) -> Finding:
    return Finding(
        check_id="mobile-weak-crypto",
        title="Use of weak cryptographic primitives",
        severity=Severity.MEDIUM,
        confidence=0.6,
        cwe="CWE-327",
        target_url=apk_ref,
        location="mobile",
        method="STATIC",
        owasp="A02:2021 Cryptographic Failures",
        evidence={"primitives": primitives, "masvs": "MSTG-CRYPTO-4"},
        remediation=(
            "Replace broken primitives (DES/3DES, RC4, ECB mode, MD5/SHA-1) with modern "
            "algorithms: AES-GCM for symmetric encryption and SHA-256+ for hashing."
        ),
    )
