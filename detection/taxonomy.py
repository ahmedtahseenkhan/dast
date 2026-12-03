"""What kind of finding each check reports: a vulnerability, a hardening gap, or a note.

Reports used to give every finding the weight of a vulnerability. The coverage note,
"security.txt not published" and a version banner became compliance gaps, set the
risk posture and could lead the executive summary (report-claims R9, R14, R15, R17;
audit root cause RC6). Commercial scanners separate these: Burp and ZAP report
"Information" items that carry no risk, Invicti files missing defences under "Best
Practice". The same three kinds here:

* ``vulnerability`` — a weakness with direct impact on confidentiality, integrity
  or availability.
* ``hardening`` — a missing or weak defence, or a configuration that should change:
  worth fixing, an enabler at most. Counts toward compliance (frameworks require
  secure configuration) but is reported as hardening, not as a vulnerability.
* ``note`` — information with no security impact by itself: inventory, coverage,
  observations. Never a compliance gap, never sets posture or leads priorities.

A finding's kind comes from :data:`KINDS` by its id, except that any finding a check
emits at INFO severity is a note: a check reports a branch at INFO exactly when that
branch is informational (a bucket that exists but is not public, an admin path that
answered "restricted"). A guardrail test requires every id the scanner can emit to
be listed here, so a new check cannot inherit a weight by accident.
"""

from __future__ import annotations

VULNERABILITY = "vulnerability"
HARDENING = "hardening"
NOTE = "note"

_NOTE_IDS = frozenset({
    "auth-coverage-differential",     # what an authenticated scan could reach
    "security-txt-missing",           # a disclosure-policy convention
    "robots-disclosure",              # robots.txt lists paths, by design
    "flash-content-present",          # inventory: plugin content no browser runs
    "permissive-cross-domain-policy",  # only read by browser plugins that no longer exist
})

_HARDENING_IDS = frozenset({
    # Response headers, CSP and cookie attributes: defence in depth.
    "security-headers", "insecure-cookie", "persistent-session-cookie",
    "csp-weak-directive", "csp-unsafe-inline", "csp-unsafe-eval", "csp-arbitrary-source",
    "csp-base-uri", "csp-frame-ancestors",
    "missing-sri", "missing-sri-script", "missing-sri-stylesheet",
    "session-hygiene", "sensitive-response-cacheable",
    # Disclosure that helps an attacker orient, with no direct impact.
    "server-version-disclosure", "html-comment-disclosure", "error-message-disclosure",
    "path-disclosure", "internal-ip-disclosure", "api-docs-exposure",
    "admin-interface-exposure", "directory-listing", "server-config",
    # Policy and resilience: enablers, not compromise.
    "weak-password-policy", "weak-lockout", "registration-weaknesses",
    "missing-rate-limiting", "password-reset-rate-limit", "session-token-expiry",
    "unbounded-page-size", "graphql-no-depth-limit", "graphql-introspection",
    "graphql-field-suggestion", "graphql-batching",
    "malformed-input-handling", "api-server-error", "api-version-sibling-reachable",
    # Methods advertised or enabled; host handling without a proven exploit.
    "dangerous-http-methods", "http-trace-enabled", "host-header-validation",
    # Organisation mail hygiene: spoofing is possible, nothing on the target is broken.
    "email-spf-missing", "email-spf-weak", "email-dmarc-missing", "email-dmarc-weak",
})

_VULNERABILITY_IDS = frozenset({
    # Injection and code execution
    "sql-injection", "sql-injection-oob", "nosql-injection", "ldap-injection",
    "xpath-injection", "graphql-injection", "command-injection", "command-injection-oob",
    "php-code-injection", "js-code-injection", "ssti", "xxe", "remote-file-inclusion",
    "path-traversal", "file-upload", "insecure-deserialization-active",
    "insecure-deserialization-exposure", "crlf-injection", "mail-header-injection",
    "css-injection", "http-parameter-pollution", "ssrf",
    # Cross-site scripting and client-side
    "reflected-xss", "stored-xss", "dom-xss", "aspx-cookieless-xss",
    "postmessage-no-origin-validation", "sensitive-data-in-client-storage",
    "open-redirect", "missing-csrf-token", "static-csrf-token",
    "websocket-no-origin-validation", "websocket-cleartext",
    # Access control
    "authorization-bypass", "idor-bola", "vertical-privilege-escalation",
    "api-auth-not-enforced", "mass-assignment", "api-read-only-field-writable",
    # Authentication and session
    "default-credentials", "user-enumeration", "otp-no-rate-limit", "session-fixation",
    "logout-not-invalidated", "session-token-quality", "session-token-entropy",
    "jwt-weakness", "jwt-signature-not-verified", "password-reset-abuse",
    "password-reset-enumeration", "password-reset-host-header",
    "password-reset-timing", "password-reset-token-quality",
    # Data exposure
    "sensitive-data-exposure", "excessive-data-exposure", "sensitive-file-exposure",
    "secret-in-url", "phpinfo-disclosure", "cloud-storage-exposure",
    # Transport, infrastructure and components
    "insecure-transport", "tls-configuration", "tls-untrusted-certificate",
    "http-request-smuggling", "web-cache-poisoning", "subdomain-takeover",
    "dns-rebinding", "cors-misconfiguration", "known-vulnerable-component",
    "network-vulnerable-service", "exposed-service",
    # The dependency check's own id; its findings carry known-vulnerable-component
    # and sensitive-file-exposure.
    "dependency-analysis",
    # Business logic and AI features
    "business-logic-numeric-tampering", "business-logic-single-use-reuse",
    "llm-prompt-injection", "llm-system-prompt-leak", "llm-output-handling",
})

#: Every classified id. Unlisted ids (mobile findings, a check added without an
#: entry) read as vulnerabilities, so nothing loses weight by being forgotten.
CLASSIFIED = _NOTE_IDS | _HARDENING_IDS | _VULNERABILITY_IDS


def kind_for(check_id: str, severity: str | None = None) -> str:
    """The kind of a finding with this id, emitted at this severity."""
    if check_id in _NOTE_IDS or str(severity or "").lower() == "info":
        return NOTE
    if check_id in _HARDENING_IDS:
        return HARDENING
    return VULNERABILITY
