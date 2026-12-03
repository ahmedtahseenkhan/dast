"""MITRE ATT&CK® techniques for each finding id: an explicit table, not a substring match.

The report chose techniques by the first substring of the check id that matched a
keyword, with "Active Scanning / Gather Victim Host Information" as the fallback for
87 of 120 ids. So the coverage note read "Brute Force" (it contains "auth"), XPath
injection read "File and Directory Discovery" ("path"), and the removed X-XSS header
check read "Drive-by Compromise" (report-claims R27). Every id the scanner emits now
has its own entry; an empty entry means no ATT&CK technique describes it (a note, a
defence-in-depth header), and the report says so instead of inventing one. A
guardrail test requires an entry for every emitted id.
"""

from __future__ import annotations

NAMES: dict[str, str] = {
    "T1005": "Data from Local System",
    "T1040": "Network Sniffing",
    "T1046": "Network Service Discovery",
    "T1059": "Command and Scripting Interpreter",
    "T1059.007": "Command and Scripting Interpreter: JavaScript",
    "T1068": "Exploitation for Privilege Escalation",
    "T1078": "Valid Accounts",
    "T1078.001": "Valid Accounts: Default Accounts",
    "T1083": "File and Directory Discovery",
    "T1105": "Ingress Tool Transfer",
    "T1110": "Brute Force",
    "T1189": "Drive-by Compromise",
    "T1190": "Exploit Public-Facing Application",
    "T1195.002": "Supply Chain Compromise: Compromise Software Supply Chain",
    "T1210": "Exploitation of Remote Services",
    "T1213": "Data from Information Repositories",
    "T1499": "Endpoint Denial of Service",
    "T1505.003": "Server Software Component: Web Shell",
    "T1530": "Data from Cloud Storage",
    "T1539": "Steal Web Session Cookie",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1550.004": "Use Alternate Authentication Material: Web Session Cookie",
    "T1552": "Unsecured Credentials",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1552.005": "Unsecured Credentials: Cloud Instance Metadata API",
    "T1557": "Adversary-in-the-Middle",
    "T1565": "Data Manipulation",
    "T1566": "Phishing",
    "T1584.001": "Compromise Infrastructure: Domains",
    "T1589": "Gather Victim Identity Information",
    "T1590": "Gather Victim Network Information",
    "T1592": "Gather Victim Host Information",
    "T1598": "Phishing for Information",
    "T1606": "Forge Web Credentials",
    "T1656": "Impersonation",
}

_NONE: tuple[str, ...] = ()
_DATA = ("T1190", "T1213")
_CODE = ("T1190", "T1059")
_SESSION = ("T1550.004", "T1539")
_BROWSER = ("T1189", "T1539", "T1059.007")
_CREDENTIAL_GUESS = ("T1110",)
_IN_TRANSIT = ("T1557", "T1040")
_RECON = ("T1592",)

TECHNIQUES: dict[str, tuple[str, ...]] = {
    # Injection and code execution
    "sql-injection": _DATA, "sql-injection-oob": _DATA, "nosql-injection": _DATA,
    "ldap-injection": _DATA, "xpath-injection": _DATA, "graphql-injection": _DATA,
    "command-injection": _CODE, "command-injection-oob": _CODE,
    "php-code-injection": _CODE, "js-code-injection": _CODE, "ssti": _CODE,
    "xxe": ("T1190", "T1005"), "path-traversal": ("T1190", "T1005"),
    "remote-file-inclusion": ("T1190", "T1105"), "file-upload": ("T1505.003", "T1190"),
    "insecure-deserialization-active": ("T1190",),
    "insecure-deserialization-exposure": ("T1190",),
    "crlf-injection": ("T1190",), "http-parameter-pollution": ("T1190",),
    "mail-header-injection": ("T1566", "T1190"), "css-injection": ("T1189",),
    "ssrf": ("T1190", "T1552.005", "T1046"),
    # Cross-site and client-side
    "reflected-xss": _BROWSER, "stored-xss": _BROWSER, "dom-xss": _BROWSER,
    "aspx-cookieless-xss": _BROWSER, "postmessage-no-origin-validation": ("T1189",),
    "sensitive-data-in-client-storage": ("T1552", "T1539"), "open-redirect": ("T1566",),
    "missing-csrf-token": _NONE, "static-csrf-token": _NONE,
    "websocket-no-origin-validation": ("T1550.004",), "websocket-cleartext": _IN_TRANSIT,
    # Access control
    "authorization-bypass": ("T1190", "T1078"), "api-auth-not-enforced": ("T1190", "T1078"),
    "idor-bola": _DATA, "vertical-privilege-escalation": ("T1068", "T1548", "T1078"),
    "mass-assignment": ("T1565",), "api-read-only-field-writable": ("T1565",),
    # Authentication and session
    "default-credentials": ("T1078.001",),
    "user-enumeration": ("T1589", "T1110"), "password-reset-enumeration": ("T1589", "T1110"),
    "password-reset-timing": ("T1589", "T1110"), "otp-no-rate-limit": _CREDENTIAL_GUESS,
    "session-fixation": _SESSION, "logout-not-invalidated": _SESSION,
    "session-token-quality": _SESSION, "session-token-entropy": _SESSION,
    "session-token-expiry": _SESSION, "persistent-session-cookie": ("T1539",),
    "jwt-weakness": ("T1606",), "jwt-signature-not-verified": ("T1606",),
    "password-reset-abuse": ("T1078",), "password-reset-host-header": ("T1598", "T1078"),
    "password-reset-token-quality": ("T1078", "T1110"),
    "weak-password-policy": _CREDENTIAL_GUESS, "weak-lockout": _CREDENTIAL_GUESS,
    "registration-weaknesses": _CREDENTIAL_GUESS, "missing-rate-limiting": _CREDENTIAL_GUESS,
    "password-reset-rate-limit": _CREDENTIAL_GUESS,
    # Data exposure and disclosure
    "sensitive-data-exposure": ("T1213",), "excessive-data-exposure": ("T1213",),
    "sensitive-file-exposure": ("T1213", "T1552.001"), "secret-in-url": ("T1552",),
    "phpinfo-disclosure": ("T1592", "T1552"), "cloud-storage-exposure": ("T1530",),
    "sensitive-response-cacheable": ("T1213",),
    # The dependency check's own id; its findings carry sensitive-file-exposure and
    # known-vulnerable-component. What it reads is the app's source and packages.
    "dependency-analysis": ("T1213",),
    "server-version-disclosure": _RECON, "html-comment-disclosure": _RECON,
    "error-message-disclosure": _RECON, "path-disclosure": _RECON,
    "internal-ip-disclosure": ("T1590",), "api-docs-exposure": _RECON,
    "graphql-introspection": _RECON, "graphql-field-suggestion": _RECON,
    "server-config": _RECON,
    "directory-listing": ("T1083",), "admin-interface-exposure": ("T1190",),
    # Transport, infrastructure and components
    "insecure-transport": _IN_TRANSIT, "tls-configuration": _IN_TRANSIT,
    "tls-untrusted-certificate": _IN_TRANSIT,
    "http-request-smuggling": ("T1190",), "web-cache-poisoning": ("T1189",),
    "subdomain-takeover": ("T1584.001",), "dns-rebinding": ("T1189",),
    "cors-misconfiguration": ("T1213",), "known-vulnerable-component": ("T1190",),
    "network-vulnerable-service": ("T1190", "T1210"), "exposed-service": ("T1190",),
    "api-version-sibling-reachable": ("T1190",), "dangerous-http-methods": ("T1190",),
    "http-trace-enabled": ("T1539",), "missing-sri": ("T1195.002",),
    "missing-sri-script": ("T1195.002",), "missing-sri-stylesheet": ("T1195.002",),
    "insecure-cookie": ("T1539",), "session-hygiene": ("T1539",),
    "email-spf-missing": ("T1566", "T1656"), "email-spf-weak": ("T1566", "T1656"),
    "email-dmarc-missing": ("T1566", "T1656"), "email-dmarc-weak": ("T1566", "T1656"),
    # Resource limits
    "unbounded-page-size": ("T1499",), "graphql-no-depth-limit": ("T1499",),
    "graphql-batching": ("T1499",),
    # Business logic
    "business-logic-numeric-tampering": ("T1565",),
    "business-logic-single-use-reuse": ("T1565",),
    # No ATT&CK technique describes these: notes, defence-in-depth headers and
    # policy, robustness, and AI-feature findings (covered by MITRE ATLAS, not ATT&CK).
    "security-headers": _NONE, "csp-weak-directive": _NONE, "csp-unsafe-inline": _NONE,
    "csp-unsafe-eval": _NONE, "csp-arbitrary-source": _NONE, "csp-base-uri": _NONE,
    "csp-frame-ancestors": _NONE, "host-header-validation": _NONE,
    "malformed-input-handling": _NONE, "api-server-error": _NONE,
    "llm-prompt-injection": _NONE, "llm-system-prompt-leak": _NONE,
    "llm-output-handling": _NONE,
    "auth-coverage-differential": _NONE, "security-txt-missing": _NONE,
    "robots-disclosure": _NONE, "flash-content-present": _NONE,
    "permissive-cross-domain-policy": _NONE,
}


def techniques_for(check_id: str, kind: str = "") -> list[tuple[str, str]]:
    """``[(technique id, name)]`` for a finding. A note maps to none, whatever its id;
    an id missing from the table maps to none rather than to a guess."""
    if kind == "note":
        return []
    return [(t, NAMES[t]) for t in TECHNIQUES.get(check_id, _NONE)]
