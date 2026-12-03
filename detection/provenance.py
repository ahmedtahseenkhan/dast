"""How each finding was established: confirmed, observed or inferred.

Reports said "weakness was confirmed" of every finding: of a "Possible" one, of a
note, of a lockout that merely did not appear after ten attempts, and of a DNS
record "on GET https://…". The reproduction section promised "HTTP N, with the
evidence present" for a timing proof, which no single response shows
(report-claims R5, R23-R25; audit root cause RC5). Commercial scanners make the same
distinction: Burp's confidence is certain / firm / tentative, Invicti separates
"confirmed" from the rest. Three levels here:

* ``confirmed`` — the target demonstrated it in response to what the scanner sent: an
  injected marker or computation came back working, a collaborator callback arrived,
  another identity's data was returned, a forged or replayed credential was accepted.
* ``observed`` — read directly from what the target sent or publishes: a header, a
  cookie attribute, a version banner, a served file, a DNS record, a TLS handshake.
  Nothing needed exploiting; the observation is the issue.
* ``inferred`` — concluded from indirect signals: response timing, a difference
  between responses, a control that did not appear across repeated attempts, a
  version matched to an advisory list. Worth confirming by hand before acting on.

A finding's provenance comes from :data:`_BY_ID`, lowered by what its evidence says
of the technique (a time-based or boolean branch of an injection check is inferred)
and by its own title ("Possible …"). A note is observed. An id missing from the
table is inferred: the weakest claim, so a new check never overclaims by accident.
A guardrail test requires every emitted id to be listed.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

CONFIRMED = "confirmed"
OBSERVED = "observed"
INFERRED = "inferred"

_CONFIRMED_IDS = frozenset({
    # Injection and code execution: the injected input produced the effect.
    "sql-injection", "sql-injection-oob", "nosql-injection", "ldap-injection",
    "xpath-injection", "graphql-injection", "command-injection", "command-injection-oob",
    "php-code-injection", "js-code-injection", "ssti", "xxe", "remote-file-inclusion",
    "path-traversal", "file-upload", "insecure-deserialization-active", "crlf-injection",
    "mail-header-injection", "css-injection", "http-parameter-pollution", "ssrf",
    # Client-side: the payload ran, the redirect or connection went where we said.
    "reflected-xss", "stored-xss", "dom-xss", "aspx-cookieless-xss",
    "postmessage-no-origin-validation", "open-redirect", "websocket-no-origin-validation",
    "cors-misconfiguration", "web-cache-poisoning",
    # Access control: data or an action the identity should not have had.
    "authorization-bypass", "idor-bola", "vertical-privilege-escalation",
    "api-auth-not-enforced", "mass-assignment", "api-read-only-field-writable",
    # Authentication and session: the credential or session was accepted.
    "default-credentials", "session-fixation", "logout-not-invalidated",
    "jwt-signature-not-verified", "weak-password-policy",
    # Business logic and AI features: the app accepted or did what it should not.
    "business-logic-numeric-tampering", "business-logic-single-use-reuse",
    "llm-prompt-injection", "llm-system-prompt-leak", "llm-output-handling",
})

_OBSERVED_IDS = frozenset({
    # Response headers, CSP, cookies and subresources as the target sent them.
    "security-headers", "csp-weak-directive", "csp-unsafe-inline", "csp-unsafe-eval",
    "csp-arbitrary-source", "csp-base-uri", "csp-frame-ancestors", "insecure-cookie",
    "persistent-session-cookie", "session-hygiene", "missing-sri", "missing-sri-script",
    "missing-sri-stylesheet", "sensitive-response-cacheable",
    "static-csrf-token", "jwt-weakness",
    # What the target serves or discloses.
    "server-version-disclosure", "html-comment-disclosure", "error-message-disclosure",
    "path-disclosure", "internal-ip-disclosure", "api-docs-exposure",
    "admin-interface-exposure", "directory-listing", "server-config",
    "sensitive-file-exposure", "sensitive-data-exposure", "excessive-data-exposure",
    "secret-in-url", "phpinfo-disclosure", "graphql-introspection", "graphql-field-suggestion",
    "graphql-batching",
    "cloud-storage-exposure", "sensitive-data-in-client-storage",
    "insecure-deserialization-exposure", "dangerous-http-methods", "http-trace-enabled",
    "dns-rebinding",
    # Transport, DNS and infrastructure.
    "insecure-transport", "tls-configuration", "tls-untrusted-certificate",
    "websocket-cleartext", "email-spf-missing", "email-spf-weak", "email-dmarc-missing",
    "email-dmarc-weak", "subdomain-takeover", "exposed-service",
    # Notes.
    "auth-coverage-differential", "security-txt-missing", "robots-disclosure",
    "flash-content-present", "permissive-cross-domain-policy",
})

_INFERRED_IDS = frozenset({
    # A defence not visible in the page: a form without a token field may still be
    # defended by a header token, a SameSite cookie or an Origin check (a Next.js
    # server action), which only a cross-site submission shows.
    "missing-csrf-token",
    # A control that did not appear across repeated attempts.
    "weak-lockout", "missing-rate-limiting", "otp-no-rate-limit",
    "password-reset-rate-limit", "registration-weaknesses",
    # Differences between responses, or their timing.
    "user-enumeration", "password-reset-enumeration", "password-reset-timing",
    "http-request-smuggling", "host-header-validation", "password-reset-host-header",
    "password-reset-abuse", "api-version-sibling-reachable",
    # Statistics over samples.
    "session-token-quality", "session-token-entropy", "session-token-expiry",
    "password-reset-token-quality",
    # Resilience: how the target coped, not what an attacker gains.
    "unbounded-page-size", "graphql-no-depth-limit", "malformed-input-handling",
    "api-server-error",
    # A version matched to advisories.
    "known-vulnerable-component", "network-vulnerable-service",
    # The dependency check's own id (its findings are known-vulnerable-component and
    # sensitive-file-exposure); versions matched against advisories, like the above.
    "dependency-analysis",
})

CLASSIFIED = _CONFIRMED_IDS | _OBSERVED_IDS | _INFERRED_IDS

_BY_ID: dict[str, str] = {
    **dict.fromkeys(_CONFIRMED_IDS, CONFIRMED),
    **dict.fromkeys(_OBSERVED_IDS, OBSERVED),
    **dict.fromkeys(_INFERRED_IDS, INFERRED),
}

#: Evidence ``technique`` values that make an otherwise-confirming check's branch an
#: inference: what was measured is timing or a difference between responses.
_TIMING = ("time-based", "timing")
_DIFFERENTIAL = ("boolean-based", "filter-differential", "differential")

_TENTATIVE_TITLES = ("possible ", "potential ", "likely ", "suspected ")


def proof_shape(evidence: Mapping[str, Any] | None) -> str | None:
    """``"timing"`` or ``"differential"`` when the evidence says that is what was
    measured, else None."""
    technique = str((evidence or {}).get("technique") or "").lower()
    if any(t in technique for t in _TIMING):
        return "timing"
    if any(t in technique for t in _DIFFERENTIAL):
        return "differential"
    return None


def provenance_for(check_id: str, *, kind: str = "", title: str = "",
                   evidence: Mapping[str, Any] | None = None) -> str:
    """How a finding with this id, kind, title and evidence was established."""
    if kind == "note":
        return OBSERVED
    level = _BY_ID.get(check_id, INFERRED)
    # A timing or differential branch of a confirming check is normally an inference —
    # unless the check demonstrated the effect was attacker-controlled (a delay that
    # tracked the requested sleep). That is the "executed payload" the gate keeps
    # High/Critical for, so it is not downgraded.
    if proof_shape(evidence) is not None and not (evidence or {}).get("timing_confirmed"):
        level = INFERRED
    if (title or "").lower().startswith(_TENTATIVE_TITLES):
        level = INFERRED
    return level


def needs_manual_check(finding: Any) -> bool:
    """Inferred, or confirmable but not confirmed when replayed: a person should look
    before anyone acts on it.

    Reports rate risk, claim compliance gaps and say "confirmed" from the rest only.
    The ``verified`` flag alone said too much: it means the signal reproduced, and a
    difference between two responses reproduces as well as a working exploit does
    (a FastAPI app's report showed "89% verified" and a check mark on 20 LDAP
    findings that were two validation errors)."""
    if finding.provenance == INFERRED:
        return True
    return finding.provenance == CONFIRMED and not finding.verified


#: What a held-back finding's evidence says about its rating.
_GATE_NOTE = (
    "Rated Medium until confirmed: High and Critical are kept for what the target "
    "demonstrated (an error, an executed payload, a callback, data returned). This "
    "finding rests on {basis}; confirm it by hand, and it is rated {rating}."
)


def gate_by_evidence(findings: list[Any]) -> list[Any]:
    """High and Critical only for findings the target demonstrated.

    A finding that still needs a manual check (:func:`needs_manual_check`) — inferred
    from a difference, a timing or a version string, or confirmable but not reproduced
    on replay — is held at Medium. Its own rating and the reason travel in the
    evidence (``severity_before_gate``), and its CVSS vector is lowered to match
    (:func:`detection.scoring.unconfirmed`), so nothing ranks or fails a build on it as
    though it were proven. In four owner-reviewed reports every false High and
    Critical was such a finding: LDAP "filter differentials" (26), the Apache version
    match (the Critical headline), privilege escalation read off two refusals.

    Applied once, after replay verification, at the end of the scan: verification
    raises ``verified`` and must not find a finding already held down."""
    from dataclasses import replace

    from .engine import Severity
    from .scoring import unconfirmed

    out: list[Any] = []
    for f in findings:
        rating = str(f.severity).lower()
        if rating in ("critical", "high") and needs_manual_check(f):
            evidence = {
                **(f.evidence or {}),
                "severity_before_gate": rating,
                "evidence_gate": _GATE_NOTE.format(basis=_basis(f), rating=rating),
            }
            f = replace(f, severity=Severity.MEDIUM, cvss=unconfirmed(f.cvss),
                        evidence=evidence)
        out.append(f)
    return out


def _basis(finding: Any) -> str:
    """What a held-back finding rests on, in a few words."""
    if finding.provenance != INFERRED:
        return "a signal that did not reproduce when it was replayed"
    shape = proof_shape(finding.evidence)
    if shape == "timing":
        return "response timing"
    if shape == "differential":
        return "a difference between the target's responses"
    if finding.check_id in ("known-vulnerable-component", "network-vulnerable-service"):
        return "the version the target reported, matched against published advisories"
    return "indirect signals"
