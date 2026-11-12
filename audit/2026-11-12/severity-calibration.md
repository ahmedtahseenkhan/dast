# Audit: severity and CVSS calibration

Source: the check registry itself (`build_default_engine` with every collaborator and
destructive checks enabled → 81 registered checks), plus the per-finding records in the
other audit files for ids emitted outside the registry or with dynamic severity.

## What is wrong

1. **The CVSS shown is a class template, not a score of the finding.** Each check carries
   one CVSS constant; `_scored` (orchestrator.py:380-395) stamps it on every finding that
   has none, whatever severity branch the check chose. So a LOW variant inherits the
   class's HIGH vector (jwt-weakness "no exp" → 9.8; CORS "*" LOW → 7.4; weak-cipher
   MEDIUM → 7.4; client-storage LOW Firebase hit → 7.5).
2. **In 46 of 81 checks the CVSS band disagrees with the check's own severity**; in 42 the
   CVSS is higher. This is why reports keep printing "CVSS rates this class Medium in the
   abstract; the assessed Risk Level for this instance is Low" — the scanner contradicts
   itself on most findings.
3. **Notes and non-issues get a CVSS.** security.txt missing 5.3, auth-coverage note 5.3,
   access-controlled bucket 5.3, robots.txt 5.3, admin "access restricted" 5.3. A
   condition with no confidentiality/integrity/availability impact has no CVSS.
4. **The same weakness is rated differently depending on route.** In-band SQL injection
   HIGH vs out-of-band SQL injection CRITICAL; SSTI HIGH vs PHP/JS code injection
   CRITICAL; jwt-weakness HIGH vs jwt-signature-not-verified CRITICAL (both 9.8).
5. **Policy and hygiene items are scored as if exploited.** weak-password-policy,
   weak-lockout, registration-weaknesses, session-token-quality, password-reset-abuse all
   use C:H/I:H (7.4); dangerous-http-methods 8.2 from an `Allow` header;
   insecure-deserialization-exposure 8.1 from seeing a serialized blob;
   otp-no-rate-limit 9.8 including A:H.
6. **Low-value disclosure scored Medium.** server-version-disclosure, html-comment,
   internal-ip, path-disclosure, error-message all 5.3; industry tools rate banner and
   comment disclosure Info.
7. **Priority, posture and SARIF are driven by these numbers** (report-claims R9, R20), so
   the miscalibration propagates: an Info item can lead the executive summary.

## Calibration principles proposed

- Every finding gets a **kind**: `vulnerability`, `hardening` or `note`. Notes get no CVSS,
  no OWASP Top 10 category and no compliance weight, and never set posture.
- **CVSS is computed per finding from the branch that fired**, and severity is derived
  from it (or the two are required to agree, with a test enforcing it across the
  registry). A check that has several branches declares a vector per branch.
- **Unproven or heuristic findings are scored on what was shown**, not on the worst case
  (exposure ≠ exploitation; an advertised method ≠ an enabled one).
- **One weakness, one rating**, regardless of detection route (in-band/OOB, SSTI/code
  injection share an RCE-capable rating only when evaluation is proven).
- Reference ratings to calibrate against: Burp Suite issue definitions, Tenable plugin
  ratings, Qualys SSL Labs, and OWASP risk rating; record the reference next to each
  check's constant.

## Rows needing a decision (proposed)

| check | now | proposed | why |
|---|---|---|---|
| tls-configuration (TLS 1.0/1.1 only) | HIGH 7.4 (HEAD) | MEDIUM 4.8 (done in working tree) | Tenable/Qualys/ASV rate Medium; needs downgrade + CBC attack |
| sql-injection vs sql-injection-oob | HIGH 9.8 vs CRITICAL 9.8 | both CRITICAL 9.8 | same flaw |
| ssti | HIGH 9.8 | HIGH 8.x unless code execution is shown, then CRITICAL | evaluation ≠ RCE |
| jwt-weakness no-exp variant | LOW, stamped 9.8 | LOW, own vector (≈3.x) | branch-specific vector |
| weak-password-policy / registration-weaknesses | MEDIUM 7.4 | MEDIUM ≈5.3 (C:L/I:L, AC:H) or LOW | policy, not compromise |
| weak-lockout | MEDIUM 7.4 | MEDIUM ≈5.3 | enabler |
| session-token-quality | MEDIUM 7.4 | per branch: sequential/reused HIGH with proof; low-entropy heuristic LOW | |
| dangerous-http-methods | MEDIUM 8.2 | LOW (advertised only) / HIGH (write proven) | header ≠ capability |
| insecure-deserialization-exposure | MEDIUM 8.1 | LOW/MEDIUM ≈5.x | exposure only |
| otp-no-rate-limit | HIGH 9.8 (A:H) | HIGH ≈8.1, A:N | no availability impact |
| server-version / html-comment / internal-ip / path-disclosure | LOW 5.3 | INFO (no CVSS) or LOW ≈3.7 | industry rates Info |
| security-txt-missing, robots-disclosure, auth-coverage-differential, admin "restricted", bucket "present" | INFO/LOW 5.3 | note, no CVSS | no impact |
| email-dmarc-weak / spf-* | LOW 6.1 (S:C) | LOW ≈3.x or note | org mail hygiene, not the web target |
| missing-x-xss-protection, missing-feature-policy | INFO 0.0 | remove (correct state / duplicate) | |
| password-reset-host-header ("potential") | MEDIUM 9.8 | MEDIUM, scored on what was shown | 0.4-confidence finding scored as full bypass |
| known-vulnerable-component | from CVE band | keep, but one finding per component per host (not per page) | multiplicity |

## Registry table (generated from the code, 2026-11-12)

| check id | kind | severity | CVSS | CVSS band | agrees? | vector |
|---|---|---|---|---|---|---|
| command-injection | active | critical | 9.8 | critical | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| command-injection-oob | active | critical | 9.8 | critical | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| default-credentials | site | critical | 9.8 | critical | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| js-code-injection | active | critical | 9.8 | critical | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| jwt-signature-not-verified | active | critical | 9.8 | critical | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| php-code-injection | active | critical | 9.8 | critical | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| remote-file-inclusion | active | critical | 9.8 | critical | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| sql-injection-oob | active | critical | 9.8 | critical | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| api-auth-not-enforced | flow | high | 9.8 | critical | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| api-read-only-field-writable | flow | high | 8.1 | high | yes | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` |
| aspx-cookieless-xss | site | high | 6.1 | medium | **CVSS lower** | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |
| authorization-bypass | flow | high | 8.1 | high | yes | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` |
| crlf-injection | active | high | 8.2 | high | yes | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N` |
| dom-xss | flow | high | 6.1 | medium | **CVSS lower** | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |
| file-upload | active | high | 8.8 | high | yes | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` |
| graphql-injection | site | high | 9.1 | critical | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| idor-bola | flow | high | 8.1 | high | yes | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` |
| insecure-deserialization-active | active | high | 8.1 | high | yes | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| jwt-weakness | passive | high | 9.8 | critical | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| ldap-injection | active | high | 9.1 | critical | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| mass-assignment | flow | high | 8.1 | high | yes | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` |
| nosql-injection | active | high | 9.1 | critical | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| otp-no-rate-limit | site | high | 9.8 | critical | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| path-traversal | active | high | 7.5 | high | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| reflected-xss | active | high | 6.1 | medium | **CVSS lower** | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |
| sensitive-data-exposure | passive | high | 7.5 | high | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| sql-injection | active | high | 9.8 | critical | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| ssrf | active | high | 8.6 | high | yes | `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` |
| ssti | active | high | 9.8 | critical | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| stored-xss | flow | high | 5.4 | medium | **CVSS lower** | `AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` |
| subdomain-takeover | site | high | 8.2 | high | yes | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N` |
| vertical-privilege-escalation | flow | high | 8.1 | high | yes | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` |
| web-cache-poisoning | site | high | 7.5 | high | yes | `AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:H/A:N` |
| xpath-injection | active | high | 9.1 | critical | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| xxe | flow | high | 8.6 | high | yes | `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N` |
| business-logic-numeric-tampering | active | medium | 8.1 | high | **CVSS higher** | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` |
| business-logic-single-use-reuse | active | medium | 4.3 | medium | yes | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` |
| cors-misconfiguration | site | medium | 7.4 | high | **CVSS higher** | `AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N` |
| css-injection | active | medium | 5.4 | medium | yes | `AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N` |
| dangerous-http-methods | site | medium | 8.2 | high | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N` |
| excessive-data-exposure | passive | medium | 7.5 | high | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| graphql-introspection | site | medium | 5.3 | medium | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| graphql-no-depth-limit | flow | medium | 5.3 | medium | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` |
| insecure-deserialization-exposure | passive | medium | 8.1 | high | **CVSS higher** | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| llm-prompt-injection | active | medium | 5.3 | medium | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` |
| mail-header-injection | active | medium | 6.5 | medium | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` |
| open-redirect | active | medium | 6.1 | medium | yes | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |
| password-reset-abuse | site | medium | 7.4 | high | **CVSS higher** | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| postmessage-no-origin-validation | flow | medium | 6.1 | medium | yes | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |
| registration-weaknesses | site | medium | 7.4 | high | **CVSS higher** | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| sensitive-data-in-client-storage | flow | medium | 7.5 | high | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| sensitive-file-exposure | site | medium | 7.5 | high | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| session-token-quality | site | medium | 7.4 | high | **CVSS higher** | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| static-csrf-token | site | medium | 4.7 | medium | yes | `AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N` |
| unbounded-page-size | flow | medium | 5.3 | medium | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` |
| user-enumeration | site | medium | 5.3 | medium | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| weak-lockout | site | medium | 7.4 | high | **CVSS higher** | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| weak-password-policy | site | medium | 7.4 | high | **CVSS higher** | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| admin-interface-exposure | site | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| api-docs-exposure | site | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| csp-weak-directive | passive | low | 4.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` |
| error-message-disclosure | passive | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| host-header-validation | site | low | 6.1 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |
| html-comment-disclosure | passive | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| http-parameter-pollution | active | low | 4.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` |
| insecure-transport | passive | low | 4.8 | medium | **CVSS higher** | `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N` |
| internal-ip-disclosure | passive | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| known-vulnerable-component | passive | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| malformed-input-handling | active | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| missing-csrf-token | passive | low | 4.7 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N` |
| missing-rate-limiting | site | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` |
| missing-sri | passive | low | 4.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` |
| path-disclosure | passive | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| phpinfo-disclosure | passive | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| secret-in-url | passive | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| security-headers | passive | low | 4.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` |
| server-config | site | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| server-version-disclosure | passive | low | 5.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| session-hygiene | passive | low | 4.3 | medium | **CVSS higher** | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` |
| flash-content-present | passive | info | 0.0 | info | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N` |
| legacy-headers | passive | info | 0.0 | info | yes | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N` |
