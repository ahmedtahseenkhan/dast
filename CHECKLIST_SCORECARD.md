# NovaScan — DAST Evaluation Checklist Self-Assessment

> Self-assessment of **NovaScan** against the 60-item DAST evaluation checklist
> (PoC / vendor evaluation / acceptance testing). Result column is NovaScan's own
> honest grading, not a third-party certification.
>
> **Result: 58 Pass · 2 Partial · 0 Fail.** The 2 Partials cover the mechanically
> automatable slice of an item and declare the rest as manual (no scanner proves it
> reliably). Items marked **⚙︎** are covered but **off unless configured** — enable
> them before an evaluation run (see the footnotes).

## Recon & Server Config

| # | Test | Result | Check / evidence |
|---|------|--------|------------------|
| 1 | Fingerprint web server | Pass | `server-version-disclosure`, `known-components`, nmap `-sV` |
| 2 | HTTP headers misconfig | Pass | `security-headers`, `csp-analysis`, `legacy-headers` |
| 3 | Cookie security | Pass | `security-headers` (Secure/HttpOnly/SameSite) |
| 4 | SSL/TLS certificate | Pass | `tls-untrusted-certificate`, `tls-configuration` |
| 5 | Known-CVE server software | Pass | `known-components` (NVD/OSV intel feed) |
| 6 | robots.txt analysis | Pass | `robots-disclosure` |
| 7 | crossdomain / clientaccesspolicy | Pass | `permissive-cross-domain-policy` |
| 8 | Directory listing | Pass | `directory-listing` |
| 9 | TRACE/TRACK enabled | Pass | `http-trace-enabled` |
| 10 | security.txt missing | Pass | `security-txt-missing` |
| 11 | CORS misconfigured | Pass | `cors-misconfiguration` |
| 12 | Subdomain takeover | Pass | `subdomain-takeover` |
| 13 | SPF/DMARC / domain sources | Pass | `email-spf-*` / `email-dmarc-*` + subdomain-takeover |

## Crawling & Discovery

| # | Test | Result | Check / evidence |
|---|------|--------|------------------|
| 14 | Crawl website | Pass | static + Playwright dynamic crawler; for an API, the definition replaces the crawl (see #20) |
| 15 | Find administrative pages | Pass | `admin-interface-exposure` |
| 16 | Sensitive files (archives, backups, certs, keystores) | Pass | `sensitive-file-exposure` (incl. `.pem/.jks/.p12/id_rsa/*.tar.gz`) |
| 17 | Interesting files / functionality | Pass | `admin-interface-exposure` + `sensitive-file-exposure` |
| 18 | Find login interfaces | Pass | login-form discovery (`_login_probe`) |
| 19 | GraphQL endpoints | Pass | `graphql-introspection` (introspection / suggestions / batching) |
| 20 | Fuzz OpenAPI/Swagger | Pass | API site type: OpenAPI/Swagger, Postman or HAR (file or URL) becomes the attack surface — every declared operation, parameter and nested body field. `api-docs-exposure` also finds an exposed spec and offers to scan it |

## Information Disclosure

| # | Test | Result | Check / evidence |
|---|------|--------|------------------|
| 21 | Information disclosure | Pass | `error-message`, `path-disclosure`, `internal-ip`, `phpinfo` |
| 22 | Commented code / debug messages | Pass | `html-comment-disclosure` + `error-message-disclosure` |
| 23 | PII / keys / tokens in responses | Pass | `sensitive-data-exposure` (keys, PEM, JWT, bulk email, Luhn PAN) |
| 24 | Outdated JavaScript libraries | Pass | `known-components` (script fingerprints vs OSV) + `sri` |

## Authentication & Session

| # | Test | Result | Check / evidence |
|---|------|--------|------------------|
| 25 | Weak password submission | Pass | `secret-in-url` |
| 26 | Cleartext credential submission | Pass | `insecure-transport` (http form action, mixed content) |
| 27 | Session fixation | Pass | `session-fixation` |
| 28 | Broken auth / weak session mgmt | Pass | fixation + cookie flags + JWT + default-creds + lockout |
| 29 | MFA bypass | **Partial** | `otp-no-rate-limit` tests brute-forceable OTP ⚙︎²; skipping the 2FA step is a manual test |
| 30 | Rate limiting / brute-force | Pass | `weak-lockout` ⚙︎² + `missing-rate-limiting` ⚙︎² + `otp-no-rate-limit` ⚙︎² |
| 31 | Auth vs unauth coverage comparison | Pass | `auth-coverage-differential` |

## Injection & Input Validation

| # | Test | Result | Check / evidence |
|---|------|--------|------------------|
| 32 | SQL Injection | Pass | `sql-injection` (error + boolean + UNION + time) + `sql-injection-oob` ⚙︎³ |
| 33 | XSS (Reflected/Stored/DOM) | Pass | `reflected-xss`, `stored-xss`, `dom-xss` ⚙︎¹ |
| 34 | LFI / RFI | Pass | `path-traversal` (LFI + wrappers) + `remote-file-inclusion` ⚙︎³ |
| 35 | OS Command Injection | Pass | `command-injection` + `command-injection-oob` ⚙︎³ |
| 36 | ASP Cookieless XSS | Pass | `aspx-cookieless-xss` |
| 37 | SSRF | Pass | `ssrf` ⚙︎³ |
| 38 | Open Redirect | Pass | `open-redirect` |
| 39 | PHP Code Injection | Pass | `php-code-injection` |
| 40 | JavaScript Code Injection | Pass | `js-code-injection` |
| 41 | XXE | Pass | `xxe` (in-band + OOB ⚙︎³) |
| 42 | LDAP Injection | Pass | `ldap-injection` |
| 43 | NoSQL Injection | Pass | `nosql-injection` |
| 44 | CRLF / response splitting | Pass | `crlf-injection` |
| 45 | HTTP Request Smuggling | Pass | `http-request-smuggling` ⚙︎² (CL.TE/TE.CL timing) |
| 46 | Host header injection | Pass | `host-header-validation` |
| 47 | HTTP Parameter Pollution | Pass | `http-parameter-pollution` |

## Access Control & Business Logic

| # | Test | Result | Check / evidence |
|---|------|--------|------------------|
| 48 | IDOR | Pass | `idor-bola` (multi-identity differential) ⚙︎⁴ |
| 49 | CSRF token validation | Pass | `missing-csrf-token` + `static-csrf-token` |
| 50 | Clickjacking | Pass | `security-headers` (XFO) + `csp-frame-ancestors` |
| 51 | Business-logic flaws | **Partial** | `business-logic-numeric-tampering` ⚙︎² (negative/zero price/qty) + `business-logic-single-use-reuse` ⚙︎² (recorded coupon/voucher code redeemed twice, sequentially); workflow bypass and race-condition redemption are manual |
| 52 | File upload | Pass | `file-upload` |
| 53 | Cache poisoning | Pass | `web-cache-poisoning` |
| 54 | Insecure deserialization | Pass | `insecure-deserialization-exposure` + `insecure-deserialization-active` |

## API & Modern App Security

| # | Test | Result | Check / evidence |
|---|------|--------|------------------|
| 55 | JWT weaknesses | Pass | `jwt-weakness` (alg=none, weak secret, no exp, jku/x5u/kid injection) + `jwt-signature-not-verified` (forged-token replay) |
| 56 | Mass assignment | Pass | `mass-assignment` (privileged-field probe) + `api-read-only-field-writable` ⚙︎² (fields the definition marks `readOnly`, so nothing is guessed) |
| 57 | BOPLA / excessive data exposure | Pass | `excessive-data-exposure` |
| 58 | API rate-limit / throttling | Pass | `missing-rate-limiting` ⚙︎² + `unbounded-page-size` (a page size with no server-side ceiling) |
| 59 | WebSocket security | Pass | `websocket-cleartext` + `websocket-no-origin-validation` ⚙︎¹ |
| 60 | General misconfig incl. cloud buckets | Pass | `server-config` + `cloud-storage-exposure` |

### Beyond the checklist — what the API definition makes testable

The 60 items predate definition-driven API scanning. These have no checklist row and
are the ones an API owner asks about:

| Test | Check / evidence |
|------|------------------|
| Endpoint documented as authenticated, served anonymously | `api-auth-not-enforced` (CWE-306) — every operation whose spec declares `security`, requested with no credentials at all, through a separate credential-free prober |
| BOLA on object identifiers | `idor-bola` over **path parameters** (`GET /orders/{id}`), query, and nested body identifiers, using a second account ⚙︎⁴ |
| Function-level authorization (BFLA) | `vertical-privilege-escalation`, with operations the definition tags `admin`/`internal` treated as privileged whatever their path looks like ⚙︎⁴ |
| Older API versions still deployed | `api-version-sibling-reachable` (CWE-1059) — `/api/v1` answering beside v2, and unlisted `/internal`, `/staging` prefixes |
| Endpoint broken on its own documented request | `api-server-error` (CWE-388) — a 5xx to the request its definition describes |
| API contract drift | Operations added or removed since the previous scan of the target, so an older clean result is not read as covering new routes |
| **Per-endpoint coverage** | Every declared endpoint is classified *tested / needs-credentials / not-found / rejected / server-error / unreachable* before testing starts. This is the honest denominator: "no findings" for an endpoint the scan never reached is reported as untested, not as clean |

---

### Configuration footnotes (⚙︎ = covered but off unless enabled)

- **⚙︎¹ Dynamic mode** — DOM-XSS and WebSocket testing need the Playwright JS-rendering
  crawler (`--dynamic`, `pip install '.[browser]'`).
- **⚙︎² Destructive opt-in** — login/OTP brute-force, API rate-limit, request smuggling,
  business-logic tampering, and the `readOnly`-field probe send real attempts or create
  real objects, so they run only with `--allow-destructive` (audit-logged). An
  unauthenticated *write* is also only probed with this on: confirming that a `DELETE`
  needs no credentials means performing the delete.
- **⚙︎³ OAST collaborator** — blind SSRF / RFI / OOB SQLi & cmdi / OOB XXE need a
  collaborator URL the target can reach (`DAST_OAST_BASE_URL`).
- **⚙︎⁴ Second identity** — IDOR/BOLA and function-level authorization (BFLA) need a
  second, lower-privilege account: whether one user can reach another's data cannot be
  judged from a single identity, so without it those checks are skipped rather than
  guessed at.

### The two Partials — what stays manual

Both are declared in every scan's **Coverage-limitations** report panel:
- **#29 MFA bypass:** brute-forceable OTP *is* tested; a bypass that skips the second
  factor entirely, or abuses backup/recovery codes, needs a human who knows the flow.
- **#51 Business logic:** negative/zero money-and-quantity tampering *is* tested;
  multi-step workflow bypass, coupon stacking, and price-derivation abuse need a human
  who understands the app's intended rules.

No automated DAST proves these reliably; NovaScan states so honestly rather than
emitting false positives.
