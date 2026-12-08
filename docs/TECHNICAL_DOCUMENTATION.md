# NovaScan — Technical Documentation

**Dynamic Application Security Testing (DAST) platform**
Document version 1.0 · Prepared for customer technical review · 2026-07-30

---

## 1. Purpose and scope of this document

This document describes **what NovaScan is, how it tests, how it decides something is
a real vulnerability, and what it deliberately does not claim to test**. It is written
for a technical evaluator: an application security lead, a platform/infrastructure
owner who must approve scanning against production or staging, or an auditor who needs
to understand how a reported finding was produced.

Operational process — how scans are requested, scheduled, reported, and how you
dispute a finding — is covered in the companion document
[OPERATIONAL_POLICIES.md](OPERATIONAL_POLICIES.md).

---

## 2. Executive summary

| Attribute | Detail |
|---|---|
| Testing type | Black-box / grey-box **DAST** — tests the running application over HTTP(S) and WebSocket |
| Detection catalogue | **89 distinct checks** across 61 detection modules |
| Evidence standard | Every finding carries the **exact request/response pair** that proved it, plus a replayable `curl` command |
| False-positive control | **Verification pass is mandatory** — an unverified suspicion is never reported |
| Benchmark result | 100% recall, 0% false-positive rate, **Youden 1.000** on the bundled labelled corpus (216 cases) |
| Risk scoring | **CVSS v3.1** base metrics declared per vulnerability class and per severity branch; each finding's score sits in its own severity's band; score and vector are derived, never hand-assigned |
| Classification | CWE + OWASP Top 10 + OWASP API Top 10 on every finding |
| Compliance mapping | PCI DSS 4.0, HIPAA, SOC 2, GDPR, ISO/IEC 27001:2022 Annex A, NIST SP 800-53 Rev. 5, OWASP Top 10, OWASP API Top 10, OWASP ASVS 4.0.3, CWE Top 25 (2025) |
| Output formats | JSON, HTML, PDF, SARIF 2.1.0, JUnit XML, CycloneDX 1.5 SBOM, compliance JSON/HTML, scan-to-scan diff |
| Safety model | Deny-by-default **scope gate** + explicit **authorization gate**, both enforced at a single chokepoint, every request audited |
| Deployment | Self-contained Docker Compose stack, on-premise or customer cloud; no data leaves the customer environment |

---

## 3. Architecture

### 3.1 Component map

```
                        ┌──────────────────────────┐
                        │  React + TypeScript UI   │   Control plane for humans
                        └────────────┬─────────────┘
                                     │ REST (Bearer token, RBAC)
                        ┌────────────▼─────────────┐
                        │  FastAPI control plane   │   Scope, authorization, scans,
                        │        (api/)            │   findings, triage, reports
                        └──────┬────────────┬──────┘
                               │            │
                  enqueue scan │            │ persist
                        ┌──────▼─────┐  ┌───▼──────────────┐
                        │ Redis/Arq  │  │ PostgreSQL       │  Scope, authorizations,
                        │  queue     │  │ (SQLite for dev) │  scans, inputs, findings,
                        └──────┬─────┘  └──────────────────┘  triage state, tokens
                               │
                        ┌──────▼──────────────────────────────────────┐
                        │  Worker process (worker/)                    │
                        │                                              │
                        │  recon/     DNS, ports, TLS, email, buckets  │
                        │  scanner/   scope gate → HTTP engine →       │
                        │             crawler → executor               │
                        │  detection/ 91 checks → verify → CVSS        │
                        │  reports/   JSON · HTML · PDF · SARIF ·      │
                        │             JUnit · compliance · diff        │
                        └──────┬───────────────────────────────────────┘
                               │ every outbound request passes
                        ┌──────▼──────────┐        ┌────────────────────┐
                        │ ScopeManager    │        │ OAST collaborator  │
                        │ .guard()        │        │ (out-of-band       │
                        │ + audit log     │        │  callback catcher) │
                        └─────────────────┘        └────────────────────┘
```

### 3.2 Module responsibilities

| Module | Responsibility |
|---|---|
| `scanner/scope/` | Scope rules, authorization gate, append-only audit log |
| `scanner/http_engine/` | Scope-guarded async HTTP sender, session/cookie persistence, form login, per-host rate limiting |
| `scanner/crawler/` | Static HTML crawler + dynamic Playwright (headless Chromium) crawler |
| `scanner/importers/` | API-definition ingestion (`definition.py` dispatcher): OpenAPI/Swagger, Postman, HAR |
| `scanner/executor/` | Probe executor — the only thing that puts a payload on the wire |
| `scanner/governor.py` | Scan-wide time budget, request budget, and cancellation |
| `scanner/tls_probe.py`, `smuggling.py`, `raw_http.py`, `websocket.py` | Non-HTTP-engine probes (TLS, request smuggling, raw sockets, WebSocket) |
| `recon/` | Subdomain/service discovery, port scanning, SPF/DMARC, cloud-storage exposure |
| `mobile/` | APK static analysis — extracts endpoints to feed back into the web scan |
| `detection/` | Check catalogue, verification, CVSS metrics, payload library, orchestration |
| `oast/` | Self-hosted out-of-band collaborator for blind vulnerability confirmation |
| `reports/` | All output formats plus compliance mapping and scan-to-scan diff |
| `storage/`, `migrations/` | SQLAlchemy models and Alembic schema migrations |
| `cli/` (`novascan_ci.py`), `ci/` | Pipeline clients: the dependency-free CI client the server hands out, and templates for GitHub, GitLab, Jenkins, Azure DevOps and Bitbucket |
| `integrations/` | Webhook and Slack notification delivery |
| `scheduling/` | Recurring scan schedules |

### 3.3 Deployment topology

The entire stack runs from a single `docker compose up --build`, bringing up six
services: `api`, `worker`, `redis`, `postgres`, `ui`, and (in evaluation bundles only)
an intentionally-vulnerable practice target.

- **Data residency** — everything runs inside the customer's own network or cloud
  account. No scan data, target information, or findings are transmitted to any
  external service.
- **Scale-out** — workers are stateless and horizontally scalable; scans survive an
  API restart because state lives in PostgreSQL and the queue.
- **Air-gapped operation** — supported. Vulnerability intelligence feeds for component
  fingerprinting are the only network-dependent feature and degrade gracefully.
- **Production schema management** — Alembic migrations (`alembic upgrade head`) with
  `DAST_SKIP_SCHEMA_CREATE=1`; auto-create is dev/test only.

---

## 4. The scan lifecycle

```
 Authorize  →  Recon  →  Crawl  →  Probe  →  Verify  →  Score  →  Report  →  Triage  →  Retest
    │            │          │         │          │          │         │          │          │
  human       passive     static/   payloads  mandatory   CVSS     6 output   status     re-runs the
  attests     surface    dynamic   through   confirm-    v3.1      formats   lifecycle  exact check
  in writing   map       + import  executor   ation      metrics             per finding
```

**1. Authorize.** No request is sent to any host without a stored authorization record
naming a human attester. This is a hard gate, not a warning.

**2. Recon.** Non-intrusive surface mapping — DNS, service/port discovery, TLS
configuration, SPF/DMARC posture, cloud-storage exposure, subdomain-takeover
candidates.

**3. Crawl.** The static crawler follows links and forms. The dynamic crawler drives a
headless Chromium to discover client-side routes, JS-injected links and forms, and
XHR/fetch endpoints on single-page applications. Existing traffic can be imported
directly from HAR, OpenAPI/Swagger, or Postman collections. Authenticated crawls log
in first and reuse the session for the whole run. Output is a deduplicated list of
**injectable inputs** — query parameters, form fields, headers, JSON body fields.

**4. Probe.** Checks never touch the network themselves. They emit `Probe` objects
that the executor sends through the scope-guarded HTTP engine. This keeps every
payload subject to the same gate and the same rate limits.

**5. Verify.** A suspicious response produces a `Candidate`, not a finding. Each check
runs a class-appropriate confirmation — differential response comparison, boolean
inference, time-based inference, out-of-band callback receipt, or live-sink error
confirmation. **A candidate that fails verification is discarded and never surfaced.**

**6. Score.** The check declares CVSS v3.1 base metrics for the vulnerability class it
proved; score and vector string are computed from those metrics, so they can never
disagree with each other. A finding reported at another severity than the class's
default carries that branch's own metrics, so its score falls in the same band as its
severity.

**7. Report.** Six output formats plus compliance mapping and diff-against-previous-scan.

**8–9. Triage and retest.** Findings carry a stable cross-scan fingerprint and a
persistent status. A retest re-runs that finding's exact check through the same gates
and automatically sets *fixed* or *confirmed*. `POST /scans/{id}/retest` retests a
whole scan's open findings as one scan: the policy is just their checks (each finding
id maps to the check that reports it, `also_emits`), the surface is just their pages and
inputs (no crawl), and the target, settings, login and session keeping are the scan's.
On completion its diff against that scan closes a finding as *fixed* only where its
check ran, its page and input were tested and the scan finished; reproduced findings
are *confirmed*; the rest are *not re-tested* and keep their verdict. Destructive
checks need `allow_destructive` again. A retest is never the diff baseline of a later
scan, and views that read a host's newest scan (technologies, scheduled reports)
prefer its newest full-catalog scan.

---

## 5. Discovery capabilities

| Capability | Detail |
|---|---|
| Static crawl | Links, forms, depth- and page-bounded (`max_depth` ≤ 10, `max_pages` ≤ 2000). Also seeds from `robots.txt` and `sitemap.xml` (including sitemap indexes), mines same-origin JavaScript bundles for API paths, and walks JSON responses for URLs |
| URL templating | Numeric, UUID, hash and token path segments collapse to one template (`/user/{id}`); after two concrete URLs of a template, further matches do not consume page budget. Templated segments become path injection points |
| Injection points | Query, form body, file upload, path segments, JSON body fields, selected request headers, and cookies the target sets. Header points are tested on the first 10 endpoints (`DAST_MAX_HEADER_INPUT_ENDPOINTS`) |
| Seed-page signals | A single-page-app shell fetched without a browser, or a WAF bot-challenge page (Cloudflare, Akamai, Imperva, AWS WAF, DataDome, PerimeterX), is detected and reported as a coverage warning. Behind a challenge page, HTTP-derived findings are withheld because they would describe the WAF |
| Dynamic crawl (SPA) | Headless Playwright Chromium; discovers client-side routes, XHR/fetch endpoints, and JSON and form POST bodies. **Scope is enforced by request interception** — the browser aborts any out-of-scope request, including subresources. The dashboard enables it by default when the server has a browser |
| Traffic import | HAR files, OpenAPI/Swagger specs (every operation fuzzed), Postman collections |
| Authenticated scanning | Form login with success assertion; session cookie reused across the crawl. Multi-identity mode supplies a second credential set for access-control differential testing |
| Auth coverage differential | Compares authenticated vs unauthenticated reachable surface and reports the delta |
| API discovery | GraphQL introspection, exposed API documentation endpoints, admin interface discovery |
| Mobile | Android APK and iOS IPA static analysis (secrets, cleartext traffic, weak crypto, insecure config, exported components); extracts the app's first-party backend endpoints, which can then be scanned as web targets |
| Recon | Subdomain discovery, port/service scan, TLS inspection, SPF/DMARC, public cloud-storage buckets |

### 5.1 Mobile app scanning

`POST /mobile/scan` (operator) statically analyses an uploaded mobile package. The
package is sent as the **raw request body** (`application/octet-stream`); the
attestation and options are query parameters — `authorized_by`, `confirm=true`
(required, same attestation as any scan), `filename` (`.apk` / `.ipa`, used for the
`apk://` / `ipa://` reference), `scan_backend`, `override_verification` and optional
`workspace_id`. The upload is streamed to a temp file under a hard size cap
(`DAST_MOBILE_MAX_UPLOAD_MB`, default 200 → `413`), analysed off the event loop, and the
temp file is always deleted. A file that is neither a readable APK nor IPA returns `422`.

The findings are persisted through the **normal findings path** as a completed scan of
kind `mobile` (seed `apk://<name>` / `ipa://<name>`), so they appear in the issue list,
`GET /scans/{id}/findings`, and the reports — where the HTML report gains an **OWASP
MASVS** coverage section grouping the mobile findings by MSTG category. The response is
the mobile result view (platform, package reference, MASVS summary, findings), also
retrievable at `GET /mobile/scan/{id}` (viewer, visible scans).

When the app exposes first-party backend endpoints and the caller passes
`scan_backend=true`, a real backend DAST scan is auto-launched from the app's discovered
endpoints and inputs; its id is returned as `backend_scan_id`. Every discovered host
first passes the **normal scope / authorization / egress / verification gates**
(`DAST_REQUIRE_TARGET_VERIFICATION` respected) under the caller's `authorized_by`
attestation — the bridge can never scan a host the operator has not attested to.

---

## 6. Detection engine

### 6.1 Catalogue — 91 checks

| Category | Checks |
|---|---|
| **Injection** | SQL injection (error-, boolean-, UNION-, time-based, and out-of-band), NoSQL, LDAP, XPath, OS command injection (in-band + out-of-band), SSTI, PHP code injection, JavaScript code injection, CRLF/response splitting, mail header injection, CSS injection, XXE (in-band + OOB), HTTP parameter pollution |
| **Cross-site scripting** | Reflected, stored, DOM-based (browser-driven), ASP.NET cookieless XSS |
| **File & path** | Path traversal / LFI (including PHP wrappers), remote file inclusion, unrestricted file upload, sensitive file exposure (archives, backups, `.pem`, `.jks`, `.p12`, `id_rsa`), directory listing |
| **Access control** | IDOR / BOLA (cross-identity differential), mass assignment, BOPLA / excessive data exposure, CSRF (missing and static tokens), dangerous HTTP methods, authorization matrix |
| **Authentication & session** | Session fixation, session hygiene, cookie flags, default credentials, weak lockout, OTP brute-forceability, user enumeration, password-reset weaknesses, identity flows, JWT weaknesses (`alg=none`, weak secret, missing `exp`, `jku`/`x5u`/`kid` injection) |
| **Server-side request** | SSRF (out-of-band confirmed), open redirect, host header injection, HTTP request smuggling (CL.TE / TE.CL timing), web cache poisoning |
| **Configuration & transport** | Security headers, CSP analysis, legacy headers, CORS misconfiguration, TLS configuration and certificate trust, insecure transport / mixed content, cross-domain policy files, `security.txt`, TRACE/TRACK, server config |
| **Information disclosure** | Error messages, path disclosure, internal IP disclosure, `phpinfo`, HTML comments, secrets in URLs, sensitive data exposure (API keys, PEM blocks, JWTs, bulk email, Luhn-valid card numbers) |
| **Components & client-side** | Known vulnerable components (NVD/OSV intelligence), dependency analysis from outside (exposed lockfiles and manifests, library banners inside bundled JavaScript and webpack `*.LICENSE.txt` files, public source maps — see §6.7), Subresource Integrity, outdated JavaScript libraries, Flash content |
| **API & modern** | GraphQL (introspection, suggestions, batching), rate limiting / throttling, WebSocket cleartext and origin validation |
| **Business logic** | Numeric tampering (negative/zero price and quantity acceptance); single-use code reuse — a coupon, voucher or reward code from a recorded request redeemed a second time, one request after the other (destructive opt-in) |
| **Deserialization** | Serialized-object exposure and active error-based sink confirmation |
| **AI features (OWASP Top 10 for LLM applications)** | Task hijack / prompt injection on task endpoints such as translate or summarise (LLM01), model output written into pages without encoding (LLM05), system-prompt disclosure (LLM07, reported unverified). Runs only on prompt-shaped inputs of AI-feature endpoints, at most five model calls per endpoint, deep profile only |

### 6.1.1 Payload variants — coverage behind input filters

A check sends one canonical payload per technique. When the target's input layer
pattern-matches that exact string and blocks or strips it — an application WAF rule, a
keyword denylist — the check would otherwise see no signal and report the input clean,
a false negative with a real vulnerability behind a lenient filter. `detection/payloads/variants.py`
supplies equivalent spellings of the *same* payload (mixed case, SQL comment-spacing,
HTML numeric entities, an extra URL-encoding layer for double-decoding bugs) that are
tried **only when the canonical payload drew a visible block** the baseline did not
(`looks_filtered`: a status jump into a block range, or a known appliance block-page
phrase). Three properties keep this a coverage mechanism and not an evasion one:

* **The oracle is unchanged.** A variant becomes a finding only on the check's existing
  proof — the surfaced UNION token, the vendor SQL error, the confirmed break-out. A
  variant whose transform did not survive the application's decoding simply fails that
  proof and is discarded, so a variant can never manufacture a false positive.
* **Filter-triggered and bounded.** On an unfiltered target the check sends exactly what
  it did before; a filtered input costs at most `MAX_VARIANTS` (6) extra requests.
* **Scoped and paced.** Every variant goes through the same scope-guarded, rate-paced
  prober, so it reaches only the authorized target and never bursts.

Wired into the SQL-injection UNION path today (its token-surfacing oracle is independent
of how the payload is spelled); the module is reusable by the other injection checks. A
finding reached through a variant records the transform in `evidence.filter_bypassed` as
a coverage note — it is not a second vulnerability.

### 6.2 The verification requirement

This is the single most important design property of the engine.

> A `Candidate` is a suspected vulnerability. A `Finding` is a **verified** one.
> The type system enforces the distinction: a `Finding` only comes into existence
> after a check's verification pass has succeeded. Candidates are never surfaced to
> users, never counted, and never appear in a report.

Verification techniques by class:

| Technique | Used for |
|---|---|
| Differential response analysis | SQLi (boolean), IDOR/BOLA, auth coverage, mass assignment |
| Deterministic marker reflection | XSS, SSTI, command injection (e.g. `DAST$((7*7))END` → `49`) |
| Joined token with an unrunnable control | SQLi (UNION) — the database must join two markers the payload keeps apart with SQL (`'a'\|\|'b'`), and the same payload with `SELECT` misspelt must not surface its own token as often: a page that strips punctuation from an echo of the input joins the markers too, a database cannot run the misspelt copy |
| Time-based inference | Blind SQLi, request smuggling |
| Out-of-band callback receipt | SSRF, blind command injection, blind SQLi, RFI, OOB XXE — **near-certain proof**, since the callback can only originate from the target executing our payload |
| Live-sink error confirmation | Active deserialization |
| Second-request confirmation | Stored XSS, session fixation, cache poisoning |
| Computed canary | AI task hijack — the model must output a hyphen-joined word pair that appears nowhere in the request, twice with different pairs |

Every finding also carries a `verified` flag with a strict meaning: **true only when a
reproducible positive signal backs it** — a proving response showing the marker,
error or difference the check keyed on, an out-of-band callback, a replay that
confirmed it, or a fact read directly off a response (a missing header, a disclosed
version). Findings that rest on inference (a privileged path that merely looks
restricted, a version-derived CVE, a rate limit that was not observed) are reported with
`verified=false` and an `evidence.verification` note saying what would confirm them.

After the scan, **HIGH and CRITICAL findings are replayed once** (up to 50 per scan)
and marked `evidence.reverified`. `DAST_REVERIFY=0` turns this off.

### 6.3 Scan policies

A scan policy selects entries from the check catalog (`GET /checks`: every engine check
plus the post-scan TLS, smuggling, mail DNS, cloud storage, WebSocket, session fixation
and logout steps). Built-in policies are computed from each check's declared OWASP
category, CWEs and kind, and the compliance policies from the framework mappings, so a
new check joins every policy whose rule it meets. The `profile` field on scans, saved
targets, schedules and group scans carries the policy id (`policy` and `scan_policy`
are accepted as aliases); the CLI flag is `--scan-policy` (`--profile` still works).

| Policy | Contents | Typical use |
|---|---|---|
| **Full scan** (`deep`) | The whole catalog, subject to per-scan flags | Scheduled assessments, pre-release gates, staging |
| **Light** (`light`) | Recon, server configuration, passive disclosure, a small set of cheap active checks, and the post-scan steps. No injection sweeps, no browser tier, no out-of-band, nothing destructive | Frequent scanning, production, first-pass triage |
| **Vulnerabilities only** | Every check whose findings are vulnerabilities; no hardening checks or notes | Lower-noise assessments |
| **Crawl only** | No checks; crawl and input discovery only | Confirming scope and sign-in |
| **Injection**, **Cross-site scripting**, **SQL injection**, **Access control**, **Authentication and session** | One class each, by OWASP category or CWE | Targeted re-tests, faster CI gates |
| **PCI DSS 4.0**, **OWASP Top 10**, **ISO/IEC 27001**, **CWE Top 25** and the other frameworks | Every check that can report a CWE the framework's controls map | Scans whose compliance report is the deliverable |
| **Custom** (`custom-…`) | Checks an operator ticked; optionally every check added later | Organisation-specific policies |

A policy only narrows: destructive checks still need `allow_destructive`, out-of-band
checks a reachable collaborator, browser checks rendering, IDOR a second identity. The
scan result records the policy (`result.policy`: id, name, the checks it ran and the
ones it left out); a narrower policy adds a coverage warning; compliance marks a
control *not assessed* when the policy ran none of its checks and caveats one it
partly tested; a diff never calls a finding fixed when the current policy left out a
check the baseline ran. A custom policy a saved target or schedule uses cannot be
deleted.

**Attack settings.** A custom policy may also say which discovered inputs the active
pass attacks (`attack`: `locations`, `max_inputs_per_page`, `route_samples`,
`header_endpoints`); every field left out keeps full coverage (header and route limits
then follow `DAST_MAX_HEADER_INPUT_ENDPOINTS` and `DAST_ROUTE_INPUT_SAMPLES`). The engine
records each input it left out and why (`inputs_location_skipped`, `inputs_page_capped`,
`inputs_route_repeats`, `inputs_capped`, and the keys in `inputs_left_out`); the coverage
warnings name the counts, and a diff never calls a finding on a left-out input fixed.
Payload tiers (fewer payloads per check) are deliberately not offered: no check splits
its payloads by cost, and a cut there would need recall proof per check.

**Discovery workspace.** `GET /discovery` lists the hosts found under the organisation's
domains, each with an exposure score (0-100, band, and the reasons that earned it;
reports/exposure.py). A run (`POST /discovery/run`, in the background) looks up each
root — the seed domains, plus the registrable domains of saved targets and scanned hosts
unless turned off — in the certificate logs (only when the related-hosts lookup switch
is on) and DNS, resolves CNAMEs, skips exclusions (`*.dev.example.com`) and dead names,
and records first and last seen. The score reads only the host's name (admin, ops tool,
database, non-production, legacy, sign-in), its DNS (a CNAME to a takeover-prone service
with no address, a public name on a private address), whether and when it was scanned,
and its open issues from scans the caller can see. A discovered host that is already
authorized for scanning, on a scheme its scope rules allow, also gets one GET of its home
page per run (`check_authorized` in `PUT /discovery/settings`, on by default;
`AppState.fetch_discovered_home`): through the scan scope gate and egress policy, HTTPS
first then plain HTTP, no redirects followed. What it showed (status, title, Server
header, a sign-in form, a default server page, a directory listing, plain HTTP only) is
kept on the host (`discovered_hosts.answer`) and adds reasons to the score. Every other
host is never sent anything. With certificate logs on, the settings' `organisations` (subject organisation names) are
searched for in crt.sh, finding hosts under other domains the organisation owns; the
addresses of hosts found are looked up in reverse DNS (DNS only), keeping names under known
domains. `POST /discovery/authorize` (hosts, scheme, `authorized_by`,
`confirm`) authorizes hosts on the list for scanning, each through the same function as
creating a target (scope rule, attestation, egress policy, ownership verification) and
each with its own outcome; newly authorized hosts get their home page fetched at once
(the answer waits up to 60 s; fetches still running then carry on in the background and
the answer says so with `checked: -1`).
Hosts can be ignored and restored; `GET /discovery.csv`
exports the list with the answer; scanning one goes through the usual target creation
and attestation.

**Scan windows and continuations.** A scan, saved target, schedule or group scan may carry
a `window` (`days` 0 = Monday, local `start`/`end` "HH:MM" with an end at or before the
start running past midnight, IANA `timezone`, `continue_next`; scheduling/window.py).
A scan created or fired outside it gets status `waiting` with `result.not_before`; the
scheduler tick (lease holder) releases due scans to the queue, and the runner re-checks
at start in case the queue held it past the window. While running, the probing deadline,
crawl budget and post-scan budget are bounded by the window's close (less 120 s for
re-verification and the result); a scan cut by it stops with "the scan window closed".
The engine records the active pass's unfinished inputs (`inputs_untested`). With
`continue_next`, a continuation scan (`continues`) is created waiting for the next
opening; `POST /scans/{id}/continue` does the same for any stopped scan with work left.
A continuation tests the untested inputs on the pages already found (no crawl), or
scans in full if the source stopped during its crawl. Like a retest, it is never a later
scan's diff baseline. A waiting scan is cancelled at once.

**Signing in.** `POST /sign-in-check` takes a /quickscan body (and its attestation),
signs in through the same code path the scan runner uses (`AppState._sign_in`), then
fetches the check page (the login's verify URL, else the target) signed in and signed
out and reports both views, whether they can be told apart, and the sign-out signals
the session keeper will watch; no scan is created. A form or browser login can carry a
TOTP secret (`login.totp_secret`, base32 or an `otpauth://` link; RFC 6238, SHA1/256/512,
6-8 digits) and submits the current code after the password, at every sign-in including
the keeper's re-logins. `login.signed_out_contains` (text or `/regex/`) and
`login.signed_out_redirect` add the operator's own sign-out signals to the keeper's.

**Sign-in profiles.** `GET/POST /sign-in-profiles`, `PATCH/DELETE /sign-in-profiles/{id}`
(api/routes_sign_in_profiles.py) store one credential set (`login`, `auth_headers`,
`oauth` or `dynamic_token`) under a name and a list of host patterns (fnmatch, lower-case;
`*` alone is refused). Credentials are Fernet-encrypted like a saved target's and never
returned; the list shows a non-secret summary and the saved targets using each profile.
`sign_in_profile` on /quickscan, /sign-in-check, /campaigns and /targets (create and
patch) replaces the credentials in that body (both at once is a 422); a
`secondary_login` may still ride beside it. The profile is resolved per scan
(`AppState.profile_scan_kwargs`): an unknown profile or a host it is not for is a 422
raised before scope is touched or a host authorized; its login must pass the same scope
rule as a login given directly, and its token endpoints are authorized under that
scan's attestation. A saved target stores only the profile's id
(`scan_targets.sign_in_profile_id`), so a changed password reaches every target at its
next scan; a profile in use is not deletable (409). Saving a profile authorizes nothing.

**Personas.** `personas` on /scans, /quickscan and /targets (create and patch): up to five
other accounts (`label`, unique; `level` `lower` or `peer`; exactly one of `login` (a
form login or session cookie, not digest) or `auth_headers`), stored encrypted with the
scan or target (scanner/personas.py) and never returned; a target's personas still apply
when it signs in with a sign-in profile. The older `secondary_login` is the persona
`second identity` at level `lower`, so its findings read as before. At scan time each
persona signs in on its own engine (`AppState._identities`; login pages count toward the
scan's origins and TLS-verified hosts); how each did is in `result.identities`, and one
that could not sign in is named in the coverage warnings while the rest still run. The
IDOR/BOLA check asks every signed-in persona for the main account's objects and reports
one finding per input naming each that read it (`evidence.identities`); the vertical
privilege-escalation check asks only `lower` personas, each for the pages the app links
for the main account and not for it. The main account should be the most privileged.
On the command line (local and `--server` scans): `--persona LABEL:LEVEL:USER:PASSWORD`
signs in on the main `--login-url` page, `--persona-token LABEL:LEVEL:TOKEN` sends a
bearer token; both repeatable. "Since last scan" counts an IDOR or privilege-escalation
finding as re-tested only when the accounts that found it signed in again.
The two checks count what they had to test (`result.access_tested`: `objects`,
`privileged_pages`, and the id-bearing page paths seen); when other accounts signed in and
a check had nothing to ask them about, the coverage notes say so. Ids inside crawled page
paths are tested too: a crawled page whose path holds exactly one identifier (number,
UUID, cuid, ObjectId, ULID) is an object page, up to three per template and twenty per
scan. Its object text is the visible text the main account's page shows that neither the
page of an absent id of the same shape nor a sibling page in the same layout (another
object of the template, else the crawled page above it) shows; with no sibling, nothing is
concluded. Another identity reads the object when its page shows at least 80% of that
text; an anonymous visitor who sees it makes the page public. A persona marked
`shares_data` (a teammate; only with level `lower`; CLI level `team`) is never asked for
objects.

**Signed in or out.** Signed-in and signed-out views are compared by body, by a success
marker, or, when the check page redirects a signed-in visitor (a dashboard to its default
view), by where each is sent (`detection/signed_in.py`). The sign-in check names a check
page that answers 4xx/5xx to a signed-in visitor and suggests the page the login landed
on. A one-time-code field is recognised by whole words (`otp`, `mfa`, `2fa`, `totp` as
tokens after camelCase is split, `scanner/http_engine/otp.py`), never by letters inside a
word, and a neighbouring form control is never read as a field's label.

**Probes with no answer.** A probe that gets no response at all (a time-out, a dropped or
refused connection) is sent once more, as a rate-limited one is (`detection/retry.py`), and
this time allowed 60 seconds instead of the engine's 15: a target that serves one session's
requests one at a time (PHP locks the session for each request) answers a fast probe only
after the slow ones queued ahead of it, so a resend under the same limit times out again. One
still unanswered is counted against its check (`throttled_probes.unanswered_by_check`) and
the coverage notes name those checks. A probe the scope gate refused is never re-sent, nor
is one marked `expecting_delay`: time-based payloads, including the shorter sleep that
confirms one, and every probe that makes the target fetch the collaborator (out-of-band SQL
and command injection, SSRF, remote file inclusion, XXE), which often get no answer by
design. After 5 resends in a row that also got no answer (`UNANSWERED_GIVE_UP_AFTER`), the
target is taken to have stopped answering and unanswered probes are counted without a
resend (`unanswered_not_resent`) until one gets an answer again. A resend refused by a rate
limiter goes through the 429/503 retry like any other refusal. A
policy's `payload_limit` (attack settings) caps each injection technique at its first N
payloads; a scan that used it calls no finding of a check that honours the limit fixed
(`payload_limited` on the check and its catalog entry; checks that try every payload anyway
are judged as usual).

**Changed pages only.** `POST /scans/{id}/incremental` starts a scan with the same target,
settings, login and window (`scans.incremental_of`). Its crawl and its passive, site and
flow checks run as usual; after the crawl, each page's input signature (a hash of the
method, location and name of its inputs, `AppState.page_signatures`) is compared with the
compared scan's saved inputs, and the active pass leaves out the inputs of unchanged pages
that the compared scan attacked (`detection.attack.Unchanged`; counted as
`inputs_unchanged`, the pages recorded as `inputs_unchanged_pages`). An input that scan
never attacked (its active pass stopped first, `inputs_untested`, or its policy left it out,
`inputs_left_out`) is attacked now even on an unchanged page; when that scan cannot say
which inputs it attacked (its lists overflowed, or it was itself a changed-pages scan),
every page is attacked. `result.incremental` lists new, changed and gone pages, the inputs
on unchanged pages that scan never tested (`untested_before`; those attacked now are counted
as `inputs_unchanged_untested`) and the open findings carried from unchanged pages; a
diff never calls a finding with a parameter on an unchanged page fixed. It is compared only
with a whole scan (not a retest, continuation or changed-pages scan), does not carry the
destructive opt-in over, and, like a retest, is judged against the scan it carries on and
is never another scan's baseline or a host's newest full scan.

**Speed and limits.** A scan, saved target, schedule or group scan may carry a
`speed` object: `concurrency` (active-pass tests in flight, 1-8), `browser_concurrency`
(pages the browser checks load at once, 1-8), `time_limit_minutes` (at least 5) and
`request_budget` (at least 100). Unset fields take the deployment's values
(`DAST_ACTIVE_CONCURRENCY`, `DAST_BROWSER_CONCURRENCY`, `DAST_SCAN_TIMEOUT_SECONDS`,
`DAST_SCAN_REQUEST_BUDGET`). The time limit cannot exceed the deployment's, because the
queue's job timeout is derived from it; the request budget may go up to
`DAST_SCAN_REQUEST_BUDGET_MAX`. `GET /scan-limits` returns the defaults and ceilings, and
a value past a ceiling is refused with 422 before anything is authorized. The crawl
gets a third of a scan's own time limit, as it does of the deployment's. Concurrency
only changes how many tests run together, never which; timing checks keep the wire to
themselves. The result records what the scan ran with (`result.speed`), and while the
active pass runs the progress carries `eta_seconds` (extrapolated from the units done,
never past the deadline) and `deadline_at`.

### 6.4 Risk classes — what a check is permitted to do

Every check declares a risk class. This is the control that makes production scanning
defensible.

| Risk class | Behaviour | Enabled by |
|---|---|---|
| `PASSIVE` | Inspects responses already received. Sends nothing extra | Always |
| `SAFE` | Sends benign, non-mutating probes | Always |
| `INTRUSIVE` | Sends attack payloads that may create log noise | Active scans (default on) |
| `DESTRUCTIVE` | Sends real attempts that change state or consume quota — login/OTP brute force, rate-limit exhaustion, request smuggling, business-logic tampering | **Explicit `--allow-destructive` opt-in only**, and audit-logged |

### 6.5 Configuration-gated capabilities

These capability groups are present but **inactive unless configured**. They must be
switched on before an evaluation or acceptance run, or they will appear absent:

| Capability | Requirement |
|---|---|
| DOM-XSS, browser-storage secrets, postMessage | The `[browser]` extra (Playwright + Chromium); run in every active scan, browser crawl or not. `DAST_BROWSER_CHECKS=0` turns them off |
| WebSocket testing, client-rendered routes | Dynamic mode — `--dynamic` and the `[browser]` extra |
| Brute-force, rate-limit, smuggling, business-logic checks | `--allow-destructive` |
| Blind SSRF / RFI / OOB SQLi / OOB command injection / OOB XXE | An OAST collaborator URL reachable from the target (`DAST_OAST_BASE_URL`) |
| IDOR / BOLA | A second set of credentials for the cross-account differential |

---

### 6.6 Vulnerability intelligence feed

Component-version checks correlate detected software (jQuery, nginx, Django, …) against
a **persisted, versioned CVE feed** rather than a hard-coded table. The feed is seeded
from bundled data on first run and refreshed from OSV.dev (package ecosystems) and
NVD 2.0 (server software). At API and worker startup the process registers a DB-backed
feed provider (`set_feed_provider`) and seeds an empty table, so every check reads the
current feed for that database.

| Route | Role | Purpose |
|---|---|---|
| `POST /intel/refresh` | admin | Refresh the feed (optional `{ "only": ["jQuery", …] }`); runs off the event loop, then clears the feed cache. Returns `{changed, records, products, errors, content_hash, sources}` |
| `GET /intel/status` | admin | Per-source freshness: `last_fetched_at`, `last_success_at`, `record_count`, `content_hash`, `last_error` |

The refresh is **idempotent** (skips the write when the upstream content hash is
unchanged) and **degrades gracefully offline** — a source that cannot be reached is
recorded in `last_error` and its existing coverage is preserved, so a transient outage
never shrinks coverage. Set `DAST_INTEL_REFRESH_HOURS` (default off/`0`) to have the
scheduler-lease holder refresh periodically; `NVD_API_KEY` raises NVD's rate limit. A
one-off refresh is also available as `python -m detection.intel.update`.


### 6.7 Dependency analysis (software composition, from outside)

`detection/checks/dependencies.py` reads a site's third-party packages off what it
serves, once per host, through the scope-guarded prober:

| Source | What is read | Finding |
|---|---|---|
| Lockfiles and manifests in the web root: `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `composer.json`, `composer.lock`, `vendor/composer/installed.json`, `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `Gemfile.lock` | Every package at its exact version, and whether the file marks it development-only | `sensitive-file-exposure` (Low) per file |
| The same-origin scripts of up to 6 pages (30 scripts) | Curated licence banners (`/*! jQuery v3.4.1`, `@license Angular v12.2.0`, lodash's `VERSION`, …) in the script and in the `*.LICENSE.txt` webpack extracts them to | — |
| Source maps: the script's `sourceMappingURL` / `SourceMap` header, else `<script>.map` | `node_modules/<package>` paths; versions from banners or bundled `package.json` in the source text | `sensitive-file-exposure` (Low, CWE-540) per host |

Each package at a known version is matched against advisories and reported as
`known-vulnerable-component`, with the same product name the header and filename
fingerprints use ("jQuery"), so one library is one finding per host. Packages a
lockfile marks development-only are never reported; packages whose lockfile does not
say (`yarn.lock`, `Gemfile.lock`) are rated Low, with the advisories' rating kept as
`advisory_worst_severity`. Evidence carries `fixed_in`, the lowest release that fixes
every advisory found.

**Advisory source.** `detection/intel/advisories.py` queries OSV.dev (`/v1/querybatch`,
then each advisory), which covers npm, Packagist, PyPI and RubyGems. Only package names
and versions are sent, never the target's address; results are cached for 12 hours.
`DAST_ADVISORY_LOOKUP=0` turns it off: only packages in the bundled feed are then
matched, and a failed lookup falls back the same way and says so on the lockfile
finding.

Every package read, vulnerable or not, is kept in the scan result (`components`) and
listed in the CycloneDX SBOM export (`reports/sbom.py`); development-only packages are
left out.

### 6.7 HTTP Digest authentication

In addition to form login, session-cookie reuse, static auth headers and OAuth2, a scan
may authenticate with **HTTP Digest**. In the scan login block set `mode: "digest"` with
`login_url` (a Digest-protected URL), `username` and `password` (and optional
`success_contains` / `failure_contains`). The password is encrypted at rest exactly like
a form-login password and is **never returned** (the login summary reports `mode:
"digest"` without it); the `login_url` host is scope- and authorization-checked like any
credentialed endpoint, and its TLS certificate is verified.

Before the crawl the scanner performs the challenge-response handshake (fetch the `401`
challenge, compute the credentialed header, re-request) and, on success, installs the
`Authorization` header on the engine; a `SessionKeeper` re-runs the handshake if the
session is lost mid-scan. **Limit:** Digest binds each response to the nonce, method and
URI, but the guarded HTTP engine exposes only a single default-header hook (no
per-request header callback), so the installed header is the one computed for a `GET` of
the seed URL — valid where the server accepts nonce reuse (`qop=auth`); strict per-URI
servers rely on the re-auth path. Full per-request Digest signing would require an engine
request hook that is intentionally not added here.

---

## 7. Risk scoring and classification

**CVSS v3.1 base scoring** is implemented directly from the specification equations
(§7.1 and Appendix A) as a pure, deterministic function. Each check declares the
metrics appropriate to what it actually proves — attack vector, complexity, privileges
required, user interaction, scope, and CIA impacts — and the score and vector string
are derived from those metrics.

This matters for report credibility: an earlier table-driven approach gave every High
finding an identical score and an identical vector, making an SSRF and a stored XSS
metrically indistinguishable. A vector is a claim about how a vulnerability behaves,
so it is per-class. A guardrail test enumerates the entire engine and fails the build
if any check ships without declared metrics.

**Severity and score agree on every finding.** Severity is the rating a pipeline gates
on and triage sorts by; the CVSS score of each finding sits in the same band (NVD's:
Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0). A check that reports a
weaker branch — a token without an expiry, a wildcard CORS header, a suspected rather
than demonstrated cache poisoning — scores that branch on what it showed rather than
inheriting the class's worst case, and disclosure and hardening findings score Low.
The one stated exception is cross-site scripting: CVSS scores it by its impact in the
victim's browser (FIRST's own reflected-XSS example is 6.1, Medium), while it is rated
High, as Burp Suite, ZAP and Invicti rate it; the report gives that reason beside the
score. Guardrail tests hold every check and every severity branch in the source to the
rule.

**Observed at the edge or the application.** Behind a CDN, some measurements are of the
CDN: the TLS handshake and certificate, request smuggling and cache poisoning. When the
scan detects a CDN in front of the host, those findings say they were observed at the
CDN's edge and that the origin server behind it was not tested directly, so the fix is
made where the CDN is configured. Findings read from the application's own responses are
attributed to the application.

Every finding also carries:

- **Severity band** — `critical` / `high` / `medium` / `low` / `info`
- **Observed at** — `edge` (with the CDN's name) or `application`, where it applies
- **Confidence** — 0.0–1.0, populated on every finding
- **CWE identifier** and **OWASP Top 10** / **OWASP API Top 10** category
- **Evidence** — the sanitised proving request/response transaction
- **Remediation guidance**
- **Reproduction command** — a shell-safe `curl` built from the *captured* transaction

---

## 8. Accuracy and false-positive control

### 8.1 Benchmark results

Measured against a labelled corpus of matched vulnerable and safe endpoints. Each
category is scored as a binary classifier across the **whole** corpus, so a check
firing on a safe endpoint counts as a false positive. Youden score = recall − FP rate;
1.0 is perfect.

| Category | Cases | Recall | FP rate | Precision | Youden |
|---|--:|--:|--:|--:|--:|
| Command injection | 24 | 100.0% | 0.0% | 100.0% | 1.000 |
| CSS injection | 24 | 100.0% | 0.0% | 100.0% | 1.000 |
| Mail injection | 24 | 100.0% | 0.0% | 100.0% | 1.000 |
| Malformed input | 24 | 100.0% | 0.0% | 100.0% | 1.000 |
| Open redirect | 24 | 100.0% | 0.0% | 100.0% | 1.000 |
| Path traversal | 24 | 100.0% | 0.0% | 100.0% | 1.000 |
| SQL injection | 24 | 100.0% | 0.0% | 100.0% | 1.000 |
| SSTI | 24 | 100.0% | 0.0% | 100.0% | 1.000 |
| XSS | 24 | 100.0% | 0.0% | 100.0% | 1.000 |
| **Overall** | **216** | **100.0%** | **0.0%** | **100.0%** | **1.000** |

**Stated honestly:** this is a *self-hosted* corpus structured the same way as the
OWASP Benchmark (labelled cases, per-category confusion matrix) — it is not an
official OWASP Benchmark run, which requires a deployed Benchmark instance and a
Maven/Java build. The harness accepts the official expected-results file, so an
official run can be scored with the same tooling. The corpus covers the injection
classes the engine targets and reports numbers only for those; it does not claim
coverage of classes it does not test.

### 8.2 Design controls against false positives

1. **Mandatory verification** — unverified candidates are structurally incapable of
   becoming findings.
2. **Deterministic markers** — payloads carry computed markers (arithmetic results,
   unique tokens) rather than relying on generic error-string matching.
3. **Out-of-band proof for blind classes** — a callback our collaborator receives can
   only have been made by the target.
4. **Confidence scoring** — every finding carries a numeric confidence for triage
   ordering.
5. **Cross-scan fingerprinting** — a finding disposition (including *false positive*)
   persists across scans, so a rejected finding does not return as new noise.
6. **Honest vocabulary** — compliance results use `gap` and `no_issues_observed`,
   never "compliant". The scanner reports what it observed, not what it certifies.

---

## 9. Safety, non-disruption, and legal defensibility

### 9.1 The gates

Every outbound request must pass **all three** gates. None can be bypassed by a check,
because all are enforced inside `ScopeManager.guard()` — a single chokepoint called
by the HTTP engine before every request **and re-checked at the wire** via an httpx
event hook, so even a followed redirect is gated.

| Gate | Rule |
|---|---|
| **Scope** | The URL must match configured allow rules (host / scheme / port / path). Exclusions win. **Deny by default**. Scans can add per-host exclude-path regexes |
| **Authorization** | The target host must have an explicit, human-confirmed authorization record before any request is sent. A scan of an unauthorized target is refused with HTTP 403 |
| **Egress** | The scanner never contacts link-local ranges or cloud-metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`, `metadata.google.internal`), whether named directly or reached through DNS. The hostname is resolved once, judged, and the connection is **pinned** to that address, so DNS rebinding cannot swap in a blocked address. `DAST_BLOCK_PRIVATE_TARGETS=1` also refuses loopback and RFC 1918 (hosted deployments); `DAST_ALLOW_PRIVATE_TARGETS=1` lifts the policy |

**Ownership verification.** With `DAST_REQUIRE_TARGET_VERIFICATION=1`, a host must
first prove ownership — a DNS TXT record at `_novascan.<host>` or a file at
`/.well-known/novascan-verify.txt` — before any scan of it is accepted. A verified
apex covers its subdomains. Admins can override per scan, and the override is
audit-logged.

In dynamic (browser) mode, scope is additionally enforced by **request interception**
inside Chromium — the browser aborts out-of-scope requests, including subresources
such as images, fonts, and third-party scripts.

### 9.2 Load and blast-radius controls

| Control | Default |
|---|---|
| Max concurrent requests | 5 |
| Per-host request rate | 10 requests/second; per scan via `rate_limit_rps` (max 100) or globally via `DAST_DEFAULT_RPS` |
| Adaptive backoff | On 429/503 or `Retry-After`, that host backs off (Retry-After honoured up to 60 s, otherwise 1 s doubling to 30 s) and recovers on success. Rate-limited hosts are reported as a coverage warning |
| Crawl depth cap | 2 (max 10) |
| Page cap | 50–80 (max 2000) |
| Scan time budget | Configurable deadline; scan ends cleanly as a partial result |
| Request budget | Configurable hard cap |
| Cancellation | Immediate, from API or dashboard |

The **governor** wraps the prober — the single point every check reaches the network
through — so time, request, and cancellation limits apply to the whole scan regardless
of which checks are running. A runaway scan (for example, a large site behind a WAF
that tarpits every request) terminates cleanly and returns partial results rather than
running indefinitely.

### 9.3 Evidence handling and report safety

- **Credential redaction at a single chokepoint.** Every `Finding` sanitises its
  proving transaction on construction — credentials masked in headers, request and
  response bodies, and every string in the evidence (JWTs, bearer/basic values,
  password/token/API-key pairs in form and JSON form, AWS key ids, private-key blocks,
  session cookies), with bodies capped at 32 KiB. This was deliberately centralised:
  redaction previously lived in one helper, and a check that constructed a finding
  directly leaked live tokens into reports. Placing it in the constructor makes that
  bypass impossible.
- **Operator secrets travel over verified TLS.** Target certificates are not verified
  (test and staging targets routinely use self-signed certificates), but requests to
  the login, verification and OAuth token URLs are.
- **The HTML report cannot self-XSS.** Every payload is HTML-escaped on render, so
  opening a report containing a stored-XSS payload is safe.
- **Reproduction commands are shell-safe.** Our payloads *are* command-injection
  strings. Every interpolated value passes through `shlex.quote`, so an analyst
  pasting a reproduction command does not execute our injection payload against their
  own machine.

### 9.4 Audit trail

An **append-only** audit log records every contact, every refusal, every authorization
grant, every scan start and stop, triage decisions, verification overrides and
notification failures, each with the acting user or token. This is the evidence trail
that demonstrates the scanner only ever touched authorized targets. `GET /audit`
(admin) reads the full on-disk history, including the worker's events, with `limit`
and `since` filters; the dashboard shows it under Administration.

---

## 10. Platform security

| Control | Implementation |
|---|---|
| API authentication | Bearer tokens on every control-plane endpoint; tokens stored **hashed** (SHA-256). Unauthenticated routes are an explicit, commented allow-list: `/healthz`, API docs, `/license`, the sign-in steps (`/login`, `/login/mfa`) and the SSO entry points, plus the OAST callback path and read-only report share links (`/share/{token}`, below). A 401 always means "no valid session"; a wrong password or code re-entered inside a valid session (`/me/password`, `/me/mfa/disable`, `/me/mfa/recovery-codes`) is a 403, so a dashboard never signs the user out over a typo. **On in the shipped compose file**; `DAST_AUTH_DISABLED=1` is for throwaway local runs only |
| Sessions | Signing in mints a **session** distinct from an API token: bound to the user (role and disabled state are re-read on every request), expires after `DAST_SESSION_TTL_HOURS` (default 12), records `last_used_at`. `POST /logout` revokes the current session; `GET /sessions` / `DELETE /sessions/{id}` list and revoke your own (admins: anyone's). Disabling, deleting, resetting MFA for, or changing the password of a user revokes their other sessions. API tokens do not expire unless created with `expires_in_days` |
| Password policy | Local accounts: minimum `DAST_PASSWORD_MIN_LENGTH` (default 12), at least 3 of 4 character classes, must not contain the username, must not be on a bundled list of 1,000 common passwords (offline, no network lookup). Enforced on account creation and `POST /me/password`. Salted PBKDF2-HMAC-SHA256 (200,000 iterations) |
| Brute-force lockout | `DAST_LOGIN_MAX_FAILURES` (5) failed password or MFA attempts within 15 minutes lock the username for `DAST_LOGIN_LOCKOUT_MINUTES` (15). Counted per **username**, including names that do not exist, and answered with the same generic 401 (plus `Retry-After` while locked) with a constant-time comparison against a dummy hash, so neither timing nor the lockout reveals which accounts exist. Failures and lockouts are audit-logged; admins unlock with `POST /users/{id}/unlock` |
| Multi-factor authentication | TOTP (RFC 6238: SHA-1, 6 digits, 30 s, ±1 step) with replay protection (a code's time step is never accepted twice) and 10 one-time recovery codes shown once and stored hashed; `POST /me/mfa/recovery-codes` (password + current code) replaces them all. The TOTP secret is Fernet-encrypted. Sign-in becomes two steps (`/login` → `mfa_token`, 5 minutes, single use, not a bearer credential → `/login/mfa`); wrong codes count toward lockout. `DAST_REQUIRE_MFA=1` or `DAST_REQUIRE_MFA_ROLES=admin,operator` gives unenrolled users a session limited to enrollment. Admins reset a lost device with `POST /users/{id}/mfa/reset` |
| Single sign-on (OIDC) | Authorization-code flow with PKCE (S256); state, nonce and verifier stored server-side, single use. ID tokens validated against the IdP's JWKS (key rotation handled) with an RS256/ES256/PS256 allow-list (`none` and HS* refused), exact `iss`, `aud`/`azp`, `exp`/`iat`/`nbf` with 60 s leeway, and nonce. Claims map to roles and workspaces; allowed e-mail domains require `email_verified`. Client secret encrypted at rest and never returned |
| Single sign-on (SAML 2.0) | SP-initiated (HTTP-Redirect AuthnRequest, HTTP-POST ACS), pure Python (signxml). Hardened XML parsing (no DTDs, entities or network), signature verified only against the configured IdP certificate, and every identity read taken from the verified element, which defeats XML signature wrapping; exactly one assertion, Destination/Recipient/Audience/Issuer checks, validity windows with 60 s skew, and single-use InResponseTo |
| SSO hand-off and account linking | After SSO the browser returns to `DAST_PUBLIC_URL` (redirect targets outside it are refused) with a two-minute single-use exchange code in the URL fragment, never a session token. SSO identities never link to accounts that have a local password, so a break-glass admin cannot be taken over through the IdP |
| SCIM 2.0 provisioning | `/scim/v2/Users` and `/Groups` (groups = workspaces) for Okta, Entra ID and similar. Dedicated SCIM tokens (hashed, shown once) are the only credential accepted there and are refused everywhere else. `active: false` disables the account and revokes its sessions. Break-glass accounts are invisible to SCIM |
| SSO-only mode | `DAST_SSO_ONLY=1` disables password sign-in (403) for every account not flagged `break_glass` by an admin; the seeded first admin is break-glass |
| Role-based access control | **viewer** (read only) → **operator** (+ configure scope, authorize targets, run scans, triage) → **admin** (+ manage users, tokens, workspaces, integrations, audit). Enforced least-privilege on every request; the dashboard hides actions a role cannot take |
| Object-level authorization | Scans, campaigns and schedules record their owner and optional **workspace**. Non-admins see only their own records and their workspaces' records; anything else returns 404, so existence does not leak. Records created before ownership existed stay visible to all signed-in users |
| Workspaces and assets | Workspaces group members (with per-workspace roles), scans and an **asset inventory** (host, environment, owner, criticality, tags). Scans link to their asset automatically |
| Report share links | A share link hands one scan's report (HTML, PDF or JSON) to someone without an account. The 256-bit token appears once, in the creation response; only its **SHA-256 hash** is stored and lookups compare digests in constant time. Every link **expires** (default 7 days, clamped to 1 hour–30 days), can be **revoked** by its creator or an admin, and is deleted with its scan. Unknown, expired and revoked tokens get the same 404. The public route is **rate-limited per client IP** (`DAST_SHARE_RATE_LIMIT_PER_MINUTE`, default 30) and served with **strict headers**: a script-free CSP, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Robots-Tag: noindex`, `nosniff`. Creation, revocation and every access are audit-logged (share id, never the token). `DAST_SHARE_LINKS_ENABLED=0` turns sharing off entirely |
| Token lifecycle | Create (optionally expiring), list, revoke via `/tokens` or the dashboard; last use is recorded; a bootstrap token is emitted once on first start |
| Stored secrets | Login credentials, auth headers, OAuth config, integration secrets (including SIEM tokens, keys and headers), SSO provider config and TOTP secrets are Fernet-encrypted with a key derived from `DAST_SECRET_KEY` by PBKDF2-HMAC-SHA256 (200,000 iterations). Integration secrets are never returned by the API |
| Audit | Append-only JSONL, separate from the application database. Every sign-in, lockout, MFA, SSO, SCIM, session, user and token change is recorded with actor and outcome, never the secret |
| Data at rest | PostgreSQL; standard disk/volume encryption applies at the customer's infrastructure layer |
| Data in transit | HTTPS termination at the customer's ingress; internal service traffic stays inside the compose network |
| Licensing | Ed25519-signed licence with an embedded public key for time-limited evaluation deployments |

---

## 11. Outputs and integrations

### 11.1 Report formats

| Format | Endpoint | Purpose |
|---|---|---|
| JSON | `/scans/{id}/report.json` | Lossless, machine-readable — the integration format |
| HTML | `/scans/{id}/report.html` | Self-contained styled report for human review |
| PDF | `/scans/{id}/report.pdf` | Formal deliverable / archival |
| SARIF 2.1.0 | `/scans/{id}/report.sarif` | GitHub code scanning and other SARIF consumers. Carries `partialFingerprints` for cross-run alert tracking, rule help text, invocations with coverage notifications, and a curl reproduction per result |
| CycloneDX 1.5 SBOM | `/scans/{id}/report/sbom.cdx.json` | The components the scan observed from outside (packages read by dependency analysis, versions from headers and findings, recognised stack; CDNs as services), with package URLs, where each was seen, and their advisories as `vulnerabilities` (triage verdicts as CycloneDX analysis states). Its metadata states it is not the full dependency tree. Validates against the official 1.5 schema |
| JUnit XML | `/scans/{id}/report.junit` | Pipeline test-result reporting |
| Compliance | `/scans/{id}/report/compliance.{json,html,csv,pdf}` | Control-by-control mapping; each control drills down to its findings |
| Diff | `/scans/{id}/report/diff` and `diff.html` | New, regressed, severity-increased, fixed and unchanged **findings** versus a previous scan |
| Surface diff | `/scans/{id}/report/surface-diff` and `surface-diff.html` | Added, removed and unchanged **reachable surface** (endpoints + injectable inputs, URL-templated) versus a baseline scan — explains a finding diff by showing which routes newly became reachable |
| Campaign | `/campaigns/{id}/report.{html,json}` | Roll-up across multiple targets |
| Share link | `/share/{token}` (public) | Read-only copy of one scan's report for a recipient without an account |

Every HTML and PDF report states the scan profile, coverage warnings, stop reason and
request count, links CWE, OWASP and CVE identifiers to their references, and includes a
"Since last scan" section.

**Branding in the dashboard.** The dashboard's branding settings edit the organisation name,
logo (an `https://` URL or a PNG, JPEG or SVG `data:` URI under 200 KB), report title
and "prepared for" line (`GET /settings/branding` for any signed-in user, `PUT` for
admins, audit-logged). Stored values apply to every server-rendered report, shared and
emailed ones included; an empty field falls back to `DAST_REPORT_ORG_NAME`,
`DAST_REPORT_LOGO_URL`, `DAST_REPORT_TITLE` or `DAST_REPORT_PREPARED_FOR`, and the
response says which source each value came from. Campaign reports use the campaign
client as "prepared for". The standalone `dast-scan` CLI reads the environment only;
`dast-scan remote` downloads server-rendered reports and so carries the stored branding.

**Report sharing.** `POST /scans/{id}/shares` (operator, scan visible) with `{format: html|pdf|json,
expires_in_hours?, note?}` returns `{id, url, format, expires_at}`; the link is
`DAST_API_PUBLIC_URL` (or `DAST_PUBLIC_URL`) + `/share/<token>` and is shown only in this
response. `GET /scans/{id}/shares` lists a scan's links with their expiry, revocation,
access count and last access, never the token; `DELETE /shares/{id}` revokes one. PDF
links need Chromium on the server (503 otherwise). The security controls are in
section 10.

### 11.2 Compliance mapping

Findings are folded into control results for six frameworks: **PCI DSS**, **HIPAA**,
**SOC 2**, **GDPR**, **OWASP Top 10**, and **OWASP API Top 10**. Each framework's scope is
labelled **technical web-surface controls**, not a compliance determination.

Each control resolves to one of three states — deliberately **never "compliant"**,
because a DAST scan cannot certify a control:

| State | Meaning |
|---|---|
| `gap` | A finding was observed against the control |
| `no_issues_observed` | The control's requirements were tested and nothing was observed |
| `not_assessed` | The scan could not test it — for example access-control controls on an unauthenticated scan, or injection controls on a passive scan. The reason is the scan's own coverage warning |

Findings whose CWE maps to no control in a given framework are surfaced separately
rather than silently dropped.

### 11.3 Pipeline and workflow integration

- **`dast-scan` CLI** — full headless scan, no server required. Writes JSON/SARIF/HTML
  and **exits non-zero when findings breach `--fail-on <severity>`**. Exit codes:
  `0` clean, `1` gate tripped, `2` usage/authorization error, `3` scan failed. The
  authorization attestation is mandatory on the CLI as well.
- **GitHub Action** — drop-in workflow that runs on every PR and uploads SARIF to code
  scanning.
- **Notifications** — rules per channel (Slack, Microsoft Teams, webhook, email) for
  `scan.completed`, `scan.failed`, `finding.new_high`, `finding.regressed` and
  `sla.breached`, each with a severity threshold and optional workspace. Webhooks are
  HMAC-SHA256 signed (`X-NovaScan-Signature`) and retried on 5xx. Configured under
  Administration → Integrations or via `DAST_NOTIFY_*`. Delivery is best-effort and
  can never delay or fail a scan.
- **Issue trackers** — Jira, GitHub, GitLab and Linear. "Create ticket" pushes a finding
  with severity, CVSS, evidence, remediation, a curl reproduction and a backlink. An
  hourly sync marks a finding fixed when its ticket closes and triggers a retest.
- **Scheduling** — recurring cron or interval schedules, stored in the database and run
  by exactly one API replica at a time (database lease).
- **Scheduled report emails** — `/report-schedules` (operator; visible like scan
  schedules) mails the latest completed or stopped scan of a target or asset on a cron or
  interval, through an `email` integration's SMTP settings: a plain-language summary
  (severity counts, "since the last email" new / fixed / came back), the report as PDF
  or HTML, optionally the compliance report and a read-only share link. With
  `only_if_changed` a run is skipped unless there is a newer scan whose diff against the
  previously emailed one has new, regressed or fixed findings. Attachments above
  `DAST_REPORT_EMAIL_MAX_ATTACHMENT_BYTES` (10 MB) are replaced by a share link.
  `POST /report-schedules/{id}/send-now` runs one immediately. Each run records
  `last_status` (sent / skipped / failed) and `last_detail` and is audit-logged
  (`report.emailed` / `report.email_failed`); a failure never stops the scheduler. Only
  scans the schedule's owner can see are ever mailed.
- **SIEM streaming and export** — Splunk HEC, syslog (CEF or LEEF over UDP, TCP or TLS),
  HTTP NDJSON (optionally HMAC-signed), Elasticsearch bulk and Microsoft Sentinel are
  integration kinds (admin, secrets encrypted and redacted). Rules choose the events
  (`scan.completed`, `scan.failed`, `finding.new_high`, `finding.regressed`,
  `sla.breached`, and `finding.all` for every finding of a completed scan), a minimum
  severity and a workspace. Events are normalised (one per finding plus a scan summary
  with counts); no request/response bodies or raw evidence leave the platform, only a
  short secret-masked evidence summary. Delivery runs in the background after the scan
  is recorded, retries transient errors, is bounded by `DAST_SIEM_TIMEOUT_SECONDS`, and
  a failure is audit-logged (`siem.failed`) without affecting the scan. "Test" sends
  one synthetic event. `GET /exports/findings.ndjson?since=&workspace_id=` streams the
  same event shape for every completed scan the caller can see (admins: all), for bulk
  or scheduled ingestion.
- **Trend and remediation metrics** — `GET /metrics/trend?days=90&workspace_id=&target=`
  (any signed-in user, visible issues only, 1–365 days) reconstructs from the triage
  history, per day, the open issues by severity and the new, fixed and accepted counts;
  it also returns mean time to remediate per severity (first seen → fixed) and totals
  (open now, new and fixed in the last 7 days). Cached for 60 seconds per visibility
  scope.
- **Campaigns** — grouped multi-target scans with a consolidated report.

### 11.4 Finding lifecycle API

| Status | Meaning |
|---|---|
| `new` | Reported, not yet reviewed |
| `confirmed` | Accepted as a genuine issue |
| `false_positive` | Rejected — see the dispute process in the operational policies |
| `accepted_risk` | Genuine, but formally accepted by the risk owner |
| `fixed` | Remediated and verified by retest |

| Endpoint | Behaviour |
|---|---|
| `GET /findings` | Deduplicated cross-scan issues with first/last seen, age, assignee, due date, SLA breach and ticket link. Filters: severity, status, target, check, assignee, workspace, overdue, free text |
| `POST /findings/{fingerprint}/triage` | Sets status, note, assignee and due date. **A note is required** for `false_positive` and `accepted_risk`; an accepted risk can carry an expiry |
| `POST /findings/triage/bulk` | The same, for many issues at once, all or nothing |
| `GET /findings/{fingerprint}/history` | Every status change (who, when, why) and every retest outcome |
| `POST /findings/{fingerprint}/retest` | Re-runs the finding's exact check through all gates, records the outcome, sets *fixed* when absent, and flags a **regression** when a fixed finding is back. It sends no credentials, so it refuses (with the reason) a finding only ever seen while signed in, and one a site-wide, multi-page or post-scan check reports; those are retested with `POST /scans/{id}/retest` |
| `POST /scans/{id}/retest` | Starts a scan of only that scan's open findings (their checks, pages and inputs) with its settings and login; when it completes, sets *fixed* / *confirmed* per finding where it really tested them |
| `POST /findings/{fingerprint}/ticket` | Opens a tracker ticket for the finding |

SLA defaults from first seen: critical 7 days, high 30, medium 90, low 180. A breach
triggers one `sla.breached` notification per issue.

---

## 12. Coverage limitations — stated explicitly

NovaScan reports what it can prove. Two areas are **partially automated by design**,
and this is declared in the *Coverage limitations* panel of every scan report rather
than being quietly implied as covered:

| Area | Automated | Requires a human |
|---|---|---|
| **MFA bypass** | Brute-forceable OTP is tested | A bypass that skips the second factor entirely, or abuses backup/recovery codes, requires a tester who understands the specific flow |
| **Business logic** | Negative/zero price and quantity tampering is tested; so is sequential reuse of a single-use code, when a recorded request carries a real one | Multi-step workflow bypass, coupon stacking, concurrent (race-condition) redemption, and price-derivation abuse require a tester who understands the application's intended rules |

Additionally, the following are proven as **exposures**, not as full exploitation:

- Insecure deserialization — a live sink is confirmed; turning it into code execution
  is a manual exercise.
- JWT key-source issues — the weakness is confirmed; weaponising it is manual.

No automated DAST tool proves these reliably. Any vendor claiming otherwise is
reporting unverified suspicion.

---

## 13. Independent evaluation

NovaScan has been self-assessed against a 60-item DAST solution evaluation checklist
used for vendor acceptance testing, scoring **58 Pass · 2 Partial · 0 Fail**. The two
Partials are the MFA-bypass and business-logic items described in §12 — each covers
the mechanically automatable slice and declares the remainder as manual.

The full item-by-item mapping, including which check produces the evidence for each
item, is available as a separate scorecard on request.

---

## 14. Requirements

| Item | Requirement |
|---|---|
| Host | Linux or macOS with Docker and Docker Compose |
| Resources | 4 vCPU / 8 GB RAM baseline; scale workers for parallel scanning |
| Network | Outbound HTTP(S) reachability to authorized targets only |
| Optional | Playwright Chromium (dynamic/SPA scanning); target-reachable OAST endpoint (blind vulnerability confirmation) |
| Runtime | Python 3.12, PostgreSQL, Redis — all containerised |

---

## 15. Legal and authorized-use position

NovaScan is authorized security-testing tooling. It is designed so that scanning an
unauthorized system requires deliberately defeating two independent gates, and so that
every request it makes is evidenced in an append-only audit log.

**Only systems you own, or have explicit written permission to test, may be scanned.**
The scope gate, the authorization gate, and the audit log exist to enforce that and to
evidence it afterwards. The authorization procedure is defined in
[OPERATIONAL_POLICIES.md](OPERATIONAL_POLICIES.md) §4.

---

*Document ends. Companion documents: [Operational Policies](OPERATIONAL_POLICIES.md) ·
[AI Governance & Assurance](AI_GOVERNANCE_AND_ASSURANCE.md).*
