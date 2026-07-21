# Project: Full-Scale Dynamic Application Security Testing (DAST) Platform

> **Status of this document.** This is the enhanced, production-scale plan. The
> original brief targeted an MVP vertical slice; this version keeps that slice as
> *Phase 1* but expands the scope, architecture, detection catalog, and roadmap to
> a commercial product comparable to Invicti / Acunetix / Aikido DAST. The MVP is
> now the foundation, not the ceiling.

---

## 1. Vision & positioning

Build a commercial DAST platform that scans running web applications and APIs for
security vulnerabilities and reports them with **evidence-backed, low-false-positive
findings**. The product ships as:

- an **on-prem / local scanner** (the "engine") that touches customer traffic, and
- a **cloud "brain"** (the "intelligence layer") that holds detection logic, the
  payload library, verification, scoring, threat intel, and the management platform.

**The moat is trust, not payload count.** Two things earn that trust:
1. **Proof-based findings** — every reported vulnerability carries reproducible
   evidence and a confidence score; we prefer to under-report than to cry wolf.
2. **Safety by construction** — the scanner physically cannot touch anything the
   customer has not authorized, and defaults never DoS a target.

### Non-goals (explicitly out of scope)
- Not a SAST/SCA/secrets scanner (we may *integrate* with those, not replace them).
- Not an exploitation/pentest-automation framework. We prove *presence* of a
  vulnerability with the minimum-impact probe, never weaponize it.
- Not a WAF or runtime-protection product.

---

## 2. Assumptions & open questions

**Working assumptions** (revise as needed):
- Deployment model is **hybrid**: SaaS control plane + downloadable scanner agent
  for customers who need scans to originate inside their network. Single-tenant
  self-hosted is a later enterprise tier.
- First customers are **AppSec / security engineering teams** integrating DAST into
  CI/CD, plus scheduled production/staging scans.
- Compliance targets over time: **SOC 2**, and mapping outputs to **PCI DSS, OWASP
  Top 10, OWASP API Top 10, HIPAA, GDPR**.

**Open questions to resolve before Phase 2** (do not block Phase 1):
- Primary go-to-market wedge: CI/CD DAST vs. scheduled continuous scanning?
- Do we need FedRAMP / air-gapped deployments in year one? (Affects cloud-brain split.)
- Build our own OAST/OOB infra or start on a self-hosted `interactsh`? (Recommend
  self-host interactsh in Phase 3, own it later.)
- ML-based FP reduction in-house vs. heuristic-first? (Recommend heuristic-first;
  collect labeled data now so ML is an option later.)

---

## 3. Target architecture

Two cleanly separated layers from day one, even inside the initial monolith. The
seam between them is a **versioned internal API** (`DetectionEngine`), so the cloud
brain can later become a remote service without touching the scanner core.

```
┌──────────────────────────── CLOUD BRAIN (intelligence + platform) ─────────────────────────┐
│                                                                                             │
│  Control plane API (FastAPI)   Web dashboard (React/Vite)   AuthN/AuthZ (SSO, RBAC)         │
│  ────────────────────────────────────────────────────────────────────────────────────     │
│  DetectionEngine service:  check registry · payload library · verification/proof ·          │
│                            confidence scoring · dedup/correlation · CVSS/CWE mapping         │
│  Vuln intelligence: CVE/component DB · signature updates · (later) ML FP model               │
│  Platform services: orgs/teams · projects/assets · scan orchestration · scheduling ·         │
│                     findings lifecycle · reporting · integrations · audit log                │
│  Data: Postgres (state) · object store (reports/artifacts) · queue (Celery/Arq/NATS)         │
│  OAST/OOB collaborator server (blind-vuln interaction callbacks)                             │
└──────────────────────▲──────────────────────────────────────────────▲──────────────────────┘
                        │ mTLS, signed job specs / results              │ OOB callbacks
┌───────────────────────┴───── SCANNER CORE (touches target traffic) ──┴──────────────────────┐
│  Scope manager (authorization gate)  →  gate on EVERY outbound request                        │
│  HTTP engine (httpx async): rate limit · concurrency caps · sessions/cookies · auth replay    │
│  Crawler/spider: static (httpx+lxml) + dynamic (Playwright) · API import · passive proxy       │
│  Attack executor: mutates inputs with payloads from the brain, captures responses             │
│  Local result buffer + secure uploader                                                        │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
                        │ HTTP(S) only to IN-SCOPE, AUTHORIZED targets
                        ▼
              ┌──────────────────────┐
              │   Target application  │
              └──────────────────────┘
```

**Interface contract (`DetectionEngine`).** The scanner core never contains
detection rules. It asks the engine: *"given this discovered input and this HTTP
transaction, what probes should I send?"* and later *"here are the responses —
what are the findings?"* The engine returns **probe plans** and consumes
**observations**. This keeps rules, payloads, and scoring fully swappable and
remotable.

```python
class DetectionEngine(Protocol):
    def plan_probes(self, target: InjectableInput, ctx: HttpContext) -> list[Probe]: ...
    def evaluate(self, probe: Probe, responses: list[HttpTransaction]) -> list[Candidate]: ...
    def verify(self, candidate: Candidate, replay: Replayer) -> Finding | None: ...
```

`Replayer` is a capability object the engine uses to request *additional* in-scope
requests during verification — it still routes through the scope manager, so even
the brain cannot escape scope.

---

## 4. Detection coverage (full catalog)

The MVP's three checks become the seed of a plugin catalog. Each check is its own
module implementing the check interface (`applies_to`, `plan_probes`, `evaluate`,
`verify`), declares the input types it handles, its **risk class** (safe /
intrusive / destructive), and its default **on/off** state.

> **Implementation status (updated 2026-07-12).** Legend: ✅ shipped & tested ·
> ◐ partial (subset of techniques) · ⬜ not started. **35 checks live** (with an
> OAST collaborator) across active (per-input), flow (spans inputs+pages), passive
> (per-response), and site (per-host) passes — see `detection/checks/`. Snapshot:
>
> - **Injection:** SQLi ✅ (error + boolean + UNION + time-blind + **OOB**) · Command
>   injection ✅ (in-band + blind OOB) · SSTI ✅ · **NoSQL ✅ · XPath ✅ · LDAP ✅ ·
>   CRLF ✅** (response splitting)
> - **XSS:** Reflected ✅ · Stored ✅ (spray→sweep) · **DOM ✅** (browser-confirmed
>   via Playwright renderer; runs in `--dynamic` mode)
> - **Server-side/infra:** SSRF ✅ (blind OOB) · Path traversal/LFI ✅ · Open
>   redirect ✅ · File upload ✅ · **XXE ✅** (in-band file read + OOB) ·
>   deserialization/smuggling/cache-poisoning/subdomain-takeover ⬜
> - **Access control/auth/session:** CSRF ✅ (token presence) · **IDOR/BOLA ✅**
>   (multi-identity differential; needs a 2nd credential set) · forced browsing ◐ ·
>   authn/session weaknesses ⬜
> - **Config/info exposure:** security headers ✅ · cookies ✅ · CORS ✅ · DNS
>   rebinding / access-by-IP ✅ · CSP directives ✅ · SRI ✅ · error/path/IP/server/
>   phpinfo disclosure ✅ · secrets-in-URL ✅ · insecure transport ✅ ·
>   **known-CVE component correlation ✅** (seed table) · **GraphQL introspection ✅** ·
>   TLS config ⬜
>
> **Nearest remaining priorities:** (1) TLS/SSL config analysis, (2) insecure
> deserialization & request-smuggling, (3) expand the known-CVE table into a live
> intel feed, (4) API/OpenAPI import to widen the attack surface (Phase 7).

> **Destructive checks are OFF by default** and require explicit opt-in per scan
> (e.g. anything that could write/delete data, brute force, or send OOB payloads to
> third parties). This is a safety feature, tracked in the audit log.

### Injection
| Check | Techniques | Default | Risk | Status |
|---|---|---|---|---|
| SQL injection | error-based, boolean-blind, time-blind, UNION, **OOB/out-of-band** | on | intrusive | ✅ error+boolean+UNION+time+OOB |
| NoSQL injection | operator injection, boolean/time-blind (Mongo, etc.) | on | intrusive | ✅ error + boolean |
| Command injection | in-band + time-based + OOB | on | intrusive | ✅ in-band + OOB |
| Server-Side Template Injection (SSTI) | polyglot detection, engine fingerprint | on | intrusive | ✅ |
| LDAP / XPath / ORM / XML injection | context-specific | on | intrusive | ✅ XPath + LDAP (ORM ⬜) |
| Header / host-header / SMTP / CRLF injection | response splitting, cache poisoning primitives | on | intrusive | ✅ CRLF (host-header ◐ via rebinding; SMTP ⬜) |

### Cross-site scripting
| Check | Techniques | Default | Risk | Status |
|---|---|---|---|---|
| Reflected XSS | context-aware payloads (HTML/attr/JS/URI), executable-context confirmation | on | safe-ish | ✅ |
| Stored XSS | inject → crawl for reflection across pages | on | intrusive | ✅ (flow check: spray→sweep) |
| DOM XSS | Playwright taint tracing (source→sink), sink instrumentation | on | intrusive | ✅ browser-confirmed (sentinel, `--dynamic`) |

### Server-side & infrastructure
- ✅ **SSRF** (in-band + blind via OAST), including cloud-metadata probes (opt-in).
- ✅ **XXE** (in-band file read + OOB via collaborator; flow check over POST endpoints).
- ✅ **Path traversal / LFI** / RFI (RFI ⬜).
- ✅ **Open redirect**.
- ✅ **File upload** (unrestricted upload; benign proof, RCE-execution escalation).
- ⬜ **Insecure deserialization** (probe-only signatures; no live RCE).
- ⬜ **HTTP request smuggling** (CL.TE / TE.CL, opt-in, high-caution).
- ⬜ **Web cache poisoning / deception**.
- ⬜ **Subdomain takeover** (dangling DNS/CNAME).

### Access control, auth & session
- ✅ **IDOR / BOLA** — multi-identity differential (a 2nd `--idor-username/password`
  session; flags when identity B reads A's object but not a random one).
- ⬜ **Broken function-level authorization** (role matrix testing).
- ◐ **Forced browsing / directory & file discovery** (`sensitive-file-exposure`
  site check; curated signature-gated list — wordlist expansion pending).
- ⬜ **Authentication weaknesses**: weak lockout, user enumeration, default creds
  (opt-in), password-reset flaws, JWT flaws (alg=none, weak secret, `kid`),
  OAuth/OIDC misconfig.
- ⬜ **Session management**: fixation, insufficient expiry, predictable tokens.
- ◐ **CSRF** — token *presence* on state-changing forms ✅; server-side
  *validation/soundness* testing ⬜.

### Configuration & information exposure (mostly passive)
- ✅ **Security headers** (CSP, HSTS, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy) — passive; plus granular CSP directive
  analysis and Subresource Integrity (SRI).
- ✅ **Cookie attributes** (Secure, HttpOnly, SameSite) — passive.
- ✅ **CORS misconfiguration** (reflected origin, null origin, credentials).
- ✅ **Host-header validation** — DNS rebinding (forged Host served) and access-by-IP.
- ⬜ **TLS/SSL configuration** (weak protocols/ciphers, cert issues) — passive.
- ◐ **Sensitive data / secret exposure**: secrets-in-URL ✅ and sensitive-file
  exposure ✅; full response-body secret/PII scanning ⬜.
- ✅ **Verbose errors / stack traces** + Unix/Windows path, internal-IP, server
  banner, and phpinfo disclosure — passive. (Directory-listing detection ⬜.)
- ✅ **Known-vulnerable components / CVEs**: server/tech + JS-library fingerprinting
  correlated against a seed CVE table (Apache 41773/42013, jQuery, Bootstrap, …).
  Full live CVE-feed intel is the later intel service (§8).
- ✅ **GraphQL**: introspection-enabled detection across common routes. Field
  suggestion / batching-DoS ⬜.
- **GraphQL** (introspection enabled, field suggestion, batching/DoS, injection).
- **API-specific (OWASP API Top 10)**: mass assignment, excessive data exposure,
  BOLA (above), improper inventory, unrestricted resource consumption.

### Business logic (semi-automated, later phase)
- Framework for human-guided flows (workflow replay, price/quantity tampering,
  step-skipping). Not fully automatic — provide the harness, surface anomalies.

**Confidence philosophy across all checks:** a check only emits a *Candidate*;
nothing becomes a *Finding* without the verification pass (§8) succeeding. Every
Finding stores the exact requests/responses that prove it.

---

## 5. Out-of-band (OAST/OOB) infrastructure — new, and essential

Blind vulnerabilities (blind SQLi, blind SSRF, blind command injection, XXE OOB,
blind XSS) are undetectable in-band. A serious DAST needs an **out-of-band
application security testing** server that catches DNS/HTTP callbacks triggered by
injected payloads.

- Phase 3: stand up a **self-hosted `interactsh`-style collaborator** (unique
  per-probe subdomains, DNS + HTTP(S) + SMTP capture, correlation IDs).
- The scanner injects a unique callback URL/host per probe; a callback proves the
  vulnerability with near-100% confidence.
- **Safety:** OOB payloads reach *our* infra only. Destructive/third-party OOB is
  never sent. Collaborator interactions are part of the finding evidence.
- Later: multi-region collaborators, own the implementation, wildcard TLS.

---

## 6. Crawling & discovery (expanded)

The MVP's httpx+lxml crawler is the "static" tier. Full product adds:

- **Dynamic crawling with Playwright** as a first-class tier (not just a flag) for
  SPAs: render, execute JS, follow client-side routes, trigger events, capture
  XHR/fetch/WebSocket traffic, DOM-sink instrumentation for DOM XSS.
- **API-first discovery** (critical for modern targets):
  - ✅ Import **OpenAPI/Swagger** (3.x + 2.0, JSON/YAML) → query/path/JSON-body
    inputs feeding all checks (`scanner/importers/openapi.py`, CLI `--openapi`).
    ⬜ **Postman collections**, **GraphQL introspection**, **HAR files**, **WSDL**.
  - ⬜ Parse `robots.txt`, `sitemap.xml`, JS bundles for endpoint hints.
- **Passive discovery proxy**: an optional MITM proxy mode so users can drive the
  app manually (or via their e2e tests) and we learn the surface without crawling.
- **WebSocket** support in the HTTP engine and crawler.
- **Authentication / session handling** (major hardening over the MVP form-login):
  - ✅ Form login (with CSRF token + pre-login cookies), wired into CLI and API.
    ⬜ Recorded multi-step sequences; HTTP Basic/Digest; API keys; bearer/JWT;
    **OAuth2/OIDC**; SAML; header/cookie injection.
  - ✅ **Session recovery** — `SessionKeeper` detects a probe bounced to the login
    page during the active pass, re-authenticates (bounded), and retries; plus a
    re-auth before the detection pass. ⬜ Sentinel-based periodic validity poll.
  - ✅ **Logout avoidance** — the crawler never fetches logout/sign-out links
    (default `exclude_patterns`). ⬜ Per-request anti-CSRF token refresh.
  - Secrets for auth are stored encrypted and **redacted from all logs/reports**.
- **Crawl governance**: configurable max depth, max pages, per-host rate limit,
  include/exclude URL regex, form-fill heuristics with safe dummy data, dedup of
  near-identical URLs (parameterized-path collapsing), and a hard page budget.

---

## 7. Scan engine, orchestration & governance

- **Real task queue from Phase 2** (the MVP's asyncio worker is Phase 1 only):
  Celery / Arq / RQ (or NATS/SQS) with durable jobs, retries, and dead-lettering.
  Design the job spec to be transport-agnostic.
- **Scan profiles/policies**: `passive-only`, `quick`, `full`, `api`, and
  `custom` (choose check set, intensity, destructive opt-ins). Profiles are
  first-class, versioned, and auditable.
- **Scheduling & continuous scanning**: cron-style recurring scans, delta/
  incremental scans (only re-test changed surface), and CI-triggered scans.
- **Adaptive throttling**: back off on 429/5xx/latency spikes; **WAF/RASP
  detection** to avoid hammering and to warn the user their results may be filtered.
- **Concurrency & rate caps ON by default**, per-host and global; a scan-wide
  **request budget** and a hard **kill switch** / emergency stop.
- **Checkpoint & resume**: scans survive restarts; partial results persist.
- **Distributed scanner agents**: multiple agents pull jobs; brain load-balances;
  agent health/heartbeat; per-agent scope enforcement.

---

## 8. Intelligence layer — verification, scoring, dedup (the moat)

Every check goes through this pipeline before anything surfaces to a user:

1. **Candidate generation** — a check flags a suspicious response.
2. **Verification / proof pass** — mandatory, per-class strategy:
   - *SQLi (boolean)*: differential responses across true/false payloads must be
     statistically consistent over repeats.
   - *SQLi (time)*: injected delay must correlate with response time across
     multiple timings (rule out jitter).
   - *SQLi/SSRF/RCE/XXE (blind)*: OAST callback received with the correct
     correlation ID → near-certain.
   - *Reflected XSS*: payload reflected **unencoded in an executable context**;
     confirm via Playwright that it would execute (DOM presence in a script/handler
     sink), not merely that the string appears.
   - *Headers/cookies/CORS*: deterministic passive assertions.
3. **Confidence scoring** — every Finding carries a `confidence` (0–1 or
   High/Medium/Low) derived from technique reliability + verification strength +
   repeatability. Below a threshold → suppressed or flagged "needs review," never
   silently reported as confirmed.
4. **Evidence capture** — store the exact request(s)/response(s), the payload, the
   differential, and any OOB interaction. Findings are reproducible: we can emit a
   `curl`/HAR to re-demonstrate.
5. **Dedup & correlation** — collapse the same root cause across many URLs/params
   into one finding with instances; correlate related findings.
6. **Classification** — map to **CWE**, **CVSS 3.1/4.0** vector+score,
   **OWASP Top 10 / API Top 10**, and severity. Attach a remediation note.
7. **Retest** — re-verify a specific finding on demand (did the fix work?),
   feeding finding lifecycle (§10).
8. **FP feedback loop** — user "false positive" verdicts are stored as labeled data
   to tune thresholds (and, later, train an ML FP filter).

---

## 9. Core data model (Postgres; SQLite in Phase 1)

Entities (design for multi-tenant from the start, even if unused in Phase 1):

- **Organization** → **Team** → **User** (RBAC roles).
- **Target / Asset** (host, base URLs, tech fingerprint) — owns **Authorization**
  records (§11).
- **Scope** (allow/deny rules) — versioned, attached to Target.
- **ScanProfile** (check set + intensity + opt-ins).
- **Scan** (target, profile, status, timings, initiating user, agent id) — the unit
  of audit.
- **CrawlResult** → **InjectableInput** (url, method, param, location: query/body/
  header/cookie/path/json-pointer).
- **Finding** (type, CWE, CVSS, severity, confidence, status/lifecycle) →
  **Evidence** (requests/responses/artifacts) and **Instances**.
- **AuditLogEntry** (immutable, append-only) — who authorized/started/stopped what,
  and every target contacted, timestamped.
- **Integration**, **Report**, **Schedule**, **ApiToken**.

All migrations via Alembic. SQLite→Postgres portability enforced by avoiding
DB-specific SQL and testing on both.

---

## 10. Platform: multi-tenancy, findings lifecycle, RBAC

- **Multi-tenancy**: org/team isolation on every query; row-level scoping.
- **AuthN**: email/password + **SSO (SAML, OIDC)**; **API tokens** for CI.
- **AuthZ / RBAC**: roles (Owner, Admin, Scanner-Operator, Viewer); authorization
  to *start a scan against a target* is a distinct, gated permission.
- **Findings lifecycle**: `new → confirmed → (false_positive | risk_accepted |
  fixed) → retest`. Track owner, due date, SLA, comments, and history.
- **Triage workflow**: bulk actions, tagging, assignment, suppression rules,
  finding-level and target-level FP libraries.

---

## 11. Safety & authorization (expanded — still non-negotiable)

This section is the product's ethical and legal backbone. All original safeguards
stay and are strengthened:

1. **Scope manager gates every outbound request.** The HTTP engine has *no* code
   path that sends a request without a scope check. Enforcement covers host, port,
   scheme, and path rules (allowlist + denylist + exclusion regex). Out-of-scope →
   hard refuse + audit-log the attempt.
2. **Authorization gate before any scan.** A scan cannot start unless a valid
   **Authorization record** exists for the target: an explicit human confirmation
   that the user is permitted to test it, capturing who/when/what, ideally with a
   domain-ownership or DNS/file **verification challenge** for internet targets.
   The gate is visible in the UI and enforced in the API (not just the front end).
3. **Rate & concurrency caps ON by default**; adaptive backoff; per-scan request
   budget; global kill switch.
4. **Destructive/intrusive checks OFF by default**, explicit per-scan opt-in,
   logged.
5. **Immutable audit log** of every target contacted with timestamps, every
   authorization, and every scan start/stop and configuration.
6. **Data protection**: auth secrets and evidence encrypted at rest; secrets
   redacted from logs and reports; configurable evidence retention; per-tenant data
   isolation.
7. **Legal/consent artifacts**: store the authorization attestation with the scan
   for compliance and dispute defense.

---

## 12. Integrations (commercial must-haves)

- **CI/CD**: GitHub Actions, GitLab CI, Jenkins, Azure DevOps — a CLI + action that
  starts a scan, waits, and fails the build on policy (severity threshold). Output
  **SARIF** and **JUnit** for native CI display.
- **Issue trackers**: Jira, GitHub/GitLab Issues, ServiceNow (create/sync/close
  with finding lifecycle).
- **Notifications**: Slack, MS Teams, email, generic **webhooks**.
- **Export/SIEM**: SARIF, CSV, JSON, PDF; webhook/streaming to SIEM.
- **Public REST API + SDK** so everything the UI does is automatable.

---

## 13. Reporting & compliance

- **Formats**: JSON (machine), HTML (rich, self-contained), **PDF** (exec-ready),
  SARIF, CSV, JUnit.
- **Report types**: executive summary, full technical detail, differential
  (since-last-scan), and **compliance mappings** — ✅ shipped: control-mapped
  compliance reports for PCI DSS 4.0, HIPAA, SOC 2, GDPR Art. 32, OWASP Top 10, and
  OWASP API Top 10 (`reports/compliance/`; CLI `--compliance`, API
  `/scans/{id}/report/compliance.html|.json`). Honest status model (gap vs.
  no-issues-observed, never "compliant"), unmapped findings surfaced, audit
  attestation embedded.
- Each finding: severity, CVSS vector+score, CWE, affected URL/param/location,
  reproduction evidence (request/response, payload, OOB proof), and a concrete
  **remediation note** with references.
- **Trends & posture over time**: open/closed, mean-time-to-remediate, SLA
  breaches, per-team dashboards.

---

## 14. Observability & operations

- **Structured logging** (JSON), correlation IDs per scan/request.
- **Metrics** (Prometheus): scan throughput, req/s, error rates, queue depth,
  finding counts, verification pass/fail.
- **Tracing** (OpenTelemetry) across API → queue → scanner.
- **Health/readiness** endpoints; graceful shutdown; resource limits per scan.
- **Error taxonomy & retries**; dead-letter queue with alerting.
- **Secrets management** (env/Vault); config validation on boot.

---

## 15. Tech stack (expanded)

- **Language**: Python 3.11+ (engine, API, detection).
- **HTTP**: `httpx` async (request engine); raw-socket layer later for smuggling.
- **Static crawl**: `httpx` + `selectolax`/`lxml`/BeautifulSoup.
- **Dynamic crawl**: **Playwright** (first-class, not just a flag).
- **API**: FastAPI + Pydantic v2; **UI**: React + Vite + TypeScript.
- **Storage**: **SQLite (Phase 1) → Postgres (Phase 2+)** via SQLAlchemy 2.x +
  Alembic; object store (S3/MinIO) for reports/artifacts.
- **Queue**: asyncio worker (Phase 1) → **Celery/Arq** (Phase 2+).
- **OAST**: self-hosted `interactsh` (Phase 3).
- **Auth/SSO**: OIDC/SAML libs; JWT for API tokens.
- **Packaging**: Dockerfile per service + docker-compose (one-command local run);
  Helm/K8s later.
- **Tests**: `pytest` (+`pytest-asyncio`, `respx`/`httpx` mock, `schemathesis`
  for API); Playwright test for UI; vulnerable **test targets in containers**
  (OWASP Juice Shop, DVWA, and a purpose-built micro-vuln-app for deterministic
  check tests).
- **CI**: lint (`ruff`), types (`mypy`/`pyright`), tests, container build, SBOM.

---

## 16. Project layout (expanded)

```
/scanner            # SCANNER CORE — touches target traffic
  scope/            #   scope manager + authorization gate (BUILD FIRST)
  http_engine/      #   async sender, rate limit, concurrency, sessions, auth replay
  crawler/          #   static crawler
    dynamic/        #   Playwright crawler (feature-flagged first, then first-class)
  importers/        #   OpenAPI / Postman / GraphQL / HAR / WSDL discovery
  proxy/            #   passive discovery MITM proxy (later)
  executor/         #   applies probe plans, captures transactions
  agent/            #   distributed scanner-agent runtime + heartbeat (later)

/detection          # INTELLIGENCE LAYER — no traffic, remotable behind DetectionEngine
  engine.py         #   DetectionEngine interface + registry
  checks/           #   one module per check (xss/, sqli/, headers/, ssrf/, ...)
  payloads/         #   versioned payload library
  verification/     #   proof/confirmation strategies per class
  scoring/          #   confidence, CVSS, CWE/OWASP mapping, dedup/correlation
  intel/            #   CVE/component DB, signature updates, (later) ML FP model

/oast               # out-of-band collaborator integration (later phase)
/platform           # orgs/teams/users, RBAC, SSO, findings lifecycle, scheduling, audit
/api                # FastAPI app (control plane), REST + SDK
/ui                 # React (Vite + TS) dashboard
/reports            # JSON / HTML / PDF / SARIF / CSV / JUnit generators
/integrations       # CI/CD, Jira, Slack, webhooks, SIEM
/observability      # logging, metrics, tracing setup
/migrations         # Alembic
/tests
  targets/          #   docker-composed vulnerable apps + micro-vuln-app
  unit/ integration/ e2e/
/deploy             # Dockerfiles, docker-compose, (later) Helm/K8s
docker-compose.yml  Dockerfile  README.md  PLAN.md
```

---

## 17. Testing strategy

- **Per-check tests are mandatory** and run against **containerized vulnerable
  targets** so results are deterministic and offline. Ship a purpose-built
  micro-vuln-app (tiny FastAPI/Flask app with known-planted bugs) for fast,
  deterministic check unit tests; use Juice Shop/DVWA for integration realism.
- **Scope enforcement tests are the first tests written** (Phase 1): prove that
  out-of-scope, wrong-scheme, wrong-port, and unconfirmed-target requests are
  refused, and that the refusal is audit-logged.
- **False-positive corpus**: maintain a suite of *safe* apps that must yield **zero
  findings**. Regressions here are release blockers — this defends the moat.
- **Contract tests** on the `DetectionEngine` interface so the local↔cloud split
  stays honest.
- **API tests** (schemathesis), **UI e2e** (Playwright), **load tests** on the
  engine's rate governance.

---

## 18. Phased roadmap (full build)

Do them in order; each phase ends with a working, demoable increment.

**Phase 1 — Foundation & safety (this session's deliverable).**
Repo scaffold; **scope manager + authorization gate**; tests proving out-of-scope
requests are blocked and logged; audit log; docker-compose booting the API + a
vulnerable test-app container. *Stop for review.*

**Phase 2 — Engine & crawl.**
HTTP engine (rate limits, concurrency caps, sessions, form-login auth replay);
static crawler producing in-scope injectable inputs; move to Postgres + real queue;
scan profiles; Alembic. Output: a list of in-scope injectable inputs for a target.

**Phase 3 — Detection v1 + verification + OAST.**
`DetectionEngine` interface + registry; the 3 seed checks (Reflected XSS, SQLi
error+boolean, security headers) **with mandatory verification**; stand up the OAST
collaborator; confidence scoring + CWE/CVSS mapping. Tested against vulnerable
targets, zero findings on the safe corpus.

**Phase 4 — Reporting.**
JSON + HTML (+ start PDF/SARIF); evidence rendering; remediation notes; dedup.

**Phase 5 — API + dashboard.**
FastAPI endpoints (scope, authorize, start/stop, poll, results) + React dashboard
to trigger scans and view findings with evidence.

**Phase 6 — Coverage expansion.** *(largely complete — 31 checks live)*
Done: ✅ SSRF, ✅ path traversal, ✅ open redirect, ✅ command injection (in-band +
OOB), ✅ SSTI, ✅ CORS, ✅ CSRF, ✅ file upload, ✅ SQLi (error+boolean+UNION+time+
OOB), ✅ stored XSS, ✅ **DOM XSS** (Playwright), ✅ **XXE** (in-band + OOB),
✅ **IDOR/BOLA** (multi-identity), ✅ **known-CVE correlation**, ✅ **GraphQL
introspection**, ✅ DNS rebinding / access-by-IP, plus the passive config/disclosure
suite (CSP directives, SRI, error/path/IP/server/phpinfo disclosure, transport,
secrets-in-URL, legacy headers).
Remaining: ⬜ insecure deserialization, ⬜ HTTP request smuggling, ⬜ web cache
poisoning, ⬜ subdomain takeover, ⬜ TLS/SSL config, ⬜ deeper GraphQL/API (OWASP API
Top 10) — several gated on Phase 7 API import and a live CVE intel feed (§8).

**Phase 7 — Dynamic & API discovery.** *(underway)*
✅ Playwright dynamic crawler + DOM-XSS renderer; ✅ **OpenAPI/Swagger importer**
(CLI `--openapi`); ✅ session re-auth (SessionKeeper). Remaining: ⬜ Postman/GraphQL/
HAR/WSDL importers; ⬜ passive MITM proxy; ⬜ OAuth/OIDC/SAML; ⬜ authenticated DOM
rendering (share the session cookie into the browser).

**Phase 8 — Platform & integrations.**
Multi-tenancy, RBAC, SSO; findings lifecycle & triage; scheduling & continuous
scans; CI/CD action + CLI; Jira/Slack/webhooks; compliance reports.

**Phase 9 — Split & scale.**
Extract `DetectionEngine` into a remote cloud service (mTLS, signed job specs);
distributed scanner agents; multi-region OAST; ML-assisted FP reduction.

**Phase 10 — Commercial hardening.**
Licensing (online activation, hardware-locked signed tokens, heartbeat + remote
revocation); SOC 2 controls; self-hosted enterprise tier; SBOM/supply-chain.

---

## 19. Deliverable for THIS session (Phase 1 only)

Exactly as originally scoped — do **not** over-build:

1. **Repo scaffold** matching §16 (stub packages; real code only where noted below).
2. **Scope manager with the authorization gate**, wired so the HTTP engine has no
   path to send a request without passing the scope check.
3. **Audit log** recording every target/authorization/scan-start with timestamps.
4. **Tests proving** out-of-scope (and wrong-scheme/port, unconfirmed-target)
   requests are refused and logged.
5. **Working docker-compose** that boots the API service and a local vulnerable
   test-app container.

Show the structure and the scope-enforcement code, then **stop for review** before
Phase 2.

---

## 20. Deferred (note as TODOs; do not build yet)

- Playwright dynamic crawling (promoted to Phase 7, first-class).
- Full check catalog beyond the seed 3 (Phase 6).
- Remote `DetectionEngine` cloud service (Phase 9).
- OAST/collaborator infra (Phase 3 stand-up; own-implementation later).
- Multi-tenancy/SSO/RBAC, CI-CD & tracker integrations (Phase 8).
- Postgres + real queue (Phase 2).
- Licensing: online activation, hardware-locked signed tokens, heartbeat + remote
  revocation (Phase 10).
- ML-based false-positive reduction (Phase 9).
```
