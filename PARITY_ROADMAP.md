# Parity Roadmap — closing the gap to ImmuniWeb-class DAST

> Companion to `PLAN.md`. This document sequences **only the remaining gaps**
> identified in the ImmuniWeb feature comparison. Everything not listed here is
> already shipped (33 check modules, OAST collaborator, Playwright dynamic crawl,
> OpenAPI import, JSON/HTML/PDF/SARIF reports, API + React UI, CI action).
>
> Ordering principle: **effort-to-value ratio**, not feature glamour. We ship the
> cheap high-value packaging first, harden the engine, then take on the two large
> categorical bets (mobile, ML) last.

Legend: ✅ done · ◐ partial today · ⬜ not started.

| Phase | Theme | Rough effort | Value | Depends on |
|---|---|---|---|---|
| A | Compliance report packaging | ~1 wk | ★★★★★ | nothing (data exists) |
| B | Auth & session depth | ~2 wk | ★★★★☆ | existing session handling |
| C | Advanced check catalog | ~3 wk | ★★★☆☆ | raw-socket layer (C1) |
| D | Continuous & scheduled scanning | ~2 wk | ★★★★☆ | queue (already Phase 2) |
| E | Live CVE / component intel feed | ~2 wk | ★★★☆☆ | `known_components.py` |
| F | Mobile app scanning (new line) | ~6 wk+ | ★★★★☆ | reuses DAST engine for backends |
| G | ML false-positive model | ~4 wk | ★★☆☆☆ | FP feedback labels (start now) |

Total critical path to "parity story": **Phases A–E (~10 wks)**. Mobile (F) and
ML (G) are parallelizable and can be staffed independently.

---

## Phase A — Compliance report packaging  ·  ✅ SHIPPED (2026-07-14)

**Why first:** you already store `CWE`, `severity`, and OWASP category on every
finding. Compliance reporting is a *mapping + template* job, not new scanning. This
is the single feature that most closes the marketing-page gap.

> **Correction (2026-07-28):** this paragraph originally also claimed a
> `CVSS vector+score` was stored per finding. That was never true — `Finding` had no
> such field, and the HTML report synthesised a score by looking the finding's
> *severity band* up in a five-row table, so every HIGH finding carried an identical
> score and vector. Real per-finding CVSS shipped in `DEPTH_ROADMAP.md` Phase R2.

**Delivered:**
1. ✅ `reports/compliance/mappings.py` — CWE → control tables for **PCI DSS 4.0,
   HIPAA Security Rule, SOC 2 TSC, GDPR Art. 32, OWASP Top 10, OWASP API Top 10**.
   CWE is the join key; grounded in the 28 CWEs the checks actually emit (guardrail
   test asserts no control references an unemitted CWE).
2. ✅ `reports/compliance/model.py` — `ComplianceReport` folds findings into
   per-control results with an **honest status vocabulary** (`gap` /
   `no_issues_observed` — never "compliant", since DAST can only evidence gaps).
   Unmapped findings are surfaced explicitly, never silently dropped.
3. ✅ `reports/compliance/html_report.py` + `json_report.py` — self-contained,
   payload-escaped HTML report with the honesty banner + attestation block; JSON
   for machines. (PDF reuses the existing HTML→PDF path when needed.)
4. ✅ **Proof-of-testing attestation** — the report embeds the scan's authorization
   records + scope rules + timestamps from the audit trail.
5. ✅ Surface: CLI `--compliance <path>` / `--compliance-json` /
   `--compliance-standards`; API `GET /scans/{id}/report/compliance.html|.json?standards=`;
   ✅ **UI "Compliance" panel** on the scan-detail view (`ui/src/views/ScanDetail.tsx`) —
   per-framework gap tiles + "Full report" opener.

**Verified:** 13 tests (10 unit + 3 API endpoint) + end-to-end render across all six
frameworks; UI `tsc`+build clean; existing report/api/cli suites stay green; ruff clean.
**Remaining follow-up:** expand mappings as new checks (Phase B–C) add CWEs.

---

## Phase B — Auth & session depth  ·  ~2 weeks

**Why:** the #1 real-world "the scanner missed things" complaint is shallow auth
handling. You have form-login + `SessionKeeper` re-auth; you lack the *checks* that
probe auth itself.

**Build (each is a new `detection/checks/` module + tests against the micro-vuln-app):**
- ✅ `jwt_flaws.py` (SHIPPED 2026-07-14) — passive `JwtFlawsCheck`: `alg=none`,
  **weak HMAC secret recovered** from a wordlist (HS256/384/512; the recovered key
  is proof → confidence 1.0), and missing `exp`. Decodes tokens from Set-Cookie,
  response bodies, and request Authorization/Cookie. CWE-347/613, mapped into all
  six compliance frameworks (new broken-auth controls). 8 unit tests + planted
  `/api/login` bug in `vulnapp.py` + end-to-end verified. ⬜ `kid` injection and
  active alg-confusion replay remain (need active token-replay harness).
- ✅ **Active-auth harness** (`_login_probe.py`, SHIPPED 2026-07-15) — shared login-form
  discovery + credential submission + auth-state heuristics over the scope-guarded
  prober; `user_enumeration` refactored onto it, `default_credentials` + `weak_lockout`
  built on it.
- ✅ **Destructive opt-in gating** (SHIPPED 2026-07-15) — `build_default_engine(allow_
  destructive=…)` plumbed through `ScanRecord` → CLI `--allow-destructive`, API
  `allow_destructive` field, and the `scan.started` audit entry. DESTRUCTIVE checks are
  off by default; opting in is recorded.
- ✅ `default_credentials.py` (SHIPPED 2026-07-15) — `DefaultCredentialsCheck` (SiteCheck,
  DESTRUCTIVE): learns the failed-login shape, tries a curated default-pair list, reports
  only on a clear left-the-login-form success signal. CWE-1392, CRITICAL. 3 tests + gating
  tests + planted `admin/admin` bug + end-to-end verified.
- ✅ `user_enumeration.py` (SHIPPED 2026-07-14) — `UserEnumerationCheck` (SiteCheck):
  discovers a login form, then a **three-way differential** — two random-nonexistent
  usernames set a baseline; if that baseline is stable, a divergent response for a
  common username (admin/…) proves account existence is observable. Low-FP by
  construction (bails on noisy endpoints; whole-word username normalization avoids
  reflection FPs — a real bug the tests caught). Wrong password every time, attempts
  capped. CWE-204, mapped into the broken-auth controls. 6 unit tests + planted
  `/login` bug + end-to-end verified. ⬜ password-reset & timing-based variants remain.
- ✅ `weak_lockout.py` (SHIPPED 2026-07-15) — `WeakLockoutCheck` (SiteCheck, DESTRUCTIVE):
  bursts failed logins; finding only if no 429 / Retry-After / lockout message appears and
  responses stay uniform. CWE-307. 3 tests + planted no-lockout bug + end-to-end verified.
- ✅ **Session fixation** (SHIPPED 2026-07-15) — a state.py auth-boundary probe
  (`AppState._session_fixation_finding`, mirroring the `_tls_finding` pattern): uses a
  **fresh engine/cookie-jar** to capture the anonymous session cookie, authenticates
  with the scan's configured login, and flags when a session identifier survives login
  unchanged. Only runs for authenticated scans; conservative (bails if no anon session
  or login fails). CWE-384. 6 tests via `respx` (real engine + auth flow, mocked
  network): fixation vs rotation vs no-session vs failed-login vs no-login.
  ⬜ predictable/low-entropy token & insufficient-expiry sub-checks remain.
- ◐ **Auth ingestion upgrades** — ✅ (SHIPPED 2026-07-15) **static-header auth**: HTTP
  Basic, bearer/JWT, and arbitrary API-key headers applied to every request. Helpers
  `basic_auth_header`/`bearer_auth_header`, threaded through `ScanRecord.auth_headers`
  → the main `GuardedHttpEngine`; CLI `--bearer`/`--basic`/`--auth-header`, API
  `auth_headers`. 7 tests (helpers + engine sends headers via respx + CLI parsing +
  storage). ⬜ **OAuth2/OIDC** authorization-code flow helper and HTTP Digest remain
  (larger). SAML deferred to platform Phase 8.
- **Authenticated DOM rendering** — share the session cookie into the Playwright
  browser context (currently the dynamic crawler auths separately). This closes a
  real coverage hole for authenticated SPAs.

**Acceptance:** micro-vuln-app gains planted JWT/session/enumeration bugs; each new
check flags them and passes verification; safe corpus stays at zero findings.

---

## Phase C — Advanced check catalog  ·  ~3 weeks

**Why:** these are the named checks ImmuniWeb/Invicti/Acunetix list that you mark
⬜. Several need a **raw-socket layer** (smuggling can't go through `httpx`).

**C1 — raw-socket sender** ✅ (SHIPPED 2026-07-15, `scanner/raw_http.py`): byte-level
request control that bypasses httpx normalisation, still routed through the **scope
manager** (`scope.guard` before any socket). Reports timing + whether the peer hung.
Tested against a local TCP server (fast + hang paths) + scope-enforcement.

**C2 — checks** (new `detection/checks/` modules, all verification-backed):
- ✅ **TLS config** (SHIPPED 2026-07-15) — `scanner/tls_probe.py`: a **raw-socket TLS
  prober** (scope-guarded like everything else — `scope.guard` before any socket) that
  enumerates deprecated protocol support (SSLv3/TLS 1.0/1.1 via forced-version
  handshakes) and reads the negotiated cipher. Pure `weaknesses()` classifier →
  `AppState._tls_config_findings` builds CWE-327 findings, merged in `run_scan`
  alongside `_tls_finding` (which already covers cert trust). CWE-327 mapped into the
  crypto-transit controls + OWASP A02. 8 tests: pure classifier + **real local
  TLS-server e2e** (generated self-signed cert) + scope-enforcement + unreachable-port
  graceful path. Note: hardened local OpenSSL may be unable to *offer* a deprecated
  version → enumeration can under-report (never a false positive).
- ✅ `deserialization.py` (SHIPPED 2026-07-15) — `DeserializationCheck` (passive):
  flags native serialized objects (Java `rO0AB`, .NET `AAEAAAD/////`, PHP `O:/a:`,
  Python pickle) in **client-controlled locations** (cookies, URL params) — the
  insecure-deserialization attack surface. Signature-only, **no payloads sent** (stays
  inside the "prove presence, don't weaponize" non-goal). Response bodies deliberately
  not scanned (too noisy). CWE-502, mapped into A08 + integrity controls across all
  frameworks. 7 tests + planted `/prefs` cookie bug + end-to-end + safe-corpus clean.
- ✅ **HTTP request smuggling** (SHIPPED 2026-07-15, `scanner/smuggling.py`) — safe
  **CL.TE / TE.CL timing** probes over the C1 raw sender: a baseline request answers
  fast, a probe that hangs (or is ≥5 s slower) signals a front-end/back-end framing
  desync. Wired as `AppState._smuggling_findings`, **DESTRUCTIVE/opt-in** (only runs
  under `--allow-destructive`, audit-logged), confidence 0.6 (timing → flag for manual
  confirmation). CWE-444 → OWASP A05 + PCI 6.4.2. 8 tests (raw sender live + pure
  timing classifier + destructive gating). Full CL.TE/TE.CL exploit e2e needs a
  vulnerable proxy pair (out of scope for unit tests); the safe timing primitive and
  gating are covered.
- ✅ `cache_poisoning.py` (SHIPPED 2026-07-15) — `CachePoisoningCheck` (SiteCheck):
  sends a unique marker in unkeyed headers (`X-Forwarded-Host`, `X-Host`,
  `X-Forwarded-Scheme/-Server`) and reports only when the marker is **both** reflected
  (body or response header) **and** the response is cacheable (`Cache-Control: public`/
  `max-age`, `Age`, or `X-Cache: HIT`) and not `no-store`/`private`. Both-required keeps
  FPs low. CWE-16 / A05. 7 tests (hit + reflect-only / cacheable-only / no-store /
  private / max-age=0 negatives).
- ✅ `subdomain_takeover.py` (SHIPPED 2026-07-15) — `SubdomainTakeoverCheck` (SiteCheck):
  GETs the host and matches the response against 16 specific provider "unclaimed
  resource" fingerprints (GitHub Pages, S3, Heroku, Fastly, Shopify, Ghost, Pantheon,
  Zendesk, …). Specific signatures (not generic 404 text) keep FPs low; reported as
  *potential* takeover at HIGH pending ownership confirmation. Safe (one GET). CWE-16 /
  A05. 6 tests (per-provider hits + negatives incl. ordinary 404).
- ✅ **GraphQL depth** (SHIPPED 2026-07-15) — `graphql.py` now locates the endpoint
  once then emits three findings: introspection (CWE-200), **field suggestions**
  ("Did you mean …" schema leak, CWE-200), and **query batching** (array of queries in
  one request → rate-limit bypass / DoS amplification, CWE-770 → new OWASP API4
  control). Read-only queries only. 6 new tests + existing introspection tests kept
  green. ⬜ GraphQL injection remains.
- **OWASP API Top 10 depth** — mass assignment, excessive data exposure, improper
  inventory, unrestricted resource consumption (extend once Postman/GraphQL/HAR
  importers land — see PLAN Phase 7).

**Acceptance:** each check has a deterministic container target under `tests/targets/`
and a per-check test; smuggling/deser/default-creds default OFF and are audit-logged
when enabled.

---

## Phase D — Continuous & scheduled scanning  ·  ~2 weeks

**Why:** ImmuniWeb's "Continuous" line. You have the queue and scan orchestration;
you lack the scheduling + delta layer and the CI-gating maturity.

**Build:**
- ✅ **Scheduling** (SHIPPED 2026-07-15, `scheduling/engine.py`) — a self-contained
  cron + interval engine (5-field cron with `*`,`a-b`,`a,b`,`*/n` and standard DOM/DOW
  OR-semantics; no external dep) with pure, clock-injected `next_after`. `Schedule`
  model (`due`/`mark_fired`); `AppState.add/list/remove_schedule` +
  `run_due_schedules(now)` fires due scans via create+launch; a background tick loop in
  the API lifespan (`DAST_SCHEDULER_INTERVAL_SECONDS`, disable with
  `DAST_SCHEDULER_DISABLED`). API `POST/GET/DELETE /schedules` + `POST
  /schedules/run-due`, scope+authorized on create so scans run unattended. 13 tests
  (cron/interval/DOW/ranges + due/advance + fake-clock firing + API CRUD). ⬜ persisted
  schedules table (in-memory today) + enqueue to the Arq worker remain.
- ◐ **Delta / differential** — ✅ (SHIPPED 2026-07-15) **since-last-scan diff**:
  `reports/diff.py` classifies findings by stable cross-scan fingerprint into
  new / fixed / unchanged. `AppState.compute_scan_diff` auto-selects the baseline (most
  recent earlier completed scan of the same target); API `GET /scans/{id}/report/diff
  (?baseline=)`. 8 tests (pure diff + baseline pick + API). ⬜ surface-fingerprint
  incremental *scanning* (re-test only changed inputs) remains — the diff is its
  reporting half.
- ◐ **CI-gating polish** — ✅ (SHIPPED 2026-07-15) **JUnit XML output**
  (`reports/junit_report.py`): each finding → a failing `<testcase>` under one
  `<testsuite>` per target (clean scan → one passing case), fully XML-escaped. CLI
  `--junit`, API `report.junit`. 5 tests (valid XML via ElementTree + escaping + failure
  counts + clean-scan-passing). ⬜ GitLab CI + Jenkins example configs remain (the
  existing `--fail-on` gate + SARIF + JUnit already cover the mechanics).
- ✅ **Notifications** (SHIPPED 2026-07-15, `integrations/notifications.py`) — a `Notifier`
  posts a scan-completion summary to generic webhooks (structured JSON) and Slack
  (`{"text": …}`). Configured via `DAST_NOTIFY_WEBHOOK` / `DAST_NOTIFY_SLACK` /
  `DAST_NOTIFY_MIN_SEVERITY`; fired best-effort in `run_scan` (never breaks/delays a
  scan). Optional min-severity gate. 9 tests (pure builders + respx delivery + error
  capture + gating + env config).
- **Posture-over-time** dashboard in UI: open/closed trend, MTTR, SLA breaches.

**Acceptance:** a schedule fires a scan on cron; a second run of an unchanged target
re-tests only the delta and reports "no new findings"; a critical finding posts to a
webhook.

---

## Phase E — Live CVE / component intel feed  ·  ◐ core SHIPPED 2026-07-15

**Why:** `known_components.py` correlated against a hard-coded lambda table. Now it
queries a loadable, versioned **intelligence feed** with real version-range matching.

**Delivered:**
- ✅ `detection/intel/feed.py` — `VersionRange` (OSV-style introduced/fixed/last_affected)
  + `CveRecord` + `IntelFeed` (product-indexed, `matches(product, version)`), `parse_feed`
  / `load_feed`, and a SHA-256 `checksum` over the records (tamper-evidence; crypto
  signing is later). Loaded once, cached; `DAST_INTEL_FEED` swaps the file, or a job
  rewrites the bundled `data/components.json` — no code change to refresh coverage.
- ✅ `ingest_osv()` — pure OSV→feed-record transform (events→ranges, CVSS/db_specific→
  severity), so a scheduled job can pull OSV/NVD and convert. (Network fetch itself is
  the update job, out of the unit-test surface.)
- ✅ `known_components.py` migrated onto the feed (added nginx + lodash fingerprints);
  version-range matching instead of exact-string lambdas.
- 10 tests (ranges + parse/checksum + OSV ingest round-trip + preserved
  Apache/jQuery/clean behaviour + new nginx product + env override) — existing CVE tests
  stay green; safe corpus clean.
- ⬜ Remaining: persisted DB table + a real scheduled NVD/OSV fetch job (the ingest +
  swap mechanism is ready); cryptographic signing (Phase 9/§8).

**Acceptance met:** a target running Apache 2.4.49 / jQuery 1.8.3 is matched against the
feed with the correct CVE and severity pulled from the feed record.

---

## Phase F — Mobile app scanning (new product line)  ·  ~6 weeks+

**Why:** ImmuniWeb Neuron Mobile. This is the **largest categorical gap** — you have
nothing. Treat it as a **new top-level package** `mobile/`, not a check. It reuses
your DAST engine for the app's backend APIs.

**Build:**
- ✅ `mobile/apk.py` (SHIPPED 2026-07-15) — APK intake: validates the package
  (AndroidManifest present), iterates entries, extracts printable strings from
  dex/resources/assets (`strings`-style). Zip-bomb-guarded, corrupt-entry-tolerant.
- ✅ `mobile/static.py` (SHIPPED 2026-07-15) — static analysis: **hardcoded secrets**
  (AWS/Google/private-key/Slack/Firebase → CWE-798, per-secret, value redacted),
  **cleartext HTTP** (aggregated, local excluded → CWE-319), **weak crypto**
  (DES/RC4/ECB/MD5 → CWE-327). MASVS refs (MSTG-STORAGE/NETWORK/CRYPTO) in evidence;
  findings reuse `detection.Finding` (`apk://` target) so they flow through reporting.
  9 tests (intake validation + non-zip reject + string extraction + each secret + dedup
  + cleartext aggregation + weak crypto + clean APK). Isolated package — no web-scan
  regression risk.
- ✅ **AXML manifest analysis** (SHIPPED 2026-07-15) — `mobile/axml.py`: a from-scratch
  binary `AndroidManifest.xml` parser (string pool UTF-8/16, resource map, start
  elements + attributes; resource-ID fallback for empty `android:` names). Checks:
  `debuggable` (CWE-489/HIGH), `allowBackup` (CWE-530), `usesCleartextTraffic`
  (CWE-319), **exported components without permission** (CWE-926), dangerous
  permissions (CWE-250/INFO) — all MASVS-tagged. 7 tests via an in-test AXML encoder
  fixture (parse + each finding + guarded-component-not-flagged + clean manifest +
  malformed-manifest-doesn't-crash-scan).
- ✅ **Mobile→backend bridge** (SHIPPED 2026-07-15, `mobile/endpoints.py`) — extracts
  backend URLs from the app's strings, splits **first-party** (inferred from the package
  domain, `com.example.app` → `example.com`) from third-party, drops framework/schema
  noise, and returns them as an `ImportResult` (`extract_scan_seeds(path)`) — the exact
  shape `create_scan(imported_inputs=…, imported_endpoints=…)` consumes. So one APK
  seeds a full DAST scan of its own backend (query params → injectable inputs), no crawl
  needed. Surfaced as an INFO "attack surface" finding too. 5 tests (package-domain guess
  + first/third-party/noise split + endpoints+query-input seeds + empty case + finding).
- ⬜ iOS (IPA/plist); UI "Mobile" scan type; MASVS report section; auto-launch a scan
  from an uploaded APK via the API.

**Acceptance:** upload a deliberately-vulnerable APK → static findings (secrets,
perms, cleartext) + the app's backend API scanned by the existing engine, all in one
report mapped to MASVS.

> Staffing note: F is independent of A–E and can run on a parallel track.

---

## Phase G — ML false-positive model  ·  ~4 weeks  ·  do the data collection NOW

**Why:** ImmuniWeb's headline "AI engine." Your **verification + OAST proof**
approach is arguably more trustworthy than opaque ML — so this is more about
*narrative parity* than capability. But it compounds over time, and it's gated on
labeled data you should start collecting immediately.

**Build:**
- **Now (zero-cost):** wire the **FP feedback loop** (PLAN §8.8) so every user
  "false positive" / "confirmed" verdict is stored as a labeled example. Do this in
  Phase A/B regardless — it's the training set.
- Later: `detection/intel/fp_model.py` — a heuristic-first classifier over
  finding features (technique reliability, verification strength, repeatability,
  response entropy) that *ranks/suppresses* below-threshold findings. **Never
  auto-hides a verified finding** — it only re-orders "needs review."
- Positioning: market it as "proof over probability" — you *confirm*, then ML only
  triages the ambiguous residue.

**Acceptance:** on a labeled holdout, the model reduces "needs review" volume without
suppressing any OAST/verification-confirmed finding.

---

## Cross-cutting: keep the moat intact

Every phase inherits the non-negotiables from `PLAN.md §11`:
- **Scope manager gates every outbound request** — including C1's raw sockets and
  F's mobile-backend scans and E's feed fetches to *our* infra only.
- **Destructive/intrusive off by default**, per-scan opt-in, **audit-logged**
  (default creds, lockout, smuggling, deserialization).
- **Nothing becomes a Finding without the verification pass.** New checks emit
  *Candidates* only.
- **Safe FP corpus stays at zero findings** — a regression there blocks the release.

## Suggested sequencing for one team

```
Wk 1        A  compliance packaging            (+ turn on FP feedback logging)
Wk 2–3      B  auth & session depth
Wk 4        C1 raw sockets + tls_config
Wk 5–6      C2 deser / smuggling / cache / takeover / graphql depth
Wk 7–8      D  scheduling + delta + CI/notifications
Wk 9–10     E  live CVE feed
parallel    F  mobile (separate track, wks 1–6+)
after data  G  ML FP model
```
