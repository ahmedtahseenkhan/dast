# Depth Roadmap — on-prem, single-customer delivery

> Companion to `PLAN.md` and `PARITY_ROADMAP.md`. This document supersedes the
> **prioritisation** in `PARITY_ROADMAP.md` for the current business model:
> NovaScan is delivered **on-premise to individual customers**, hands-on, one at a
> time. There is no multi-tenant SaaS to build.
>
> That single fact re-ranks everything. The report is the deliverable the customer
> actually reads and pays for; scan depth is what makes the report worth reading.
> Platform features that only matter at fleet scale are explicitly **out of scope**.

Legend: ✅ done · ◐ partial · ⬜ not started.

## Explicitly dropped (do not build)

Multi-tenancy / orgs / teams · console SSO · Jira / ServiceNow / Azure DevOps
ticketing · SAST+SCA correlation · tunnelling agent for firewalled apps ·
enterprise asset discovery · ML false-positive model (`PARITY_ROADMAP` Phase G) ·
iOS/IPA mobile support.

Each of these is a fleet-scale or platform-consolidation feature. Delivered on-prem
to one customer, they earn nothing. Revisit only if the business model changes.

## Sequence at a glance

| Phase | Theme | Effort | Why now |
|---|---|---|---|
| R1 ✅ | Real evidence capture on every finding | ~1 wk | Fixes a live defect; unlocks R2/R3 |
| R2 ✅ | Per-finding CVSS | ~3 d | Removes a credibility hole in the report |
| R3 ✅ | One-click reproduction (curl) | ~2 d | Nearly free once R1 lands |
| S1 ✅ | Postman + HAR importers | ~1 wk | Largest coverage gain per line of code |
| S2 ✅ | Context-aware XSS | ~1 wk | The real payload-depth gap |
| A1 ✅ | Session-expiry detection | ~2 d | Silent correctness bug today |
| A2 ✅ | OAuth2 token acquisition | ~1 wk | Unblocks modern API scans |
| V1 ✅ | Benchmark validation + publication | ~1 wk | Sales credibility, no new engine work |

Critical path **R1 → R2 → R3 → S1 → S2 → A1 → A2 → V1 ≈ 6–7 weeks** for one
engineer. R1 must land first — R2 and R3 both build on the field it introduces.

---

## Phase R1 — Real evidence capture  ·  ✅ SHIPPED (2026-07-28)

**The defect.** `Finding` (`detection/engine.py:61`) has no field for the HTTP
transaction that proved it. `scanner/transport.py:33` already defines
`HttpTransaction` carrying method, url, status_code, request_headers,
request_body, response_headers and text, and `ProbeResult.transaction` delivers it
to every check — but it is dropped on the floor when the check builds its Finding.

To compensate, `reports/html_report.py:691` (`_http_evidence`) **reconstructs** a
plausible request from `method`/`target_url`/`param`, synthesising
`User-Agent: NovaScan` and no real headers. That reconstruction is already wrong:
it looks for an evidence key named `payload`, `detection_payload` or `marker`, but
error-based SQLi emits `quote_payload` / `balanced_payload`
(`detection/checks/sqli.py:118-124`). For that check — the highest-severity,
highest-confidence one we ship — the report prints an *HTTP request* block with no
injection in it. A customer cannot reproduce the finding from the report.

There is also no response evidence anywhere in the report. The response is the
persuasive core of a pentest write-up (the SQL error text, the reflected payload in
context, the leaked row) and we already hold it in `HttpTransaction.text`.

**Build:**
1. `detection/engine.py` — add `transaction: HttpTransaction | None = None` to
   `Finding`. **Must not** enter `dedup_key`; triage state persists on
   `fingerprint`, which is derived from `dedup_key`, so changing it would orphan
   every existing triage verdict and retest record.
2. `detection/checks/base.py` — `finding_for_input(...)` gains an optional
   `transaction=` kwarg and threads it onto the `Finding`.
3. Per-check: pass the proving transaction at each `finding_for_input` /
   `Finding(...)` call site. ~40 modules, mechanical, but do it check-by-check with
   the existing per-check tests as the guard. The transaction to pass is the one
   from the **verification** pass, not the initial detection probe — that is the one
   that proves the finding.
4. **Redaction (blocking, do not skip).** Captured request headers contain
   `Authorization: Bearer …`, `Cookie:` session material, and any API key the
   operator configured. Rendering those verbatim into a report handed to a customer
   leaks live credentials into a document that gets emailed around. Add a
   `redact_transaction()` helper applied at capture time: mask `Authorization`,
   `Cookie`, `Set-Cookie`, `X-API-Key` and any header configured via
   `auth_headers`, preserving a short prefix so the reader can tell *which*
   credential was used.
5. **Truncation.** Response bodies can be megabytes. Cap the stored body (suggest
   8 KB, env-tunable) with an explicit `…truncated (N bytes)` marker. Findings are
   persisted as JSON, so an uncapped body bloats the DB and the report alike.
6. `storage/models.py:153` — add a `transaction` JSON column to `FindingRow`; wire
   `save_findings` (`storage/repository.py:126`) and `_finding_from_row` (:404).
   New Alembic migration; confirm a re-autogenerate detects no drift.
7. `reports/html_report.py` — replace the reconstruction in `_http_evidence` with
   the captured pair, rendered as request **and** response. Keep every value
   `escape()`d: we are now putting attacker-controlled response bodies into the
   report, so the "the report cannot self-XSS" property is at its highest risk here
   and needs an explicit test.
8. `reports/json_report.py` — emit the transaction in the findings array.

**Acceptance:** an error-based SQLi finding renders a request containing the actual
quote payload and a response containing the actual SQL error; a report generated
from a scan using `--bearer` contains no readable token; a finding whose response
body embeds `<script>` renders inert; existing triage state survives the migration.

**Delivered.** All acceptance criteria met. 21 new tests (480 passed, 1 skipped —
the pre-existing Postgres skip). Notes on what differed from the plan:

- **Blind checks deliberately carry no transaction.** `ssrf.py`, `oob_sqli.py` and
  `oob_command_injection.py` prove via a collaborator callback, and several payloads
  are sent without knowing which one fired. Attaching a request that may not be the
  triggering one would mislead a reviewer, so the field stays `None` and the report
  says explicitly that the proof was out-of-band. Honesty beat field coverage here.
- **A second migration was needed.** Autogenerate surfaced pre-existing drift:
  `ScanLoginRow` has been in `storage/models.py` since the initial commit with no
  migration. Dev and test never noticed (`create_all` builds it from the models);
  production, which runs `DAST_SKIP_SCHEMA_CREATE=1` + `alembic upgrade head`, would
  have been missing the table entirely and failed every authenticated scan on it.
  Repaired in its own migration (`b4e7a2c19d55`) so it stays reviewable apart from
  the evidence work. `alembic check` now reports no drift.
- **Redaction lives at the Finding boundary, not in the executor.** Masking at
  capture time would have broken `SecurityHeadersCheck`, which reads `Set-Cookie` to
  judge the `HttpOnly`/`Secure` flags. The executor's transaction stays verbatim for
  detection; sanitisation happens where it stops being an analysis input and becomes
  publication output. This is documented in `detection/evidence.py`.

---

## Phase R2 — Per-finding CVSS  ·  ✅ SHIPPED (2026-07-28)

**The defect.** `reports/html_report.py:719` does `score, vector = _CVSS[sev]`
against a five-row table keyed on severity (`:46-52`). Every HIGH finding in the
report therefore shows an identical score and an identical vector string — an SSRF
and a stored XSS come out metrically indistinguishable. The report labels it
"derived from severity", which is honest, but a security-literate buyer spots it
immediately and it discredits the surrounding numbers.

Note also that `PARITY_ROADMAP.md` Phase A asserts we "already store `CWE`,
`CVSS vector+score`, severity and OWASP category on every finding". The CVSS half
is false — `Finding` has no such field. **Correct that line as part of this phase**
so the roadmap stops asserting a capability we do not have.

**Build:**
1. `detection/cvss.py` (new) — a CVSS 3.1 base-score implementation: the metric
   enums, the published base equation, and `vector_string()`. Pure and fully
   unit-testable against the published worked examples in the CVSS 3.1 spec.
2. Give each check class its own base metrics as class attributes on the check
   (alongside `severity`, `cwe`, `owasp`) — attack vector, complexity, privileges
   required, user interaction, scope, and the three impact metrics.
3. `Finding` gains `cvss_score: float` and `cvss_vector: str`, populated by
   `finding_for_input` from the check's metrics. Persist both on `FindingRow`
   (fold into R1's migration if R2 lands in the same release).
4. Surface in all four writers: HTML `_meta_table`, `reports/json_report.py`,
   `reports/sarif_report.py` (`security-severity` should become the real base score
   rather than the `SECURITY_SEVERITY` band lookup), and the compliance reports.
5. Keep `severity` as the sort/gating key — the CLI `--fail-on` contract and the UI
   both depend on it. CVSS is reported, not enforced against, in this phase.

**Acceptance:** the spec's worked examples score correctly to two decimals; two
findings of the same severity but different check classes carry different vectors;
`--fail-on` behaviour is unchanged.

**Delivered.** All acceptance criteria met. 641 passed, 1 skipped; ruff clean. Four
HIGH-severity findings that previously all read 7.5 with an identical vector now
score 9.8 (SQLi), 8.6 (SSRF), 6.1 (reflected XSS) and 5.4 (stored XSS), each with
its own vector. Notes on what differed from the plan:

- **Metrics are stamped at the orchestrator, not at each construction site.** The
  plan had `finding_for_input` populate the field, but that helper is only used by
  `ActiveCheck` — passive, site and flow checks build `Finding` directly, so ~36 call
  sites would each have had to remember `cvss=self.cvss`. That is a rule that gets
  broken by the first person to add a check. `LocalDetectionEngine._scored()` now
  stamps the producing check's metrics onto its findings, filling in only where the
  finding does not already carry its own — so a check emitting differently-shaped
  findings can still score each on its own terms.
- **The guardrail test needed a second layer.** Asserting the class attribute exists
  passes even when nothing propagates it to a `Finding`; that gap is exactly how the
  above was missed on the first pass. `tests/test_cvss_coverage.py` now also asserts
  metrics survive the trip onto a real Finding, for every registered check.
- **Autogenerate produced an unsafe migration.** It emitted the new column as
  `nullable=False` with no server default. The model's `default=""` is Python-side
  only, so the upgrade would have failed on any `findings` table containing rows —
  i.e. every deployment that has run a scan. Corrected with `server_default=''` and
  verified by migrating a deliberately pre-populated database, not just an empty one.
- **The severity-keyed `_CVSS` table was deleted, not left dormant**, so it cannot be
  reached for again.
- **Known follow-up:** `known_components.py` findings could carry the *real* CVSS of
  the matched CVE, which `detection/intel/feed.py` already stores. It is not wired up
  because the feed holds a numeric score with no vector, and a score without a vector
  cannot be rendered honestly in the metrics table. Needs the feed to ingest vectors
  first; tracked against Phase E rather than here.

---

## Phase R3 — One-click reproduction  ·  ✅ SHIPPED (2026-07-28)

Customers confirm a finding by pasting a command into a terminal. Emit a `curl`
invocation per finding, built from the **captured** transaction (R1), not
reconstructed — method, URL, headers, body, with credentials redacted the same way
and a comment marking where the operator must substitute their own session.

Surface it in the HTML report as a copy button next to the request block, and as a
`reproduction` field in the JSON report so it survives into whatever the customer
pipes it into.

**Acceptance:** the emitted curl for a reflected-XSS finding, run by hand with a
valid session substituted, reproduces the reflection.

**Delivered** in `reports/reproduction.py`. 661 passed, 1 skipped; ruff clean.

**The security consideration that dominated this phase.** Our payloads *are* command
injection strings — `;echo DAST$((7*7))END`, backticks, `$(curl …)`. A "reproduction
command" that interpolates those into a shell without rigorous quoting means the
analyst who pastes it executes our injection payload **against their own machine**.
Double quotes are not sufficient: `$()` and backticks still expand inside them. Every
interpolated value goes through `shlex.quote`, and `tests/test_reproduction.py`
proves it by running the generated command through a real `/bin/sh` and asserting the
payload arrives at `curl` as an inert literal. A naive f-string implementation, tested
side by side, silently shatters a SQLi payload into four separate shell words.

Other notes:
- **Verified against a live target, not just strings.**
  `tests/test_reproduction_live.py` boots the intentionally-vulnerable app, runs real
  scans, and *executes* the emitted commands with the real `curl` binary, asserting
  `/etc/passwd` contents, the SQL error, and the XSS reflection actually come back. A
  reproduction command that merely looks plausible is the exact failure this report
  layer exists to fix, so it is not enough to assert on its text.
- **`--path-as-is` is emitted when the path contains `../`.** curl normalises those
  sequences out by default, which would silently defuse every path-traversal
  reproduction — the command would request a different URL than the scanner did and
  come back clean.
- **Masked credentials become a loud placeholder**, not the `[redacted]` text. Pasting
  the masked value verbatim yields a 401 and reads as the finding being wrong.
- **Blind findings get no command**, matching R1: there is no single request to replay,
  and the notes say so.

---

## Phase S1 — Postman + HAR importers  ·  ✅ SHIPPED (2026-07-28)

**Why first among the depth work:** the cheapest coverage in the whole roadmap.
Customers already own these files. A Postman collection or a browser-exported HAR
hands us the authenticated, correctly-shaped, real-world request corpus that a
crawler cannot infer — including endpoints reachable only through business logic we
would never discover by spidering.

`scanner/importers/openapi.py` already establishes the pattern: `parse_openapi()`
returns an `ImportResult` that `create_scan(imported_inputs=…,
imported_endpoints=…)` consumes directly. Both new importers target that same
shape, so nothing downstream changes.

**Build:**
- `scanner/importers/postman.py` — walk the v2.1 collection item tree; each request
  yields endpoint + injectable inputs from query params, path variables, headers,
  and the body (raw JSON, urlencoded, formdata). Resolve `{{variable}}` templating
  against the collection/environment variable sets.
- `scanner/importers/har.py` — filter entries to in-scope hosts, drop static
  subresources (images/CSS/fonts) which are noise, deduplicate by
  method+path+param-set so a 400-entry HAR does not become 400 near-identical
  scans, and extract inputs from query and body.
- Surface on both control planes: CLI `--postman` / `--har`, API fields alongside
  the existing OpenAPI import, and the UI import panel.
- HAR files contain live session cookies and tokens by construction. Treat an
  uploaded HAR as credential material: never write it to the audit log, and apply
  R1's redaction to anything derived from it that reaches a report.

**Acceptance:** a Postman collection with path variables, `{{baseUrl}}` templating
and a JSON body produces the same input set as the equivalent OpenAPI spec; a
recorded HAR of an authenticated SPA session yields its XHR endpoints as injectable
inputs; scope enforcement still rejects out-of-scope entries.

**Delivered** in `scanner/importers/postman.py` and `scanner/importers/har.py`.
694 passed, 1 skipped; ruff clean. `tests/test_importers_live.py` proves the whole
path end to end: a collection and a HAR each drive a real scan against the
intentionally-vulnerable app and surface real findings, with no crawling.

- **HAR never imports headers or cookies.** A capture of a logged-in session carries
  live session material; making it injectable would copy those secrets into the scan
  record, the database, and every report generated from it. Header and cookie
  injection points are configured deliberately via the auth options instead.
- **Surfaced on the CLI only** (`--postman`, `--postman-env`, `--har`), matching
  `--openapi`. The plan said "API fields alongside the existing OpenAPI import" —
  there is no such API endpoint; import is CLI-only for *every* format. Adding an
  API import route is new surface, not S1 parity, so it was left out.
- **Import sources are mutually exclusive** and a file that yields no inputs is a
  hard error. Silently scanning nothing produces a clean report, which is the most
  dangerous possible output.

---

## Unplanned: the create_all upgrade gap  ·  ✅ FIXED (2026-07-28)

Found while smoke-testing the CLI during S1, and worth recording because it is a
**regression R1/R2 introduced and would have hit every existing install.**

`storage/db.py` provisions the schema with `create_all` outside production.
`create_all` creates missing *tables*; it never adds a *column* to a table that
already exists. That was harmless for the entire life of the project, because the
schema had only ever grown by whole tables — and it stopped being harmless the moment
R1 added `findings.transaction`. An existing deployment upgrading the code while
keeping its database got `OperationalError: no such column: findings.transaction` on
every read, raised at request time rather than at startup. Confirmed against three
real local databases holding 151, 23 and 864 findings, none of which had the new
columns and two of which had no `alembic_version` table at all — so they could not be
repaired by `alembic upgrade head` either.

Fixed with an **additive-only** reconciliation in `Database._add_missing_columns()`:
after `create_all`, any column the models declare but the live table lacks is added
via `ALTER TABLE`. It never drops, renames, retypes, or backfills — anything beyond
additive is a real migration and belongs in Alembic where it can be reviewed and
rolled back. A NOT NULL column with no server default is skipped with a warning
naming the fix, rather than emitting DDL that would fail on a populated table.
`FindingRow.cvss_vector` gained a `server_default` so the model and the migration
agree on this point. Verified by repairing a real 864-finding database in place with
all rows intact, plus two regression tests in `tests/test_persistence.py`.

---

## Phase S2 — Context-aware XSS  ·  ✅ SHIPPED (2026-07-28)

**Where the payload gap actually is.** SQLi is in good shape —
`detection/payloads/sqli.py` carries per-vendor time-based blind payloads across
MySQL, PostgreSQL and MSSQL in string, numeric and concat contexts, and
`detection/checks/sqli.py` runs error-based, UNION-based and time-based techniques
with a verification pass on each. XSS is not: `detection/payloads/xss.py` is two
payloads, both assuming the reflection lands in an **HTML element** context.

Every other context is missed today. A payload reflected inside an attribute value,
inside a JavaScript string literal, inside a URL attribute, or inside a template
expression needs a different breakout, and `is_unencoded_reflection()` — which
requires the whole tag-breaking payload to survive verbatim — correctly refuses to
flag any of them. We under-report, which is the right failure direction but is
still a real coverage hole.

**Build:**
1. `detection/payloads/xss_context.py` — locate the reflection in the response and
   classify its context: HTML text, attribute value (quoted / unquoted), JS string
   literal, JS block, URL attribute (`href`/`src`), CSS, or HTML comment. Pure
   function over (body, token) → context; heavily unit-tested, no network.
2. A breakout payload per context, each carrying a unique token as today.
3. A per-context `is_unencoded_reflection` successor that asks the right question
   for that context — e.g. in a quoted attribute, did our quote character survive
   unencoded; in a JS string, did our terminator survive.
4. Rework `detection/checks/reflected_xss.py` to probe with a benign marker first,
   classify the context, then send only the payload that matches. This is *fewer*
   requests than the current shotgun, not more.
5. Extend `dom_xss.py` and `stored_xss.py` onto the same context classifier.
6. Encoding variants (HTML entities, URL, unicode escapes) as a second pass for
   filter bypass — gated behind a `--thorough` flag so default scans stay fast.

**Acceptance:** a target reflecting into each of the six contexts is flagged in all
six; the safe-corpus (properly-encoding app) stays at zero findings across all
contexts; request count per input does not increase versus today.

**Delivered** in `detection/payloads/xss_context.py`, with `reflected_xss.py` reworked
onto it and `stored_xss.py` moved to a polyglot spray. 748 passed, 1 skipped; ruff
clean. Contexts covered: HTML text, double/single/unquoted attribute, URL attribute
(`javascript:`), JS string (double/single/template), inline script block, CSS, and
HTML comment — eleven, past the six the plan named.

- **The FP control is structural, and tested as the headline property.** A finding
  requires the *escaping character* — the closing quote, the `<`, the `-->` — to
  survive **unencoded**, not merely the token to appear. `tests/test_xss_context.py`
  asserts that an app which entity-encodes the break-out is never flagged in every
  context, and that a JS string which backslash-escapes the quote is not flagged.
  Request budget is bounded and tested: one benign probe + two break-outs for the one
  matching context = three requests for a single-context reflection, no more than the
  old shotgun.
- **URL-attribute detection anchors the scheme to the value start.** A `javascript:`
  href is only reported when the scheme survives immediately after the attribute's
  opening quote — so the common defences (url-encoding the colon, forcing a path
  prefix, dropping the value) all read as safe. Getting this right required carrying
  the quote character into the proof; a naive substring match flagged `/javascript:…`.
- **Proven live, not just against mocks.** `tests/test_xss_context_live.py` runs the
  real check against attribute- and JS-string-context reflection endpoints added to
  the vulnerable app — the exact cases the old single-payload check missed — and
  confirms both are now caught while the classic HTML-text case still is.
- **The old `detection/payloads/xss.py` was deleted, not left dormant.** It only knew
  the HTML-text context; leaving it invites a future check to import the
  context-blind version and silently reopen the gap.
- **DOM XSS was left as-is, deliberately.** It proves *execution* via a browser
  sentinel that only fires when the payload runs — a stronger signal than any
  signature, and context-independent by construction. Bolting the reflection
  classifier onto it would add nothing.
- **Deferred: the encoding-variant / filter-bypass pass** (plan step 6, gated behind
  `--thorough`). It needs a new per-scan flag threaded through the CLI, API, and
  `ScanRecord` — the same four-layer plumbing as `--allow-destructive` — and is
  orthogonal to the context work that was the actual gap. Tracked as a follow-up so
  this phase stays focused on what it set out to fix.

---

## Phase A1 — Session-expiry detection  ·  ✅ SHIPPED (2026-07-28)

**The defect.** `SessionKeeper._looks_logged_out()`
(`scanner/http_engine/session.py:50-60`) recognises exactly one signal: a 3xx whose
`Location` contains the login path. That is the cookie-session web-app case and it
works. But when scanning an API with `--bearer`, an expiring JWT produces a `401`
with a JSON body and no redirect — nothing fires, every subsequent probe tests an
error page, and the scan reports **COMPLETED** with few or no findings. A clean
result that means "we were turned away at the door" is the worst possible output
for a security tool, and `api/state.py:1049-1060` already recognises this failure
mode at scan *start* (`_verify_auth_headers`) — it just is not re-checked during
the run.

**Build:**
1. Broaden `_looks_logged_out` to also fire on `401`/`403`, on a
   `WWW-Authenticate` response header, and on a login-form-shaped `200` body
   (reuse `auth._LOGIN_FORM`).
2. Capture an **authenticated baseline fingerprint** right after login (status,
   rough content length, presence of a session-scoped marker) and treat a sustained
   divergence as logged-out. More robust than any single signal; the differential
   machinery in `detection/checks/_diff.py` is the model to follow.
3. `SessionKeeper` currently requires a `FormLoginConfig`. Generalise it to accept
   any re-authenticator so it can also cover static-header and (post-A2) OAuth2
   scans, which today get no session keeping at all.
4. Emit a scan-level warning when re-auth is exhausted (`max_reauths`), so the
   report says "coverage may be incomplete from this point" instead of silently
   reporting clean.

**Acceptance:** a target that 401s after N requests triggers re-auth and the scan
completes with findings; a target where re-auth fails marks the scan degraded
rather than completed-clean.

**Delivered** in `scanner/http_engine/session.py`, wired in `api/state.py`. 800 passed
(deterministic order), 1 skipped; ruff clean. `tests/test_session_expiry_live.py`
reproduces the exact bug against a real server: a bearer-token scan whose token stops
working mid-run now records that its session was lost instead of sailing on and
reporting clean.

- **Detection broadened past the single redirect-to-login signal** to the API case
  the bug was about: `401`, a `WWW-Authenticate` challenge, and a login-form-shaped
  body. `SessionKeeper` was generalised onto a `Reauthenticator` protocol so it
  serves *both* form-login scans (which re-authenticate and retry) and static-token
  scans (which cannot refresh a fixed token, so they detect-and-warn). Static-token
  scans previously got no session keeping at all.
- **A bare `403` is deliberately NOT treated as a logout**, a considered deviation
  from the plan's "401/403". A `403` routinely means "authenticated but forbidden" —
  a legitimate access-control result — and re-authenticating or warning on it would
  mask real findings. `401` is the unambiguous "not authenticated" status; `403`
  counts only alongside a `WWW-Authenticate` or login-form body.
- **The loss is declared at a pervasiveness threshold, not on one signal.** A single
  `401` can be a legitimately privileged endpoint; only a sustained pattern means the
  credential died. This keeps the new coverage warning from firing falsely on scans
  that touch a few forbidden resources.
- Surfaced through the existing `coverage_warnings` channel via a runtime
  `ScanRecord.session_lost` flag, so a half-authenticated scan reads as degraded in
  the report rather than clean.

> **Note — pre-existing test flake, not from A1.** The full suite is green in
> deterministic order (`-p no:randomly`), but under `pytest-randomly` a newly-added,
> still-untracked check (`detection/checks/server_config.py`, the `security-txt-missing`
> INFO finding — part of separate in-progress work, not this phase) intermittently
> fires on the false-positive corpus and fails `test_safe_app_yields_zero_findings`.
> It reproduces with the session changes stashed and passes 3/3 in isolation, so it is
> independent of A1. Whoever owns that check should give it safe-corpus coverage and
> fix its test isolation; A1 does not touch it.

---

## Phase A2 — OAuth2 token acquisition  ·  ✅ SHIPPED (2026-07-28)

Three of the four grant types are plain POSTs to a token endpoint and need no
browser: `client_credentials` (the common machine-to-machine API case, and the one
that matters for CI), `password`/ROPC (legacy but widespread in the test
environments customers point us at), and `refresh_token` (which also supplies the
refresh half of A1).

**Build:**
- `scanner/http_engine/oauth.py` — `OAuth2Config` + `OAuth2Authenticator`
  implementing those three grants, with token expiry tracking and proactive refresh
  before `expires_in` elapses.
- Introduce a small `Authenticator` protocol that both `FormLoginAuthenticator` and
  `OAuth2Authenticator` satisfy, returning an `AuthResult` that may carry headers as
  well as cookies. Form login deposits cookies in the jar; OAuth produces an
  `Authorization` header — the protocol is what lets `SessionKeeper` and the
  Playwright bridge (`storage_seed_from_headers`) treat them uniformly.
- The token endpoint is subject to `scope.guard()` like everything else. It is
  frequently on a *different* host than the target (an identity provider), so the
  operator must authorize that host explicitly — surface a clear error rather than
  a generic scope refusal when they have not.
- CLI `--oauth-token-url` / `--oauth-client-id` / `--oauth-client-secret` /
  `--oauth-scope` / `--oauth-grant`; matching API fields on `ScanRecord`.

**Deferred:** authorization-code + PKCE needs a real browser. The existing
`session_cookie` paste mode (`FormLoginConfig.session_cookie`) already gets an
operator through SSO, 2FA and consent screens manually, which is acceptable when we
deliver hands-on to one customer at a time. A recorded-login macro driven through
Playwright is the eventual answer; it is not worth its cost yet.

**Acceptance:** a `client_credentials` scan against a local identity-provider stub
acquires a token, scans authenticated, refreshes before expiry, and never sends the
client secret to the target host.

**Delivered** in `scanner/http_engine/oauth.py`, wired through `api/state.py`, the CLI
(`--oauth-*`), and the API (`OAuthIn`). 879 passed (deterministic order), 1 skipped;
ruff clean. All three browserless grants (`client_credentials`, `password`,
`refresh_token`) work; `tests/test_oauth_scan.py` drives a full scan through
`AppState` and asserts the token reaches the target while the client secret reaches
*only* the identity provider.

- **The token endpoint goes through the scope gate like every request.** The IdP is
  usually a different host than the target, so it must be authorized separately.
  `OAuth2Authenticator` turns a scope refusal into a clear, actionable message rather
  than a crash; the CLI auto-adds and authorizes the token host under the same
  attestation; the API validates it up front and returns a 403 naming the problem.
- **Reuses A1's recovery path.** `OAuth2Authenticator` implements the `Reauthenticator`
  protocol, so when a probe returns `401` from an expired access token mid-scan,
  `SessionKeeper` refreshes the token (preferring a rotated `refresh_token`) and
  retries — the third auth mode wired into the same seam as form login and static
  tokens. Token expiry is tracked with a refresh skew so proactive refresh is
  available too.
- **Deferred deliberately:** authorization-code + PKCE (needs a real browser — the
  existing `session_cookie` paste path covers it manually), and *persisting* the
  OAuth config for the Arq worker path. Like `auth_headers`, `dynamic`, and `login`
  before it, an OAuth scan is forced to run in-process (`runtime_only` in
  `api/main.py`), so it works on the CLI and the in-process API today; a queued
  worker run would need the config persisted (encrypted, as `scan_logins` does for
  form login). Tracked, not built, to keep the phase focused.

---

## Phase V1 — Benchmark validation  ·  ✅ SHIPPED (2026-07-28)

No new engine work; this is the cheapest credibility we can buy. Run NovaScan
against the **OWASP Benchmark** and **WAVSEP**, publish true-positive and
false-positive rates, and keep the run as a regression gate in CI so a payload
change that trades precision for recall shows up as a number rather than a feeling.

This matters disproportionately in on-prem sales: the buyer cannot trial us against
their own production estate before signing, so a third-party benchmark score is the
only external evidence they have. It also protects the "verification before
reporting" claim, which is our strongest differentiator and is currently
unquantified.

**Acceptance:** a published score table in the README, and a CI job that fails on a
regression in either rate.

**Delivered** in `benchmark/` — a labeled corpus of matched vulnerable/safe endpoint
pairs, a harness that runs the real engine against it, an OWASP-Benchmark-style
scorecard (`benchmark/RESULTS.md`), and a CI regression gate (`tests/test_benchmark.py`).
901 passed (deterministic order), 1 skipped; ruff clean. `python -m benchmark` prints
or regenerates the scorecard.

- **Current score: recall 100%, false-positive rate 0%, Youden 1.000** across six
  injection classes on 18 cases. Reported honestly: this is a *self-hosted focused
  corpus*, not the official OWASP Benchmark (which needs a deployed Java app and does
  not fit an in-repo gate), and the score reflects the corpus scope, not a claim of
  universal perfection. The harness is the same shape as the official Benchmark, so
  scoring against the real thing is an adapter (load its expected-results CSV into
  `Case` objects), documented in `benchmark/README.md` as the next step.
- **The benchmark did its job immediately** — building it surfaced problems, which is
  the point of having one:
  - A **real scanner false positive**: reflected-XSS fired on a value echoed into a
    `text/plain` response, where a browser will not execute it. Fixed by requiring an
    HTML(-ish) content-type before reporting reflected XSS (an unset content-type is
    still allowed, so a misconfigured-but-vulnerable app is not missed). A genuine
    precision improvement the benchmark paid for on day one.
  - Several **target-quality bugs** in the first corpus draft (endpoints incidentally
    vulnerable to more than one class; a sanitiser that accidentally joined the UNION
    check's marker pair). Fixed so each endpoint is vulnerable to exactly its labelled
    class — the OWASP Benchmark single-class-per-case discipline.
- **The gate guards both directions**: recall dropping (a vulnerability went
  undetected) fails it, and — mirroring the project's standing "safe corpus stays at
  zero findings" rule — *any* false positive fails it. Deterministic (local target),
  so the thresholds are tight and a moved number is a failing test.
- **Deferred:** the official OWASP Benchmark / WAVSEP adapter and a scheduled run
  against a deployed instance. The harness is built for it; wiring a large external
  Java deployment into CI is its own task.

---

## Cross-cutting: the non-negotiables still hold

Inherited from `PLAN.md §11` and unchanged by this roadmap:

- **`ScopeManager.guard()` gates every outbound request** — including OAuth2 token
  endpoints (A2) and anything derived from an imported HAR (S1).
- **Nothing becomes a `Finding` without the verification pass.** R1 changes what we
  *record* about a finding, never the bar for emitting one.
- **The safe FP corpus stays at zero findings.** S2 is the phase most likely to
  regress this; a regression there blocks the release.
- **The report cannot self-XSS.** R1 puts raw attacker-controlled response bodies
  into the HTML report for the first time. Every insertion point stays `escape()`d,
  with a test that plants `<script>` in a response body and asserts it renders
  inert.
- **Credentials never reach a report.** New in this roadmap, and load-bearing once
  R1 captures real request headers.
