# API Scan Plan — from "upload a spec" to a first-class API scanning mode

> Companion to `DEPTH_ROADMAP.md` / `PARITY_ROADMAP.md`. Written 2026-09-23 after a
> market survey (Burp Suite DAST, OWASP ZAP, Invicti/Acunetix, Escape, StackHawk,
> Bright) and a read of what NovaScan already ships. Same ordering rule as the other
> roadmaps: **effort-to-value**, demo-visible first, engine depth second, protocol
> breadth last.

Legend: ✅ shipped · ◐ partial · ⬜ not started.

**All nine phases shipped, 2026-09-23 → 2026-09-24.** Sections 0 and 1 are the
baseline and market survey as they were written on 2026-09-23 and are kept
unedited as the record of why these phases exist — do not read their status
columns as current. **[§5](#5-where-this-ended-up) is the current state**,
including what is verified, what is not, and what remains.

---

## 0. Where we actually stand

The honest baseline matters because the engine is further along than the UI lets
anyone see. A buyer looking at New scan today sees "API definition (optional)" — a
file picker — and concludes we don't do API scanning. We do; it's just invisible.

**Shipped (engine + API + CLI):**

> The `State` column is the **2026-09-23 baseline**, before P1. Two rows below
> read `⬜ UI` and are no longer true: the OAuth2 UI shipped in P4 and the
> second-identity UI in P1. Left as written so the gap list that follows makes
> sense.

| Capability | Where | State |
|---|---|---|
| OpenAPI 3.x / Swagger 2 (JSON+YAML) → injectable inputs | `scanner/importers/openapi.py` | ✅ |
| Postman v2.1 (+ environment), HAR | `scanner/importers/postman.py`, `har.py` | ✅ |
| Format auto-detect, single dispatcher, 10 MB cap | `scanner/importers/definition.py` | ✅ |
| Definition stored **encrypted**, re-parsed by worker, fail-loud on loss | `scan_api_definitions`, `api/state.py` | ✅ |
| Saved targets with definition; schedules; `/targets/{ref}/scan` | `api/routes_targets.py` | ✅ |
| Dependency-free CI client + 5 pipeline templates | `cli/novascan_ci.py`, `ci/` | ✅ |
| Bearer / custom-header API key / HTTP Digest | `scanner/http_engine/auth.py` | ✅ |
| OAuth2 client-credentials / password / refresh with mid-scan refresh | `scanner/http_engine/oauth.py` | ✅ engine, ⬜ UI |
| Session keeper (401 / WWW-Authenticate / login-shaped body → re-auth or warn) | `scanner/http_engine/session.py` | ✅ |
| Second identity for BOLA / BFLA | `secondary_login` on scan | ✅ engine, ⬜ UI |
| Spec auto-discovery (`/swagger.json`, `/v3/api-docs`, …) as a *finding* | `detection/checks/api_docs.py` | ✅ (deliberately not auto-fed) |
| OWASP API Top 10 checks: `idor-bola`, `bopla`, `mass-assignment`, `authorization` (BFLA + schema bypass), `jwt-flaws`, `jwt-active`, `graphql-introspection` + injection, `rate-limit`, `ssrf`, `http-methods`, `cors` | `detection/checks/` | ✅ |
| Compliance mapping incl. OWASP API Top 10 | `reports/compliance/mappings.py` | ✅ |

**Not shipped** (the actual gap list, ordered by how fast a prospect notices):

> **Historical, as of 2026-09-23.** Kept because it records what the gaps were and
> which phase closed each. Every item below shipped across P1–P9 except **gRPC**
> (item 11, in part), which stays out of scope: it needs HTTP/2 framing the engine
> does not speak. Read the per-phase "Delivered" sections for the current state.

1. No "API" site type — the definition is a footnote on the web-app form.
2. No endpoint list after upload, no per-endpoint include/exclude, no write-op guard.
3. Auth schemes are not read from the spec; the operator configures auth blind.
4. OAuth2 and the second identity exist but have no UI.
5. No definition-from-URL; no "scan this spec" from the `api-docs-exposure` finding.
6. No dynamic token (call an auth URL, extract a token, re-fetch every N minutes).
7. API keys only in headers — not query or cookie.
8. Importer generates one naive sample per parameter; JSON bodies only; nested
   objects flattened; `allOf/oneOf` ignored; the 2 000-input cap truncates silently;
   **no baseline-validity pass**, so an endpoint whose sample request 400s is
   "tested" against a validation error and finds nothing.
9. No API-tuned check policy — DOM XSS, CSRF-token, SRI, clickjacking run on JSON.
10. No GraphQL *definition* import (only endpoint posture probing).
11. No SOAP/WSDL, RAML, WADL, gRPC.

---

## 1. What the market does (survey, 2026-09)

**Burp Suite DAST** — site type *Web app | API*; formats OpenAPI 3.1 (3.2
provisional), Postman 2.1, SOAP WSDL, GraphQL (URL introspection only); *Upload
file* or *Host URL* (latest version fetched at scan time). On upload it **detects
auth schemes from the definition** and shows cards with "Missing key/token" red
dots; Postman collections have their credentials extracted automatically. Four auth
types: Basic; Bearer (fixed/dynamic); API key/custom token (fixed/dynamic; header,
query or cookie); OAuth2 client credentials (token URL, client id/secret, scope,
POST-body vs HTTP-Basic, refresh interval 60–86 400 s, default 3 300 s). **Dynamic
token** = auth service URL + method + headers + body (JSON or form), token extracted
by JSON dot-path / XPath / header name / whole body, re-fetched every N. Request
generation: mandatory params alone, then mandatory+optional; one request per enum
value; numeric min and max; arrays at minimum length; path params min/max/random.
Postman limits: no scripts, no `file`/`formdata`/`graphql` bodies. Endpoints tab
lists every parsed operation with checkboxes; write methods shown unticked.

**OWASP ZAP** (`zap-api-scan.py`) — `-f openapi|soap|graphql`, file or URL, GraphQL
directly by endpoint or `--schema`. "Tuned for APIs": XSS-class rules dropped, two
extra passive scripts alert on **5xx during fuzzing** and **unexpected content
type**. `-O` overrides the spec's host. Rule thresholds via config file
(WARN/IGNORE/FAIL) map to exit codes 0/1/2/3.

**Invicti / Acunetix** — OpenAPI 3, Swagger 2, RAML, WADL, Postman; file or link;
**operation preview before scanning**; gRPC via `.proto`.

**Escape / StackHawk / Bright** — the differentiator is automated **BOLA/BFLA using
multiple identities** (StackHawk added cross-profile BOLA Dec 2025; Escape markets
it as the headline). For GraphQL the evaluation checklist is: introspection on *and*
off (SDL / introspection-JSON import), query+mutation generation from schema,
depth/complexity abuse, alias/batching rate-limit bypass, field-level authorisation,
argument injection, schema leakage via errors.

**OWASP API Security Top 10 (2023)** and what a black-box scanner can evidence:

| Risk | Black-box evidence | At survey (2026-09-23) | After P1–P9 |
|---|---|---|---|
| API1 BOLA | identity B reads A's object by id; control id differs | ✅ `idor-bola` (needs second identity) | ✅ + **path and JSON-pointer ids** (P6 — the canonical `GET /orders/{id}` shape was never probed before) |
| API2 Broken auth | forged/none-alg JWT accepted; no lockout; unauth'd access to `security`-declared op | ✅ jwt-*, weak-lockout · ⬜ spec-declared-auth probe | ✅ `api-auth-not-enforced` (P2, anonymous prober) |
| API3 BOPLA | sensitive props in response; mass assignment; `readOnly` props writable | ✅ bopla, mass-assignment · ⬜ readOnly probe | ✅ `api-read-only` (P6, destructive-gated) |
| API4 Resource consumption | no 429 on burst; pagination `limit` unbounded; huge bodies accepted | ✅ rate-limit (destructive) · ⬜ pagination | ✅ `api-pagination` (P6) · ⬜ huge bodies |
| API5 BFLA | low-priv identity reaches admin op; method/path variant bypasses 403 | ✅ authorization (heuristic paths) · ⬜ spec tags/scopes | ✅ spec `tags` feed the privilege check (P6) · ⬜ OAuth scopes |
| API6 Business flows | automation of sensitive flow unimpeded | ◐ rate-limit / otp-bruteforce; largely manual | ◐ unchanged — still largely manual, and honestly so |
| API7 SSRF | url-ish params fetch internal/OAST host | ✅ ssrf (+OAST) · ⬜ spec `format: uri` targeting | ✅ reaches every spec-derived query/body/path/pointer input, so `format: uri` params are covered — but not *prioritised*, which is a cost question, not a coverage one |
| API8 Misconfig | verbose errors, methods, CORS, headers, debug | ✅ | ✅ + `api-server-error` (P2) |
| API9 Inventory | spec vs observed drift; `/v1` siblings alive; exposed spec | ✅ api-docs-exposure · ⬜ drift, version probing | ✅ `api_contract_drift` (P5) + `api-versions` (P6) |
| API10 Unsafe consumption | not black-box testable in general | — | — unchanged: still not black-box testable |

Sources: PortSwigger DAST docs (scanning APIs, configuring API authentication, API
scanning requirements); zaproxy.org API-scan docs; Invicti "Scan REST APIs" and
"API types and specification formats"; Bright "DAST for GraphQL 2026 vendor
checklist"; Escape/StackHawk comparisons; owasp.org API Security Top 10 2023;
intruder-io/autoswagger.

---

## 2. Design rules (carry forward from what exists)

1. **Importers parse; they never talk to the network.** They emit `InjectableInput`
   and every check runs unchanged. New formats slot into `DEFINITION_FORMATS` +
   `_parse` in `definition.py`, nowhere else.
2. **Definitions and every credential stay encrypted and never come back out of the
   API.** A preview endpoint returns *derived* data (endpoints, scheme names), never
   the document.
3. **Anything the scanner fetches on the operator's behalf goes through the guarded
   engine and needs authorization** — a spec URL and a dynamic-token endpoint are
   authorized to their own path exactly like `_authorize_token_endpoint` does for
   OAuth today. No new "trusted" network path.
4. **No silent surface explosion.** Discovered specs are offered, not auto-fed
   (the `api-docs` rationale stands). Caps become coverage warnings, not silent
   truncation.
5. **Write operations are opt-in.** POST/PUT/PATCH/DELETE from a spec are real
   state changes on a real API; they default *unticked* on the endpoint list and
   the existing destructive-checks flag stays the gate for burst/brute checks.
6. **A scan that tested nothing must say so.** Every endpoint gets a baseline
   status; "0 findings" over a 100 % `400` baseline reads as *not tested*.

---

## 3. Phases

| Phase | Theme | Effort | Value | Depends on |
|---|---|---|---|---|
| P1 ✅ | "API" site type + endpoints + detected auth in the UI | ~1 wk | ★★★★★ | nothing |
| P2 ✅ | API-tuned check policy + cheap high-signal API checks | ~3 days | ★★★★☆ | nothing |
| P3 ✅ | Baseline validity, richer request generation, per-endpoint coverage | ~1 wk | ★★★★★ | P1 (endpoint model) |
| P4 ✅ | Dynamic tokens, API-key locations, Basic, OAuth UI | ~1 wk | ★★★★☆ | nothing |
| P5 ✅ | Definition from URL, "scan this spec", spec drift | ~4 days | ★★★☆☆ | P1 |
| P6 ✅ | Spec-driven BOLA / BOPLA / BFLA / API4 / API9 depth | ~1 wk | ★★★★☆ | P3 |
| P7 | GraphQL as a definition | ~1.5 wk | ★★★☆☆ | P3 |
| P8 ✅ | CI policy: thresholds, ignore file, endpoint filter | ~3 days | ★★★☆☆ | P1 |
| P9 ✅ | SOAP/WSDL, RAML, WADL | ~1 wk | ★★☆☆☆ | P3 |

Critical path to "we scan APIs like Burp, plus two things Burp doesn't do":
**P1 → P2 → P3 → P4 → P6 ≈ 5 weeks** for one engineer. P5/P7/P8 slot in
around it; P9 only when a prospect names SOAP. *(P9 was built anyway, on request.)*

---

## P1 — "API" site type, endpoint list, detected auth  ·  ✅ SHIPPED (2026-09-23)

**Why first:** this is the thirty-second impression. Burp's flow — pick *API*,
upload, see endpoints and "Detected apiKeyAuth · Missing key" — is what the buyer
compares against. All of it is derivable from parsing we already do.

1. **Site type toggle** on New scan and Targets: *Web app | API*. API mode makes
   the definition required, hides crawl depth/pages, labels the URL "API base URL"
   and sets `profile = "api"` (P2). `ui/src/views/NewScan.tsx`, `Targets.tsx`.
2. **Preview endpoint** `POST /api-definitions/preview` (operator role, nothing
   stored): body = `ApiDefinitionIn` → returns
   `{format, endpoints: [{method, path, host, content_type, inputs, auth: [...],
   deprecated}], auth_schemes: [...], warnings: [...], counts}`.
   Warnings come from the importer (unresolved `$ref`, unsupported body type,
   input cap hit, no `servers` and no base URL). Uses `parse_definition` as is.
3. **Endpoints tab** in the UI: method filter chips (GET 10 · POST 5 …), search,
   checkboxes, "n / m selected"; **reads pre-ticked, writes unticked**. The
   selection is stored as `endpoint_filter: [{method, path}]` on the scan and on
   the target (new JSON column on `scans` and `scan_targets`) and applied in
   `AppState.parse_api_definition` by filtering `result.inputs`/`endpoints`.
   Empty filter = everything (backwards compatible).
4. **Auth-scheme extraction** in the importers — *names and types only, never
   values*: OpenAPI `components.securitySchemes` + Swagger 2 `securityDefinitions`
   (`http basic|bearer`, `apiKey in header|query|cookie`, `oauth2` flows with
   `tokenUrl`/`scopes`, `openIdConnect`); operation-level `security` → per-endpoint
   `auth` list; Postman collection/folder/request `auth` blocks (type + key name;
   values are offered as a prefill only when the operator ticks "use credentials
   from the collection", mirroring Burp's automatic extraction but explicit).
   Extend `ImportResult` with `auth_schemes: list[AuthScheme]`; `DefinitionSummary`
   gains the scheme names.
5. **Authentication tab** rendered from the schemes: one card per scheme with a
   *Detected* badge, mapped onto the auth modes we have — `http bearer` → API
   token, `apiKey header` → custom header, `http basic` → Basic (P4.3),
   `oauth2 clientCredentials` → OAuth tab (item 6), `apiKey query|cookie` → P4.2.
   A scheme without credentials shows the warning dot; the scan can still start
   and the coverage section records "N endpoints declare auth; no credential
   configured" so an unauthenticated result never reads as clean.
6. **OAuth2 tab** in the Username-&-password card family (backend and CLI exist:
   `OAuthIn`, `OAuth2Config`). Fields: token URL, client id/secret, scope, grant,
   credentials-in-body vs HTTP Basic (`use_basic_auth`).
7. **Second identity** in the UI (`secondary_login` exists on `/scans` and
   targets): a collapsed "Second account for authorization testing (BOLA / BFLA)"
   card reusing the login component. Without this the two most valuable API checks
   never run from the dashboard.

**Migration** (one, on head `e9a2c4f6b1d3`): `scans.endpoint_filter JSON`,
`scan_targets.endpoint_filter JSON`, `scans.site_type` / `scan_targets.site_type`
(`web|api`, default `web`).

**Acceptance** ⬜ *not executed — the fixture it names is not in this repo; see [§5](#verified-and-not-verified)*

Criterion: uploading the Gin & Juice-style spec used in Burp's demo shows the
same endpoint table with the same method counts; a spec declaring `apiKeyAuth`,
`bearerAuth`, `basicAuth` shows three Detected cards; unticking every write op
means no POST/PUT/PATCH/DELETE request leaves the scanner (assert via respx);
`endpoint_filter` round-trips through `/targets` and the CI client; `tsc` and the
existing 1 942 tests stay green.

**Delivered.**

- `scanner/importers/model.py` — new: `Operation`, `AuthScheme`, `ImportResult`
  (moved out of `openapi.py`, which had owned it). All three importers now emit
  operations; OpenAPI and Postman also emit auth schemes and parse warnings.
- `InjectableInput.operation` attributes each input to the operation it came from,
  `compare=False` like `siblings` — so a selection made against the *document*
  applies to the inputs without changing input identity.
- `select_operations()` in `definition.py` does the narrowing, and
  `AppState.parse_api_definition` applies it on create **and** on the worker's
  re-parse. A selection matching nothing is a 422, never a silent full scan.
- `POST /api-definitions/preview` — parses in memory, stores nothing, returns
  endpoints + scheme names/types only. Guardrail test asserts the document cannot
  come back out.
- `scans.site_type` / `scans.endpoint_filter` and the same on `scan_targets`;
  migration `c7f4a2e8d915`. Both nullable/defaulted: every existing row is a web
  scan testing every operation, as before.
- UI: `ui/src/views/ApiDefinitionCard.tsx` (File / Endpoints / Authentication tabs,
  method chips, search, paging, writes unticked), the *Web app | API* toggle on
  New scan, an **OAuth 2.0** tab, and a **Second account** card.
- `tests/test_api_scan_endpoints.py` — 12 tests, the load-bearing one being
  `test_selecting_reads_sends_no_write_request`.

**Differs from the plan:**

- **OAuth2 and the second identity were missing from the UI *types*, not just the
  form** — `QuickScanBody`/`TargetBody` had no `oauth` or `secondary_login` field
  at all, so the browser could never have sent them. Added both.
- **`_definition_summary` had to learn the selection.** Without it a target
  configured to scan 2 of 18 endpoints reported "18 endpoints" on the dashboard.
- **HEAD/OPTIONS are still not imported.** Briefly widened `_METHODS` to list them
  as operations, then reverted: this phase adds visibility, and silently enlarging
  the fuzzed surface is exactly what the no-surprise rule forbids.
- **Postman credentials are not extracted.** Burp lifts them out of a collection
  automatically; we read the auth *type* and leave the value, because copying a
  live token into the scan record, the database and every report is a worse default
  than asking for it once. The scheme card names what to supply.

---

## P2 — API-tuned check policy + cheap high-signal API checks  ·  ✅ SHIPPED (2026-09-23)

**Why now:** three days, and it changes what an API scan *finds* more than
anything else on this list except P3.

1. **`profile = "api"`** in `detection/orchestrator.py` next to `_LIGHT_CHECK_IDS`:
   an *exclude* list rather than an allow list — drop the HTML-only checks (DOM
   XSS, stored XSS via forms, CSRF token, static CSRF, clickjacking/CSP/SRI, flash,
   html-comment, aspx-cookieless, file-upload form flows). Reflected XSS stays but
   its existing "must reflect into an HTML context" rule already suppresses JSON.
   Auto-selected by site type; overridable.
2. **`api-server-error` passive check** (ZAP's script, as a real check): any 5xx
   during an active probe on an API endpoint, deduplicated per endpoint, low
   severity, evidence = the request that triggered it. Highest signal-per-line in
   ZAP's API mode.
3. **`api-unexpected-content-type` passive check**: response content type not in
   the set the spec declares for that operation (or `text/html` on a JSON API) —
   catches error pages, proxies, and misrouted requests.
4. **`api-auth-not-enforced` flow check** (API2/API5; autoswagger's core trick):
   for every operation whose spec `security` is non-empty, send the baseline
   request *with all credentials stripped*; substantive 2xx (same shape as the
   authenticated baseline, not an empty list or generic page) = high-severity
   finding with both transactions as evidence. Deterministic; no second identity
   needed; runs in the default profile because it is read-only.

**Acceptance** ⬜ *not executed — the fixture it names is not in this repo; see [§5](#verified-and-not-verified)*

Criterion: vulnapp gains a `/api` blueprint with one 5xx-on-quote route, one
route declaring `bearerAuth` but not checking it, and one HTML error page; the
three checks fire exactly once each; the api profile issues zero DOM-renderer
requests.

**Delivered.**

- `_API_EXCLUDED_CHECK_IDS` and `_API_ONLY_CHECK_IDS` in `detection/orchestrator.py`;
  `_for_profile(engine, profile, site_type)` composes the two axes. The API axis
  drops 12 HTML-only checks and is the only thing that enables the API-only ones.
- `detection/checks/api_auth.py` — `ApiAuthNotEnforcedCheck` (CWE-306, HIGH). Built
  with the parsed operations and an **anonymous prober**: its own engine, fresh
  cookie jar, no default headers, the same construction the IDOR check uses for its
  second identity. Three FP rules: only operations that *declare* `security`; the
  anonymous 2xx must be substantive (an empty collection is what a correctly-scoped
  public endpoint returns); and it must reproduce.
- `detection/checks/api_server_error.py` — `ApiServerErrorCheck` (CWE-388, LOW),
  passive, free. Its value is as much coverage as finding: a 5xx on the documented
  request means every payload sent there afterwards hit a broken handler, so "no
  findings" means "not tested".
- `AppState.parse_api_definition` now returns `(ImportResult, summary)` rather than a
  growing tuple, so operations travel with the scan; `ScanRecord.imported_operations`
  carries them and `_anonymous_prober()` builds the credential-free prober.
- CWE-306 added to `_AUTH` in `reports/compliance/mappings.py`, so API2 and the
  PCI/SOC 2/HIPAA controls that reference the auth group pick the check up.
- `tests/test_api_auth_not_enforced.py` (7) and `tests/test_api_check_policy.py` (7).

**Differs from the plan:**

- **Anonymous requests use a separate prober, not header-stripping.** The plan
  implied stripping credentials from the probe. That would have left the shared
  engine's *cookie jar* attached, so the "unauthenticated" request would have gone
  out authenticated, found nothing, and looked like a pass — the worst failure mode
  a security check can have.
- **Write operations are not probed without `allow_destructive`.** Confirming that
  an unauthenticated `DELETE` works means performing the delete. Gated like login
  bursting and rate-limit flooding. Stated as a gap, not taken on the operator's
  behalf.
- **`api-unexpected-content-type` deferred to P3.** It needs the *response* content
  types the spec declares, which the importer does not capture yet; P3's baseline
  pass is where that belongs. Doing it now would have meant a second heuristic pass
  over the same requests.
- **`api-server-error` is API-only.** Run on web scans it would re-report every
  broken page on every existing customer's site — a change to their results nobody
  asked for. `_API_ONLY_CHECK_IDS` exists for exactly this.
- **5xx is detected on the documented baseline request, not during fuzzing.** Passive
  checks only see the passive pass's baseline; surfacing 5xx *during* active probing
  needs a transaction-observer seam that does not exist. The baseline case is the
  one `MalformedInputCheck` explicitly refuses to flag, so the two do not overlap.

---

## P3 — Baseline validity, request generation, coverage  ·  ✅ SHIPPED (2026-09-23)

**Why:** the failure mode that makes API DAST look useless is not missing checks,
it is a sample request that the API rejects with `400 validation error` — after
which every payload is "tested" against the validator, not the handler. Burp's
mandatory/optional/enum/min-max generation exists for this reason.

1. **Baseline pass.** Before active checks, send each selected endpoint's sample
   request once through the guarded prober. Record `{status, content_type,
   bytes, ms}` per endpoint. Endpoints with a 2xx baseline are *testable*; 401/403
   → "needs credentials"; 404 → "not deployed at this base URL"; 400/422 → "sample
   rejected" with the validator's message captured. Stored on the scan
   (`api_coverage` JSON) and surfaced in the Endpoints tab post-scan and in the
   report as an **API coverage** table. This is P1's list, coloured.
2. **Format-aware samples** in `openapi._sample`: `uuid`, `email`, `date`,
   `date-time`, `uri`, `ipv4`, `int64`, `minimum/maximum`, `minLength/maxLength`,
   `pattern` (best effort via a small generator), media-type `example(s)`. Use the
   spec's own `example` before anything else.
3. **Body content types**: `application/x-www-form-urlencoded` → `BODY` inputs;
   `multipart/form-data` → `BODY` + `FILE` (so `file_upload` applies); `*/xml` →
   an XML-body input type so `xxe` and `xpath_injection` target it. JSON stays
   preferred when several are offered.
4. **Nested schemas**: JSON-pointer names (`/user/address/city`, `/items/0/sku`),
   `allOf` merged, `oneOf/anyOf` first variant, `$ref` cycle guard, depth cap 5,
   arrays at minimum length. `siblings` becomes the full minimal valid body.
5. **Two variants per operation** (Burp's rule): *required-only* and *all
   parameters*; inject into each parameter within its variant. Enum params:
   inject the first value's slot only, but the baseline pass tries every enum
   value once for the coverage record.
6. **Header and cookie parameters** → `HEADER` / `COOKIE` inputs, skipping any
   name that is a configured auth carrier.
7. **`servers`**: variables substituted with defaults; when several servers are
   listed pick the one whose host matches the seed URL, else the seed.
8. **Caps become warnings**: when `_MAX_INPUTS` trips, the importer records
   `warnings += ["input cap 2000 reached: N operations not expanded"]` and the
   summary/coverage shows it.

**Acceptance** ⬜ *not executed — the fixture it names is not in this repo; see [§5](#verified-and-not-verified)*

Criterion: VAmPI (`erev0s/VAmPI`) and OWASP crAPI as external fixtures in
`benchmark/` (both are public, deliberately vulnerable APIs with OpenAPI docs):
100 % of VAmPI's GET endpoints reach a 2xx baseline with credentials configured;
crAPI's coverage table shows the `needs credentials` bucket correctly; the
existing importer tests plus new ones for nested/allOf/form/multipart/xml.

**Delivered.**

- **Sample fidelity** (`scanner/importers/openapi.py`): `_SAMPLE_BY_FORMAT` for the
  22 common formats, `_numeric_sample` for `minimum`/`maximum`/`exclusive*`,
  `_string_sample` for `minLength`/`maxLength`, and a precedence that puts the
  document's own `example`/`examples`/`default`/`enum` ahead of every guess.
- **Nested bodies**: `_flatten` walks the schema to JSON pointers
  (`/actor/address/city`, `/items/0/sku`) with `allOf` merged, `oneOf`/`anyOf` taking
  the first branch, a `$ref` cycle guard and depth cap 5. `scanner/transport.py`
  gained `json_body()`, which rebuilds the real nested shape from those pointers —
  flat names (crawler, Postman, HAR) keep working untouched.
- **Body types**: `application/x-www-form-urlencoded` and `multipart/form-data` become
  `BODY` and `FILE` inputs; XML is declined with a warning naming the media type.
- **Header/cookie parameters** become inputs, minus credential carriers
  (`_carries_credentials`) — injecting into the scan's own `Authorization` logs it
  out and silently tests the logged-out app thereafter.
- **Servers**: `{variable}` substitution from declared defaults/enums, and
  `_choose_server` prefers the server whose host matches the operator's URL.
- **`detection/api_coverage.py`** — the baseline pass. One documented request per
  *safe* operation before the active pass, classified `tested` / `needs_credentials`
  / `not_found` / `rejected` / `server_error` / `unreachable` / `not_baselined`, with
  the validator's own rejection text kept. Persisted to `result["api_coverage"]`,
  surfaced as a `coverage_warnings` entry and an **API endpoints reached** table in
  `ScanDetail.tsx`.
- `tests/test_api_request_fidelity.py` — 18 tests.

**Differs from the plan:**

- **JSON-pointer names forced a transport change the plan did not anticipate.**
  `mutate()` built the body as `{**siblings, name: value}` — flat. Feeding it
  pointers would have produced `{"/actor/email": "payload"}`, a body no validating
  API accepts, which would have made *every* nested-field probe untestable. The
  nesting has to be rebuilt at send time, hence `json_body()`.
- **`pattern` is not solved.** Generating a string for an arbitrary regex is its own
  problem and a wrong guess is indistinguishable from a right one until the request
  is rejected. The coverage table reports the rejection with the validator's message
  instead, which is more useful than a silent near-miss.
- **Writes are not baselined.** Finding out whether `DELETE /orders/1` works means
  deleting it. They are recorded `not_baselined` and excluded from the untested
  count, so a write-heavy API does not read as 10 % covered.
- **Two request variants (required-only vs all-parameters) were not built.** The
  plan's item 5. Sample fidelity plus the coverage table already closes the "graded
  by the validator" hole this was aimed at; doubling every operation's probe count
  is a request-budget decision worth making against real numbers, once the coverage
  table shows where rejections actually happen.
- **`api-unexpected-content-type`, deferred here from P2, is still not built.** The
  baseline now captures the response `content_type`, so it is a small follow-up —
  but it needs the *declared* response types from the spec, which the importer still
  does not read.

---

## P4 — Dynamic tokens, API-key locations, Basic, OAuth refresh  ·  ✅ SHIPPED (2026-09-23)

**Why:** enterprise APIs mint short-lived tokens from a custom auth endpoint that
is not OAuth. Without this the scanner can start authenticated and finish
logged-out; the session keeper will *say* so, but the scan is still wasted.

1. **`DynamicTokenConfig`** in `scanner/http_engine/dynamic_token.py`:
   `request: {url, method, headers, body, content_type}`,
   `extract: {kind: json_path|xpath|header|body, expr}` (dot-path for JSON —
   `data.access_token`; XPath via `lxml`; header name),
   `apply: {location: header|query|cookie, name, prefix}` (prefix e.g.
   `"Bearer "`), `refresh_every_s` (60–86 400, default 3 300).
   `DynamicTokenAuthenticator` implements the same surface as
   `OAuth2Authenticator` — `authenticate`, `reauthenticate`, `needs_refresh` — so
   `SessionKeeper` needs no change; the worker loop calls `needs_refresh` on the
   timer and the keeper handles the reactive 401 path.
   The token endpoint is authorized to its own path via the existing
   `_authorize_token_endpoint` pattern. Config stored under credential kind
   `dynamic_token` (encrypted); the token value never appears in audit detail.
2. **Token locations**: engine gains `set_default_query_param` and
   `set_default_cookie` beside `set_default_header`, so `apiKey in query|cookie`
   (OpenAPI) and Burp's "Add to: Query / Cookie" both work. Fixed tokens get the
   same three locations.
3. **Basic** as a first-class mode (`basic_auth_header` exists; today an operator
   would hand-type the header).
4. **UI**: Bearer and API-key tabs gain *Fixed | Dynamic*; the Dynamic form is
   Burp's (service URL, method, headers, body, re-fetch every, token location).
   OAuth tab (P1.6) gains the refresh interval. CLI: `--dynamic-token-json FILE`
   (one flag; the shape is too wide for individual flags); CI client passes it
   through a saved target, as it does for everything else.

**Acceptance** ◐ *met by unit tests except where noted below; see [§5](#verified-and-not-verified)*

Criterion: a respx auth service returning `{"data":{"token":"T1"}}` then
`T2` after the interval; scan requests carry `Authorization: Bearer T1` then `T2`;
a 401 mid-scan triggers one re-fetch and a retry; XPath and header extraction
tested; the token string is absent from every audit event and log line.

`tests/test_dynamic_token.py` covers all of this **except the last clause**: credential redaction is tested in `tests/test_api_credentials.py`, but nothing asserts that a *dynamic* token never reaches an audit event or log line.

**Delivered.**

- `scanner/http_engine/dynamic_token.py` — `DynamicTokenConfig` +
  `DynamicTokenAuthenticator`. Request (URL/method/headers/body), extraction (JSON
  dot path, XPath, response header, whole body), application (header / query /
  cookie with an optional prefix), and the re-fetch interval. Same three methods as
  `OAuth2Authenticator`, so `SessionKeeper` needed no change.
- **`SessionKeeper` now refreshes proactively.** `needs_refresh()` existed on the
  OAuth authenticator and *nothing called it* — the keeper only reacted to a 401.
  A configured interval would have been dead config. `_refresh_if_due()` runs before
  each send; scheduled refreshes are not charged against `max_reauths` (that budget
  is for a failing session, and a long scan legitimately renews many times), and a
  scheduled failure is terminal.
- `GuardedHttpEngine.set_default_query_param` / `set_default_cookie`, plus
  `auth_query` / `auth_cookies` on a scan for *fixed* credentials in those places.
- HTTP Basic as a first-class mode (`_basic_auth_headers`), so nobody base64s a
  credential by hand into a "custom header" box.
- UI: `ui/src/views/DynamicTokenFields.tsx`, a Fixed | Dynamic toggle on the API
  token tab, a "Send it in" selector for fixed tokens, and an **HTTP Basic** tab.
- CLI `--dynamic-token FILE`; credential kind `dynamic_token` stored encrypted; the
  token service authorized to its own path exactly like an OAuth token endpoint.
- `tests/test_dynamic_token.py` — 23 tests.

**Differs from the plan:**

- **`client.params` could not be used for a query-carried token.** httpx *replaces*
  the outgoing URL's query when client params are set: a probe sent to
  `/search?q=<payload>` would have gone out as `/search?api_key=…` with the payload
  silently discarded, so every query-injection probe would have tested nothing while
  appearing to run. `_merge_default_query` merges per request instead, and a
  parameter already on the URL wins so the credential parameter stays testable.
- **XPath uses lxml, not ElementTree.** lxml was already a dependency, supports real
  XPath rather than a subset (so an expression copied from the API's own docs works),
  and is hardened here — `resolve_entities=False, no_network=True` — because the
  token service's response comes off the network and must not turn our own credential
  fetch into an XXE against the scanner. There is a test for that.
- **A cookie-carried token is scoped to the target host.** A domainless credential
  cookie is attached to every host the engine talks to.
- **`pattern`-style validation of the token body is not attempted**; the config
  validates structure (kind/location/interval/expression present) and the failure
  messages name what was wrong and where we looked.

---

## P5 — Definition from URL, "scan this spec", drift  ·  ✅ SHIPPED (2026-09-24)

1. **`ApiDefinitionIn.source_url`** (exclusive with `content`) + optional fetch
   headers (encrypted). The *worker* fetches at scan start through the guarded
   engine (host authorized to that path, 10 MB cap, JSON/YAML only), then follows
   the existing parse path; failure → `definition_error`, scan fails loud (as
   today). Stores `fetched_at`, `etag`/`last_modified`, and a content hash on
   `scan_api_definitions`. UI: *Upload file | From URL* toggle on the card.
2. **"Scan this spec"** on the `api-docs-exposure` finding: the finding already
   carries the URL; one button creates a scan (or target) with `source_url`. This
   keeps the no-auto-feed rule — the operator clicks.
3. **Drift** (API9): when a target's fetched definition hash changes between runs,
   record `{added, removed}` operations on the scan and feed the existing
   attack-surface diff in `ScanDetail`. Separately, endpoints observed during the
   scan (from responses' `Link`s, HATEOAS, or a crawl if web+api) that are not in
   the spec → informational "undocumented endpoint" finding; spec endpoints whose
   baseline is 404 → "documented but not deployed".

**Acceptance** ◐ *met by unit tests except where noted below; see [§5](#verified-and-not-verified)*

Criterion: a scheduled target with `source_url` picks up a changed spec on
the next run and shows `+2 / −1` operations; the finding button round-trips.

The drift computation is tested (`test_drift_names_the_routes_an_old_clean_result_cannot_cover`). **Not tested**: the scheduled end-to-end pickup across two runs, and the UI round-trip.

**Delivered.**

- `ApiDefinitionIn.source_url`, exclusive with `content` via a model validator — the
  ambiguity of accepting both is what surfaces months later as "the scan tested the
  old spec". The URL's host is scope-checked at creation (`_definition_from`), the
  same rule as an OAuth token endpoint.
- `scanner/importers/fetch.py` — fetched through the guarded engine at **scan time**,
  not creation, which is the entire point for a schedule. Bounded to 10 MB, HTML
  documents refused outright, and every failure names what to do.
- `ScanRecord.definition_source_url` / `definition_digest`;
  `AppState._fetch_definition_for` runs in `run_scan` and records
  `{source_url, fetched_at, digest}` on the summary, plus a `scan.definition_fetched`
  audit event.
- `AppState.api_contract_drift` diffs this run's operations against the previous
  scan's **coverage table** — which already holds one row per declared operation, so
  no new storage — and reports `{added, removed, previous_digest, current_digest}`
  in `result["api_drift"]`, as a coverage warning, and as `ApiDriftNote` in the UI.
- UI: an *Upload a file | From a URL* toggle on the definition card, and a **"Scan
  the API this document describes"** button on an `api-docs-exposure` finding.
- `tests/test_api_definition_url.py` — 10 tests.

**Differs from the plan:**

- **The preview endpoint does not fetch.** A URL given in the browser has not been
  through the scan's scope gate yet, and having the *server* fetch an arbitrary URL
  on a preview request is an SSRF primitive handed out for a convenience. The
  preview refuses with a message pointing at the coverage table instead.
- **Drift reuses the coverage table rather than storing an operation list.** Keys
  were already there; a 2 000-operation spec would otherwise add ~80 KB of duplicated
  strings per scan row.
- **No "undocumented endpoint" or "documented but not deployed" findings.** Both are
  already in the coverage table (`not_found`, and the crawl's own surface diff);
  emitting findings as well would double-report the same fact in two places that can
  disagree.
- **A drift report needs an API baseline.** If the previous scan of the host was a
  web crawl there is no contract to diff, and calling every endpoint "new" on the
  first API scan is the kind of noise that teaches people to ignore the warning.

---

## P6 — Spec-driven authorization & resource depth  ·  ✅ SHIPPED (2026-09-24)

This is where we get ahead of Burp rather than level with it; each item reuses a
check that exists and gives it the spec's knowledge.

1. **BOLA from path params** (`idor.py`): every spec *path* parameter is an object
   reference (they nearly always are), not only names in `_ID_NAMES`; use the
   schema (`integer` → neighbour ids, `uuid` → a random v4) to pick the plausible
   and implausible control ids the check already needs.
2. **`readOnly` write probe** (`bopla`/`mass_assignment`, API3): properties marked
   `readOnly: true` in the operation's response/request schema (`id`,
   `createdAt`, `balance`, `owner_id` …) are sent in a write with a sentinel;
   echoed or persisted = finding. Nobody in the survey does this and it is
   deterministic.
3. **BFLA from the spec** (`authorization.py`, API5): operations tagged/paths
   named admin, or requiring an OAuth scope the configured token lacks, become
   the privileged set instead of the `/admin` path heuristic alone; with the second
   identity (P1.7) the existing vertical-escalation logic runs over them.
4. **Pagination / size limits** (API4, non-destructive): params named
   `limit|per_page|page_size|count|top` or with a spec `maximum` → send
   `maximum+1` and `1_000_000`; accepted (2xx) with a response markedly larger
   than the baseline = "unbounded pagination". Large-array bodies likewise.
   Burst testing stays under the destructive flag.
5. **SSRF targeting** (API7): inputs whose schema `format: uri` or whose name
   matches `url|uri|callback|webhook|redirect|image` get the `ssrf` payload set
   (with OAST) first, regardless of location.
6. **Version siblings** (API9): from the spec's base path (`/api/v2`) probe
   `/v1`, `/v3`, `/beta`, `/internal`, `/staging` with the baseline request of two
   GET operations; live siblings → "older/other API version reachable".

**Acceptance** ⬜ *not executed — the fixture it names is not in this repo; see [§5](#verified-and-not-verified)*

Criterion: crAPI's known BOLA (`/identity/api/v2/vehicle/{id}/location`),
BFLA (`/workshop/api/shop/orders/{id}` admin), and mass-assignment
(`/workshop/api/shop/products` credit) are found with the two demo accounts
configured; VAmPI's BOLA/BOPLA/rate-limit cases likewise; no new finding on the
clean baseline app.

**Delivered (all six items).**

- **BOLA on path parameters.** `_looks_like_object_ref` in `idor.py` previously
  accepted only QUERY and BODY, so `GET /orders/{id}` — the shape every OWASP API1
  example takes — was *never tested*. Spec-derived PATH inputs are now accepted
  (only spec-derived: the importer templated them, so the segment is known to be a
  parameter rather than a guess about a crawled URL). JSON-pointer body identifiers
  too, matched on the leaf name.
- **Identifier names by suffix**, not a fixed list: `*_id` / `*-id` / `*Id` catches
  `customer_id` and `workspaceId`, while `uuid`, `valid`, `android` and `paid` are
  correctly excluded on the word boundary.
- **The control identifier keeps the real one's shape.** `_alt_value` used to append
  a suffix to a UUID, which a validating API rejects with 422 — the control then
  "differs" for a reason unrelated to authorization and the check reports a finding
  it never established. UUIDs now get a different valid UUID.
- **`readOnly` write probe** (`detection/checks/api_read_only.py`, CWE-915/API3) —
  the spec-informed sibling of mass assignment. Nothing is guessed: every field
  probed is one the document declared off-limits. The importer collects them
  (`read_only_fields`) and deliberately *excludes* them from ordinary bodies, since
  they are invalid in a request by definition. Destructive-gated; evidence is
  reflection of a unique sentinel.
- **BFLA from the document's own tags.** `Operation.tags`; an operation tagged
  `admin`/`internal`/`back-office` joins the privileged set even when its path is
  unremarkable — `/v2/tenants/{id}/billing` says nothing to a path regex.
- **Version siblings** (`detection/checks/api_versions.py`, CWE-1059/API9). Derived
  from the path given, so a v3 API is asked about v1 and v2 rather than a fixed
  list. Guarded by a control request, so an SPA catch-all is not reported as running
  four versions at once.
- SSRF targeting (item 5) needed no work: `ssrf.py` already accepts PATH and
  JSON_POINTER, and P3 gave it the spec-derived inputs.
- `tests/test_api_bola_path.py` (8), `tests/test_api_read_only.py` (9),
  `tests/test_api_inventory.py` (8).

- **Pagination / unbounded resource consumption** (`detection/checks/api_pagination.py`,
  CWE-770/API4). Held back from the first pass because the obvious design does not
  work, and the first implementation proved it: comparing `limit=1` with `limit=10000`
  reports a hundredfold jump for an endpoint *correctly clamped* at 100 rows, and for
  one whose table holds forty. Two tests written against the intended behaviour caught
  both false positives before the check went anywhere near a real target.

  The working discriminator is whether the response is still growing *after* any
  plausible ceiling: both probes are large (`limit=5000` and `limit=10000`), and only
  a roughly proportional increase between them is reported. A clamped endpoint and a
  small collection both stop growing, so neither can produce a finding. Two GETs per
  candidate, capped at 12 candidates, and the upper bound is 10 000 rather than a
  million so the probe demonstrates the missing ceiling without being the outage.
  Registered for web scans too: unlike `api-server-error` it requires a specific
  two-way behavioural proof, so it cannot add noise to an existing scan.
  `tests/test_api_pagination.py` (9).

---

## P7 — GraphQL as a definition  ·  ✅ SHIPPED (2026-09-24)

Today `graphql.py` probes posture (introspection, suggestions, batching) and
injects into a fixed list of common fields. A schema turns that into real
coverage.

1. **Importer `graphql`**: accepts an SDL file, an introspection-JSON export, or
   (via P5's `source_url` with `format: graphql`) an endpoint to introspect at scan
   start. Emits one operation per query/mutation: request = POST JSON
   `{query, variables}`; each argument becomes a `JSON_POINTER` input under
   `/variables/<name>`; selection sets generated to a bounded depth with scalar
   leaves. Mutations are write ops → unticked by default (P1.3).
2. **Checks**: depth/complexity — one query at depth 12 vs the same at depth 3;
   accepted with a proportional time/size increase and no error = "no query
   depth or complexity limit" (single request, non-destructive); alias
   amplification (20 aliases of one field) → rate-limit bypass, under the
   destructive flag; field-level auth reuses `idor` over object-id arguments with
   the second identity; `api-auth-not-enforced` (P2.4) covers unauth'd mutations.
3. Introspection disabled → the UI says so and asks for an SDL upload (the Bright
   checklist's "works with introspection off" box).

**Acceptance** ⬜ *not executed — the fixture it names is not in this repo; see [§5](#verified-and-not-verified)*

Criterion: DVGA (Damn Vulnerable GraphQL Application) as a benchmark fixture:
schema import yields its queries/mutations; depth, alias and introspection
findings fire; SQLi on its `pastes` filter is found through the schema-derived
input rather than the guessed field list.

**Delivered** (commit `d0274db`, which shipped the code without updating this file).

- `scanner/importers/graphql.py` accepts an introspection result or SDL, parsed
  without a new dependency. One operation per query and mutation.
- `Operation.mutates` was added for this format: a query and a mutation are both
  POSTs, so the HTTP method cannot say which one writes. Everything that keyed
  "writes" off the verb — the default selection, the coverage pass — needed a
  source of truth the transport does not carry.
- **The hard part was types, and it is the same lesson as P3's baseline pass.**
  GraphQL validates a document before executing it, so a mistyped variable is
  refused by the validator and the endpoint answers 200 while nothing ran. Three
  bugs in sequence proved it: `$id: String` where the schema said `ID!`,
  `"limit": "1"` for an `Int`, `"tags": "test"` for a `[String!]`. Variables are
  now declared with the schema's own type, and non-text arguments are inlined as
  correctly-typed literals with their text leaves lifted out as variables
  (`input: {email: $input_email, age: 1}`). Verified against a strict fake server:
  471 requests, 0 type rejections.
- `detection/checks/graphql_depth.py` (CWE-770) nests a cycle *the schema itself
  declares* at two depths, rather than guessing at field names.
- Coverage had to learn two things or a fully-tested API reported 0/3 reachable:
  a GraphQL query is a POST *and* a read (`Operation.sample_body` +
  `_is_readable` honouring `mutates`), and a GraphQL error comes back **200**.

**Differs from the plan:**

- **Alias amplification not built.** Batching is already reported by the existing
  posture check, and 20 aliases of one field is the same finding by a longer route.
- **Field-level auth via the second identity not built.** `idor` now reaches
  JSON-pointer body ids (P6), which covers object-id arguments under
  `/variables/`; per-*field* authorization is a different shape and is still open.
- **Live introspection from a bare endpoint URL not built.** P5's `source_url`
  fetches a document; introspecting a running endpoint at scan start is a
  different code path.
- **DVGA was not wired up as a benchmark fixture**, so the acceptance criterion
  above is unverified against it. The type-correctness work was verified against a
  purpose-built strict server instead, which is a narrower claim: it proves the
  documents we emit are accepted, not that the findings fire on a known-vulnerable
  target. This is the largest remaining gap in the API work.

---

## P8 — CI policy polish  ·  ✅ SHIPPED (2026-09-24)

1. `novascan-ci.py`: `--api-definition-url`, `--endpoint-filter 'GET /users/*'`
   (repeatable), `--site-type api`.
2. **Policy file** (ZAP-style): `novascan-policy.yml` with per-check
   `fail|warn|ignore` and per-endpoint ignores; exit codes documented
   (0 clean · 1 fail-level findings · 2 warn-only · 3 scan error). Builds on the
   existing `--fail-on[-new]`.
3. SARIF already exists; add the coverage table to the JSON report so a pipeline
   can fail on "< 80 % of endpoints reached a 2xx baseline".

**Delivered.**

- `novascan-ci.py` gains `--api-definition-url`, `--site-type`, `--endpoint-filter`
  (repeatable, `'GET /users/{id}'`), `--policy PATH` and `--policy-example`.
- A policy sets `fail` / `warn` / `ignore` per check, a `default` for checks it does
  not name, `ignore_paths` globs, and `min_api_coverage`. Applied *after* `--fail-on`
  so the two compose: the severity gate is a floor a policy can add to, never
  something a policy silently removes.
- `min_api_coverage` is the gate that makes the others mean something — a scan that
  reached 3 of 10 endpoints reports nothing about the other 7, and "nothing" is what
  a green build looks like. It is inert on a web scan, so one policy can be shared
  across repositories.
- Item 3 needed no work: `result["api_coverage"]` already reaches the JSON report
  through `stats`, and the client reads it from the scan record directly.
- `tests/test_ci_policy.py` (18) + 3 end-to-end tests in `tests/test_ci_client.py`.
- Policy documented in the GitHub action (new `policy`, `api-definition-url`,
  `site-type` inputs) and in the GitLab, Jenkins and Azure templates.

**Differs from the plan:**

- **JSON, not YAML.** The plan said `novascan-policy.yml`. The client is
  standard-library-only so a build agent needs nothing installed, and there is no
  YAML parser in the standard library. A policy is written once and committed, so
  the small cost lands in the right place. `--policy-example` prints a commented
  starting point, and every validation error names the file and the field.
- **Exit codes are unchanged.** The plan proposed ZAP's `2 = warn-only`. This client
  already ships `2 = usage error` and pipelines branch on it; renumbering would break
  them silently, for no gain a pipeline cannot get from the JSON report. A policy
  decides *what* fails, not what the codes mean.
- **The stdlib guardrail now checks the standard library**, not a hand-listed set of
  module names. `fnmatch` was needed for path globs; rather than append it to a list
  that drifts into a puzzle, `test_client_is_standard_library_only` compares against
  `sys.stdlib_module_names` and names any third-party import in its failure message.
  A needed stdlib import now passes without anyone editing the test; `requests` or
  `yaml` still never can.

---

## P9 — SOAP/WSDL, RAML, WADL  ·  ✅ SHIPPED (2026-09-24)

WSDL 1.1 → operations → envelope templates with XML-body inputs (P3.3 makes the
checks apply); enum first value, numeric random, arrays at minimum (Burp's SOAP
rules). RAML 1.0 and WADL are thin mappings onto the OpenAPI importer's
intermediate shape. **gRPC** (Invicti does it from `.proto`) is out of scope: it
needs HTTP/2 framing the engine does not speak. Do this phase when a prospect
says "SOAP", not before.

**Delivered.** Built on request rather than on demand from a prospect — the note
above still stands as the reason it was scheduled last.

- **XML request bodies, which P3 had declined** ("JSON and form bodies are; XML and
  streaming bodies are not"). `InputLocation.XML_ELEMENT` plus
  `InjectableInput.body_template`: the importer that understood the schema builds the
  document once and a probe substitutes into it. A body cannot be reassembled from a
  field name and a sibling map the way a JSON one can — namespaces, envelope and
  element order all matter. Values are XML-escaped, because an unescaped `<` makes
  the document malformed and the probe would be testing the parser.
- `scanner/importers/wsdl.py` — WSDL 1.1, SOAP 1.1 and 1.2, document/literal and
  rpc/literal. Every operation gets a complete envelope; every leaf of the request
  message becomes an input. `SOAPAction` is sent, because SOAP 1.1 routes on it
  rather than on the URL and without it every probe lands on no operation.
- `scanner/importers/wadl.py` and `scanner/importers/raml.py`. Both nest resources,
  so a path is assembled from the document's shape and a parent's template parameters
  are inherited — reading only the leaf leaves `{id}` unfilled and every request
  unsendable. RAML's `{version}` is substituted from the document.
- All three: **the operator's URL wins over the document's own.** Each format carries
  the address of wherever it was generated, routinely an internal hostname that is
  not the host the scan was authorized for. A test asserts no operation URL escapes
  the target.
- All XML parsing is hardened (`resolve_entities=False, no_network=True`): these
  documents come from a customer or over the network, and resolving entities while
  reading one is how a scanner gets XXE'd by its own input. There is a test.
- `tests/test_legacy_api_formats.py` (16), one of which pins a bug the *existing*
  detection tests caught: a document with no service address appended an empty
  endpoint, and since the dispatcher rejects a definition on
  `not result.inputs and not result.endpoints`, a list holding one empty string is
  truthy — a document with nothing in it imported as a valid scan target.

**Differs from the plan:**

- **Every SOAP operation is treated as a write.** SOAP carries no verb, so whether an
  operation changes state is not knowable from the transport. Guessing from the name
  (`Get*` reads, `Create*` writes) would be wrong often enough to either tick real
  writes by default or hide readable operations. Marked `mutates=True`, so nothing is
  sent until the operator selects it — the same rule as a REST `POST`.
- **`<xsd:import>` from another URL is reported, not fetched.** Following it would
  mean the importer making network requests, which is the one thing importers do not
  do; a service whose types live elsewhere imports with fewer fields and says so.
- **RAML traits, resource types and `!include` are not expanded.** They compose
  descriptions rather than adding parameters a client can send, and `!include` points
  at a file the parser has no business reading. Reported when present.
- **gRPC remains out of scope** for the reason already given: the engine does not
  speak HTTP/2 framing.

---

## 4. Cross-cutting

- **Safety**: write ops unticked by default; burst/alias/bruteforce under the
  destructive flag; every fetch (spec URL, token URL) scope-authorized; secrets
  never in audit detail; the `api` profile is the only thing that *removes*
  checks, never a hidden default.
- **Guardrail tests** — done, with one substitution:
  - one `api-auth-not-enforced` probe per `security`-declared operation →
    `tests/test_api_auth_not_enforced.py`. Written against a purpose-built spec
    rather than "the vulnapp spec", because vulnapp has no API surface to declare
    one (see §5).
  - `endpoint_filter` with no writes sends zero non-GET requests →
    `tests/test_api_scan_endpoints.py::test_selecting_reads_sends_no_write_request`.
    It asserts the inputs are **gone**, not hidden: the guarantee is enforced in the
    engine, so a UI bug cannot turn it off.
  - the CI client stays standard-library-only → `tests/test_ci_client.py`, now
    checking `sys.stdlib_module_names` rather than a hand-maintained allowlist,
    which was the third thing to break it.
- **Docs** — `HOW_TO_RUN_A_SCAN.md` has "Scanning an API instead of a website",
  "Scanning a GraphQL API" and "What an API scan does differently". `docs/SIZING.md`
  covers API-definition scans in its worked example and its "Keeping scans fast"
  list, but **does not state the `endpoints × variants × payloads` bound**. That one
  line is still outstanding; it is the only unfinished item in this section.
- **Memory of decisions** — done per phase; see the `api-scan-plan-and-p1` project
  memory, which carries the deliberately-not-built list and the traps (httpx
  `client.params`, dead `needs_refresh`, JSON-pointer bodies, the empty-endpoint
  guard) that cost the most time to find.

---

## 5. Where this ended up

**All nine phases shipped, 2026-09-23 → 2026-09-24**, on branch
`design-review-remediation`. Suite: **2120 collected, 2119 passing, 1 skipped**
(`test_postgres.py`, which needs `DAST_TEST_POSTGRES_URL`). The last full run
measured 2118 passing across 2119 collected; one regression test was added after it
and verified separately, so re-run before quoting these numbers anywhere external.

Formats in: OpenAPI 3.x / Swagger 2, Postman v2.1, HAR, GraphQL (SDL or
introspection JSON), SOAP WSDL 1.1, RAML 1.0, WADL. Out: gRPC.

### The one theme worth carrying to the next thing

**A request the target rejects on validation makes every later payload
meaningless, and the scan still reports clean.** It appeared in three unrelated
places and cost the most time each time:

- REST: a sample body the API 400s means every injection afterwards is graded by
  the validator, not the handler. P3's baseline pass exists for this, and the
  coverage table reports the validator's own message instead of guessing.
- GraphQL: the document is validated before it executes, so a mistyped variable is
  refused and the endpoint answers **200** while nothing ran. Three sequential
  typing bugs proved it.
- SOAP: without `SOAPAction`, SOAP 1.1 routes the probe to no operation at all.

The defence is the same in all three: **per-endpoint coverage is the honest
denominator for "no findings"**, so a clean scan of an endpoint we never validly
reached cannot pass as a clean endpoint.

### Verified, and not verified

This distinction is the most important line in this document.

**Verified**: that the requests we generate are accepted and the checks fire on
purpose-built fixtures — 2118 tests, including a strict GraphQL server (471
requests, 0 type rejections) and an XXE attempt against our own WSDL parser.

**Not verified**: that these checks find real vulnerabilities on known-vulnerable
targets. Of the seven phases that state an `Acceptance:` criterion:

- **Five were never executed** — P1, P2, P3, P6 and P7 — because each names a
  fixture that does not exist in this repo: Gin & Juice (P1), a vulnapp `/api`
  blueprint (P2 — vulnapp has exactly one `/api/` route, a JWT one, and no API
  surface to declare `security` on), VAmPI and crAPI (P3, P6), DVGA (P7).
- **Two are substantially met by unit tests** — P4 and P5 — each with one named
  clause outstanding: no test asserts a dynamic token stays out of audit events and
  logs, and nothing exercises the scheduled spec pickup end to end or the UI
  round-trip.
- P8 and P9 state no separate acceptance criterion; their tests are the criterion.

`benchmark/` has no API or spec-driven coverage at all; it is web-only.

So the accurate claim today is *"the scanner sends correct requests to an API and
its checks are unit-proven"*, not *"the scanner finds API vulnerabilities"*. The
second is what a buyer is asking. **Closing that is the highest-value remaining
work, ahead of any new format or check** — a new check with no benchmark adds
surface without adding evidence.

### Remaining, ranked

1. **Benchmark fixtures for API scanning** — VAmPI or crAPI wired into
   `benchmark/`, then DVGA for GraphQL. Turns the nine `Acceptance:` blocks from
   intent into results, and would catch a whole class of regression that unit tests
   structurally cannot.
2. **Two request variants** (required-only, then required+optional) — plan item P3.5,
   never built. Burp generates both because an endpoint often validates differently.
3. **Field-level GraphQL authorization** with the second identity. `idor` now covers
   object-id arguments under `/variables/`; per-*field* auth is a different shape.
4. **`api-unexpected-content-type`** (ZAP has it) — blocked on the importer reading
   *declared response* types, which it still does not.
5. **Live introspection from a bare endpoint URL** — P5 fetches a document; probing a
   running endpoint at scan start is a different path.
6. **Huge-body resource consumption** (API4) and **OAuth scope-driven BFLA** (API5).
7. The `docs/SIZING.md` line from §4.

### Deliberately not built, with the reason

Each of these is a decision, not a backlog item. Re-open one only with a reason
that beats the one given.

| Not built | Why |
|---|---|
| gRPC | Needs HTTP/2 framing the engine does not speak. Not a parser problem. |
| Postman scripts | Executing a collection's JS is arbitrary code execution inside the scanner. |
| Postman/definition credential extraction | Burp does it. Copying a live token into the scan record, DB and every report is a worse default than asking once. |
| API10 unsafe consumption | Not black-box testable in general. |
| `pattern`-satisfying string generation | A wrong guess is indistinguishable from a right one until the target rejects it; the coverage table reports the validator's message instead. |
| Baselining write operations | Confirming a `DELETE` means performing it. |
| Alias amplification (GraphQL) | Batching is already reported; 20 aliases of one field is the same finding by a longer route. |
| Fetching `<xsd:import>` / RAML `!include` | Importers do not make network requests. Reported instead, so a service whose types live elsewhere does not read as an API with nothing to test. |
| Every SOAP op as a write | Not a gap — a decision. SOAP carries no verb, and guessing from the name would either send real writes by default or hide readable operations. |
| HEAD/OPTIONS import | Widened in P1, then reverted. Adds fuzzed surface, not visibility. |

See also `CHECKLIST_SCORECARD.md` for how this maps onto the evaluation checklist,
and `DEPTH_ROADMAP.md` / `PARITY_ROADMAP.md` for the non-API work.
