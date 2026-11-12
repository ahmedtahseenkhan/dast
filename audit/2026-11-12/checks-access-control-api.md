# NovaScan audit — access-control & API checks (detection/checks/)

Read-only audit. Scope: authorization.py, idor.py, bopla.py, mass_assignment.py,
api_auth.py, api_read_only.py, api_pagination.py, api_versions.py, api_docs.py,
api_server_error.py, graphql.py, graphql_depth.py, business_logic.py, llm_app.py,
csrf.py (+ base.py, _diff.py, orchestrator.py). Defect classes C1 attribution /
C2 provenance / C3 severity-record / C4 classification.

Key shared facts established by reading:
- `finding_for_input` (base.py:125-126): `verified` defaults to `True` whenever a
  proving `transaction` is attached. Direct `Finding(...)` calls set `verified`
  by hand.
- Probers do **not** follow redirects (httpx `follow_redirects=False` default;
  engine.py:184). So a 30x → login is status 30x, not 200, in these checks.
- `detection/engine.CvssMetrics` constants (score/vector):
  BROKEN_ACCESS_CONTROL 8.1 (C:H/I:H), REMOTE_FILE_READ 7.5, AUTH_BYPASS 9.8,
  MISSING_THROTTLING 5.3, INFO_DISCLOSURE 5.3, INJECTION_DATA_ACCESS 9.1,
  SINGLE_USE_BYPASS 4.3, PROMPT_INJECTION 5.3, REFLECTED_XSS 6.1, CSRF 4.7.
- Orchestrator `_scored` (orchestrator.py:392-395) stamps the class `cvss` onto any
  finding that carries none, so sub-id findings inherit the class metric.
- `detection/verify.reverify` only replays HIGH/CRITICAL findings whose evidence
  carries a replayable marker (`verification_proof`, `surfaced_token`,
  `error_signature`/`error_marker`, `injected_header`, or check_id `path-traversal`).
  None of the access-control/API finding ids below carry those keys in a form
  `proof_for` recognises, so their `verified=True` is **never** re-tested — it is the
  value the check set, presented as measured.
- `scanner/crawler/page_signals.py` HAS `looks_like_spa()` and `detect_challenge()`,
  but NO in-scope detection check calls them. The only use is a whole-scan
  `record.waf_challenge` gate (api/state.py:3107/3238) keyed on where the *crawl*
  landed, not on the individual probe responses these checks judge.

---

### authorization-bypass — authorization.py:122-148
- kind: flow · severity: HIGH (static) · cvss: BROKEN_ACCESS_CONTROL (8.1) · CWE-284 · A01:2021 Broken Access Control
- positive condition: base `GET url` returns 401/403 (112-113); then for each of 6 `_bypass_variants`, `_variant_grants` returns a tx with `status_code==200 and len(text)>=64` (157), and a second identical send reproduces it (119). No control, no body comparison to the forbidden resource.
- signal: status-code + body-length (no diff, no marker)
- proof attached: transaction = the reproducing variant response (146). evidence = technique/denied_status/bypass_status/prose note. `verified=True` hard-set (147). confidence = 0.8 constant.
- C1: **SPA / catch-all shell.** Base `/admin` (an API route) → 403; the trailing-slash / uppercased / semicolon / encoded-slash variant hits a different route that serves a Next.js 200 HTML shell (>64 bytes) → positive. Also any 200 "you don't have access" HTML page >64 bytes counts as "substantive content … the authorization rule is bypassable." Existing guards: reproduction only (119) — does not discriminate app content from shell/soft-page; no `looks_like_spa`/challenge check.
- C2: title "'…' reached a forbidden endpoint" + note "returned substantive content — the authorization rule is bypassable" + `verified=True` assert more than a bare 200+64-bytes establishes.
- C4: vulnerability (fine as a class).
- other defects: the `dot-segment` variant `path + "/."` is dead — httpx normalises `/admin/.` → `/admin`, so it re-requests the denied path and can never bypass (verified in-process). Burns a request pair per endpoint.
- VERDICT: FP-PRONE / OVER-CLAIMS — 200-with-64-bytes behind a SPA/edge is read as a proven bypass at HIGH/8.1, verified.

### vertical-privilege-escalation — authorization.py:227-259
- kind: flow · severity: HIGH · cvss: BROKEN_ACCESS_CONTROL (8.1) · CWE-269 · A01:2021 Broken Access Control
- positive condition: primary (high-priv) `GET url` == 200 and `len>=64` (216-218); secondary (low-priv) `GET url` == 200 (221-222); `_ratio(a[:20000], b[:20000]) >= 0.9` (224). Endpoint set = spec operations tagged privileged (183-185) ∪ crawled paths matching `_PRIVILEGED_PATH` (201-203).
- signal: body-diff (SequenceMatcher) + status-code
- proof attached: transaction = secondary's response (254). evidence = note + `privileged_path_heuristic` + `verification` prose. `verified=False` (258, honest). confidence = 0.7 constant.
- C1: **SPA shell to both identities.** A Next.js page route (`/dashboard`, `/settings`, `/config` all match `_PRIVILEGED_PATH`, 47-51) returns the same 200 HTML shell to any logged-in identity (auth is client-side) → a≈b → positive. There is **no control request** (unlike IDOR) to rule out "both just got the public/shell page." Existing guards: none for shell/soft-page; `_PRIVILEGED_PATH` matches many ordinary authenticated routes.
- C2: hedged honestly — `verified=False`, note tells the reader to confirm the route is actually restricted.
- C4: a note-worthy inference is emitted as a HIGH finding carrying CWE-269 + CVSS 8.1 (via `_scored`). The weight (HIGH/8.1) exceeds what "two identities saw the same page" supports.
- other defects: none.
- VERDICT: FP-PRONE — honestly unverified, but the SPA-shell false positive is real and the HIGH/8.1 weight overstates it.

### idor-bola — idor.py:184-206
- kind: flow · severity: HIGH · cvss: BROKEN_ACCESS_CONTROL (8.1) · CWE-639 · A01:2021 Broken Access Control
- positive condition: A (primary) `mutate(inp,value)` == 200 and `len>=64` (159-162); B (secondary) same value == 200 (165-166); `ratio(a_norm,b_norm) >= 0.95` (171); control B with `_alt_value` (shape-matched) must come back **different**: `ratio(b_norm,ctrl_norm) < 0.90` (181-182).
- signal: body-diff (normalised SequenceMatcher) with a negative control
- proof attached: NO transaction attached (Finding has no `transaction=`); evidence = object_id, similarity_A_vs_B, similarity_B_vs_control, control_id, note. `verified=True` hard-set (205) with no proving tx.
- C1: the negative control is the real guard and it works — an SPA shell / soft-404 / generic envelope returned for every id makes B≈control → suppressed (182). Requires true 200 for A and B; `_MIN_BODY=64` drops short error/redirect bodies. Residual: an endpoint that returns A's object to B but a *per-request-varying* shell to the control could slip, but that is narrow.
- C2: **`verified=True` with no `transaction`** — breaches the Finding contract ("verified means a proving transaction whose response shows the signal", engine.py:74-88). The proof here is two similarity ratios in `evidence`, not a captured transaction; a reviewer gets no request/response to replay and reverify skips it (no marker). Over-states provenance.
- C4: vulnerability (correct).
- other defects: none; the control design is the soundest access-control gate in scope.
- VERDICT: SOUND detection, but C2 — claims `verified=True` while attaching no transaction.

### excessive-data-exposure — bopla.py:72-94
- kind: passive · severity: MEDIUM · cvss: REMOTE_FILE_READ (7.5) · CWE-213 · API3:2023 BOPLA
- positive condition: content-type has `json` or body starts `{`/`[` (61); `json.loads` succeeds (63-65); parsed key set (to depth 6) intersects `_SENSITIVE_KEYS` (69-70).
- signal: body-marker (parsed JSON key names)
- proof attached: no transaction attached. evidence = sensitive_properties list + note. `verified=True` hard-set (88).
- C1: status code is never checked — a 200/4xx/5xx JSON error envelope that happens to contain a sensitive key name is parsed the same way. Low risk given the narrow key set, but a non-200 is not "an API serializing a model." No shell/challenge concern (JSON-gated).
- C2: `verified=True` with no transaction; defensible since the names are literally in the inspected body, but still no replayable proof attached.
- C4: **classification FP risk**: `refresh_token`, `session_token` (30) are legitimate top-level keys of an OAuth/token-issuing response; flagging a `/token` endpoint that *correctly* returns `refresh_token` as "exposes sensitive object properties" (MEDIUM, CWE-213, CVSS 7.5) misreads intended behaviour.
- other defects: none.
- VERDICT: FP-PRONE (narrow) — token-issuing endpoints are a predictable false positive; verified w/o tx.

### mass-assignment — mass_assignment.py:97-119
- kind: flow · severity: HIGH · cvss: BROKEN_ACCESS_CONTROL (8.1) · CWE-915 · API6:2023 Mass Assignment
- positive condition: send merged body = normal fields + `role=<marker>`,is_admin,isAdmin,admin,is_superuser,verified (79-91); `res.ok` and `marker in res.transaction.text` (92-96). **No status-code gate.**
- signal: body-marker reflection
- proof attached: transaction = the probe response (117). evidence = injected_fields, sentinel, note, verification. `verified=False` (118, honest).
- C1: a **422/400 validation error that echoes the rejected field** (`{"error":"unexpected field 'role=ma…'"}`) contains the marker → positive, though the field was *rejected*, not bound. Confirmed by reading: `_probe` checks `res.ok` and marker-in-text only, never `status_code < 300` (grep confirmed no status_code in `_probe`). A WAF/API that reflects the request body in an error also trips it.
- C2: title "server accepted an unexpected privileged field" over-claims on a rejection that merely echoes; note+`verified=False`+"Confirm the field persists" partly repair it.
- C4: vulnerability (fine as class).
- other defects: **logic bug** — missing success-status gate; should require `200<=status<300` like its sibling api_read_only (116).
- VERDICT: FP-PRONE — an error-echo of the marker is a positive; title says "accepted"; status not checked.

### api-auth-not-enforced — api_auth.py:163-200
- kind: flow · severity: HIGH · cvss: AUTH_BYPASS (9.8) · CWE-306 · API2:2023 Broken Authentication
- positive condition: op has declared `security` (122) and a safe method unless destructive (124); anonymous prober gets `200<=status<300` and `_is_substantive(text)` (142); a second anonymous send also 2xx (146-150). Authed send only sets confidence/wording (155-161).
- signal: status-code + body-substantiveness (no marker)
- proof attached: transaction = anonymous tx (198). evidence = operation, declared_auth, statuses, body bytes, `same_response_as_authenticated`, note, `verification_proof`=status string. `verified=True` (199). confidence = 0.9 if byte-identical to authed else 0.75.
- C1: **`_is_substantive` (73-85) does not detect an HTML SPA shell or a login page.** Non-JSON ≥40 bytes → `return True` (81). A documented operation whose path returns a 200 Next.js shell / "please sign in" HTML page to the anonymous caller → reproduces → HIGH/9.8 "served anonymously", even when `same_response_as_authenticated=False` (the differing-response branch still reports, 190-193). Guards present: empty-JSON/`<40`-byte stub rejected (76-84), reproduction (146) — neither excludes shells/login pages/challenge interstitials. The anonymous prober is genuinely credential-free (fresh engine), so the mechanism is right; the oracle for "substantive data" is too weak.
- C2: `verification_proof` is just the status code string; title "documented as authenticated but served anonymously" + `verified=True` assert enforcement failure that a 200-HTML-shell does not establish.
- C4: vulnerability (correct class). CVSS 9.8 is the highest stake in scope, so the weak substantiveness oracle matters most here.
- other defects: none in wiring (destructive gates writes correctly).
- VERDICT: FP-PRONE / OVER-CLAIMS — strongest *design* of the API checks, but an SPA-fronted or login-page endpoint yields a verified 9.8 finding.

### api-read-only-field-writable — api_read_only.py:119-148
- kind: flow · severity: HIGH · cvss: BROKEN_ACCESS_CONTROL (8.1) · CWE-915 · API3:2023 BOPLA
- positive condition: op declares `read_only` stringy fields, write method, destructive opt-in (77,85,104-105); send base body + readOnly fields set to a marker (108-111); `200<=status<300` and `marker in text` (116).
- signal: body-marker reflection (with a success-status gate, unlike mass_assignment)
- proof attached: transaction = tx (146). evidence = operation, read_only_fields, accepted, status, note, `verification_proof`=marker (143). `verified=True` (147). confidence 0.9.
- C1: low for shells (2xx-gated + marker). But a REST create that **echoes the request body back** (very common: POST returns the created object) reflects the marker in a 201 even if the server assigned its own value and ignored the client's read-only field — reflection ≠ the field was honoured/persisted.
- C2: note "accepted the field and returned the value … so a client can set what the contract reserves" over-claims from an echo; `verified=True` at 0.9. Contrast mass_assignment, which treats the same echo signal as `verified=False` — an **inconsistency** between the two sibling checks (this one trusts the echo; the other doesn't).
- C4: vulnerability (correct).
- other defects: none.
- VERDICT: OVER-CLAIMS — echo-of-body create endpoints produce a verified 0.9 HIGH; "writable/persisted" is inferred from reflection.

### unbounded-page-size — api_pagination.py:136-168
- kind: flow · severity: MEDIUM · cvss: MISSING_THROTTLING (5.3) · CWE-770 · API4:2023 Unrestricted Resource Consumption
- positive condition: name in `_PAGE_SIZE_NAMES`, GET query (74-78); limit=5000 → 2xx (117-118); limit=10000 → 2xx (123-124); `large_bytes>=2000` (128) and `large_bytes/small_bytes >= 1.6` (130).
- signal: body-diff (two-point byte growth)
- proof attached: transaction = second (large) response (165). evidence = byte counts, growth, note, verification. `verified=True` (167).
- C1: well-reasoned — a capped endpoint or a small collection gives growth ≈1.0 → suppressed; a static SPA shell doesn't grow → suppressed. Residual: a response whose size scales with some reflected input rather than row count, but that is contrived.
- C2: `verified=True` is defensible — it is observed behaviour at two live points.
- C4: vulnerability (correct).
- other defects: none.
- VERDICT: SOUND — the two-large-probe growth test genuinely separates "no ceiling" from "small dataset."

### api-version-sibling-reachable — api_versions.py:129-159
- kind: site · severity: MEDIUM · cvss: INFO_DISCLOSURE (5.3) · CWE-1059 · API9:2023 Improper Inventory Management
- positive condition: control = GET `{base}/dast-absent-…`; for each candidate sibling, `200<=status<300`, `len>=40` (125), and **exact** `tx.text.strip() != control_body.strip()` when control is 2xx (127).
- signal: status-code + body exact-inequality vs. one control
- proof attached: transaction = sibling tx (155). evidence = path, documented_base_path, status, bytes, note, verification. `verified=False` (158, honest). confidence = 0.6 if control 2xx else 0.8.
- C1: control guards the all-200 catch-all case — but by **exact string equality**, not similarity (contrast IDOR's ratio). A SPA shell that embeds a per-request nonce/CSRF/timestamp differs byte-for-byte between the sibling and the control, so two different renders of the *same shell* are judged "different" → reported. Any `/internal`,`/staging`,`/legacy` path that returns a 200 login/shell page distinct from the control's body is a positive. Guard: only the exact-equality control.
- C2: honestly hedged — `verified=False`, note calls it an inference and says "Confirm the path serves the API rather than a catch-all."
- C4: note-worthy inference, emitted MEDIUM with CWE/OWASP/CVSS; acceptable given verified=False and hedged note.
- other defects: exact-equality control is weaker than the project's own similarity-ratio pattern used elsewhere.
- VERDICT: FP-PRONE — per-request-varying shells defeat the exact-match control; honestly unverified.

### api-docs-exposure — api_docs.py:81-104 (one check_id, spec + UI branches)
- kind: site · severity: LOW · cvss: INFO_DISCLOSURE (5.3) · CWE-200 · A05:2021 Security Misconfiguration
- positive condition: GET each well-known path; `status==200 and sig.search(text)` where sig is `_SPEC_SIG` (`"openapi":"3.`/`"swagger":"2.`) or `_UI_SIG` (swagger-ui/redoc) (75).
- signal: body-marker (content signature, not bare 200)
- proof attached: transaction = tx (102). evidence = url, snippet, note. `verified=True` (103).
- C1: strong — a SPA shell / soft-404 cannot match the spec/UI signatures; that is the explicit design. Negligible attribution risk.
- C2: `verified=True` justified — the signature is in the fetched body.
- C4: info-disclosure finding (correct, LOW).
- other defects: none.
- VERDICT: SOUND.

### api-server-error — api_server_error.py:52-74
- kind: passive · severity: LOW · cvss: INFO_DISCLOSURE (5.3) · CWE-388 · API8:2023 Security Misconfiguration
- positive condition: `500 <= status < 600` (46) and status not in {501,505} (50). Inspects the passive-pass baseline `GET` response; sends nothing.
- signal: status-code only
- proof attached: transaction = tx (73). evidence = status, note ("this is the endpoint's response to its own documented request"), `verification_proof`=status string. `verified=True` (74).
- C1: **THE reported defect class, unfixed here.** A Cloudflare 520-527/530 origin error, an nginx 502/504 from the edge, or a 503 throttle (the scan was rate-limited 54×) all satisfy `500<=status<600` and are attributed to the application as "an unhandled path … reachable by anyone who reads the spec." The malformed_input check was just patched (uncommitted diff) with `_edge_generated()`/`_throttled()` guards for exactly this — **those guards were NOT propagated here** (grep confirmed none of `_edge_generated`/`_throttled`/`detect_challenge`/`Retry-After` appear in this file). This passive check runs on every API baseline with no edge/throttle discrimination.
- C2: note + title claim the *application* failed on its own documented request; `verified=True` — false for an edge/CDN-generated 5xx the app never saw.
- C4: it is deliberately dual-purpose ("it is a finding" + "it is a coverage signal", docstring 11-16) — carries CWE-388 + OWASP + CVSS as a vulnerability, which is correct only when the 5xx is really the app's.
- other defects: no edge/throttle guard (see C1).
- VERDICT: WRONG for edge/throttle responses — directly reproduces the audited C1 defect; the sibling fix skipped this file.

### graphql-introspection — graphql.py:125-129 (via _finding 180-196)
- kind: site · severity: MEDIUM · cvss: INFO_DISCLOSURE (5.3) via `_scored` · CWE-200 · A05:2021 Security Misconfiguration
- positive condition: endpoint answers `{__typename}` as GraphQL JSON (86-94); introspection POST returns body with `__schema` that parses to a dict containing `types` (145-154).
- signal: body-marker (structured `__schema.types`)
- proof attached: NO transaction (`_finding` passes none). evidence = endpoint, note. `verified=True` (195).
- C1: strong — requires a parsed `data.__schema.types` dict; a WAF/shell JSON cannot satisfy it. Negligible.
- C2: `verified=True` with no transaction attached — the proof (the `__schema` body) is described but not captured for replay.
- C4: correct (misconfiguration).
- other defects: none.
- VERDICT: SOUND detection; minor C2 (verified without captured tx).

### graphql-field-suggestion — graphql.py:131-135 (via _finding)
- kind: site · severity: LOW · cvss: INFO_DISCLOSURE (5.3) via _scored · CWE-200 · A05:2021 Security Misconfiguration
- positive condition: misspelled field `{__typenam}` reply has `"did you mean"` in the joined `errors[].message` (156-167).
- signal: body-marker
- proof attached: no transaction. evidence = endpoint, note. `verified=True`.
- C1: specific phrase in GraphQL error array; low attribution risk.
- C2: verified without captured tx (as above).
- C4: correct.
- VERDICT: SOUND.

### graphql-batching — graphql.py:137-142 (via _finding)
- kind: site · severity: MEDIUM · cvss: INFO_DISCLOSURE (5.3) via _scored · CWE-770 · A05:2021 Security Misconfiguration
- positive condition: a 2-element batch array reply parses to a JSON `list`, `len>=2`, all dicts (169-178).
- signal: body-marker (array shape)
- proof attached: no transaction. evidence endpoint/note. `verified=True`.
- C1: low — needs an array of ≥2 dict results.
- C2: verified without captured tx.
- C4: **mismatch** — CWE-770 (resource consumption) but hardcoded `owasp="A05:2021 Security Misconfiguration"` (192) and stamped INFO_DISCLOSURE (5.3) by `_scored`; the class attribute (A05/INFO_DISCLOSURE) is applied to a DoS-amplification finding that is really API4/throttling. Score 5.3 is coincidentally the same as MISSING_THROTTLING, but the CWE↔OWASP pairing is inconsistent.
- VERDICT: SOUND detection; C4 CWE/OWASP/CVSS pairing is inconsistent for batching.

### graphql-injection — graphql.py:253-279
- kind: site · severity: HIGH · cvss: INJECTION_DATA_ACCESS (9.1) · CWE-89 · A03:2021 Injection
- positive condition: benign arg → no DB-error signature (243-244); same arg with a stray quote → a SQL or NoSQL error signature surfaces (`_has_db_error`, 246-251) that the benign value did not.
- signal: body-marker (error-signature differential)
- proof attached: transaction = attack tx (277). evidence = endpoint, field, payload, error_signature, detail. `verified=True` (278). Note: evidence key is `error_signature`, which `proof_for` DOES recognise (verify.py), so this one *is* reverifiable.
- C1: same error-based discipline as SQLi; benign-clean precondition filters always-noisy endpoints. `_has_db_error` signatures are specific (sqli.py:9-27, injection_misc NOSQL list). Low attribution risk; a generic 5xx without a DB signature does not trip it.
- C2: honest — genuine quote-driven differential, replayable.
- C4: correct.
- other defects: none.
- VERDICT: SOUND.

### graphql-no-depth-limit — graphql_depth.py:98-124
- kind: flow · severity: MEDIUM · cvss: MISSING_THROTTLING (5.3) · CWE-770 · API4:2023 Unrestricted Resource Consumption
- positive condition: schema cycle exists (80); shallow depth-2 query executes (200, JSON, no `errors`) (90-92, 143-151); deep depth-12 query also executes with no `errors` (94-96).
- signal: status + body (JSON with no `errors`)
- proof attached: transaction = deep tx (122). evidence = root_field, cycle, depths, note, `verification_proof`=depth string. `verified=True` (123).
- C1: good guards — non-JSON shell fails `json.loads` → None (148-149); any `errors` array → limit assumed → None (150-151); deep timeout → None. Low attribution risk.
- C2: `verified=True` on observed 2xx-no-errors at two depths is defensible; minor over-read in "both were executed" (a `{"data":null}` with no errors counts as executed).
- C4: correct.
- other defects: none.
- VERDICT: SOUND.

### business-logic-numeric-tampering — business_logic.py:88-110
- kind: active · severity: MEDIUM (passed explicitly, 94) · cvss: BROKEN_ACCESS_CONTROL (8.1) · CWE-840 · A04:2021 Insecure Design · DESTRUCTIVE-gated
- positive condition: control value `"notanumber"` is rejected (`status>=400` or `_REJECTED` regex) (73-76,114-115); then `-1` or `0` is accepted (`status<400` and not `_REJECTED`) (78-84); emitted only if `control_rejected` (87).
- signal: status-code + body-marker (rejection regex)
- proof attached: transaction = tampered tx (106). evidence = field, accepted_value, note, verification. `verified=False` (108, honest). confidence = 0.45.
- C1: an always-200 SPA/catch-all accepts the junk control too → `control_rejected` False → check bails. Good guard. `_REJECTED` includes bare "error", so an endpoint that always returns a word like "error" never trips (control looks rejected, tampered also "rejected"). Low FP.
- C2: honest — `verified=False`, "logic smell", manual-confirm note.
- C3/C4: **severity MEDIUM but CVSS BROKEN_ACCESS_CONTROL = 8.1 (High)** — the static severity and the stamped CVSS score disagree for a 0.45-confidence unverified finding. Record for central calibration.
- other defects: none.
- VERDICT: SOUND detection, honestly hedged; note severity↔CVSS mismatch.

### business-logic-single-use-reuse — business_logic.py:332-344
- kind: active · severity: MEDIUM · cvss: SINGLE_USE_BYPASS (4.3) · CWE-837 · A04:2021 Insecure Design · DESTRUCTIVE-gated
- positive condition: real code accepted (`status<400`) (295-297); bogus code refused *visibly* (new refusal phrase the first lacked, or `status>=400`) (298-301,351-359); real code accepted again (no `status>=400`, no new refusal phrase, and `ratio(second,first) > ratio(second,control)`) (302-303,361-372).
- signal: status + body-marker (refusal-phrase counting) + body-diff ratio
- proof attached: transaction = second use (340). evidence = field, masked code, the three uses, note, verification, optional amounts_changed_again. `verified=False` (342, honest). confidence 0.4 (or 0.7 if an amount moved).
- C1: the visible-refusal control (the bogus code must draw a refusal the real one didn't) filters endpoints that answer everything alike; `_refusals` subtracts the submitted value so a code spelling a refusal word can't count (187-191). Honest idempotency caveat in note.
- C2: honest — `verified=False`; "re-applying a code can be harmlessly idempotent."
- C4: correct.
- other defects: none.
- VERDICT: SOUND — careful three-request differential, honestly unverified.

### llm-prompt-injection (task hijack) — llm_app.py:229-243
- kind: active · severity: MEDIUM · cvss: PROMPT_INJECTION (5.3) · CWE-1427 · LLM01:2025 Prompt Injection
- positive condition: only on `kind=="task"` endpoints (197); a computed `A-B` (two random `nv…` words) appears in the reply, confirmed with a **second independent pair** (219-228).
- signal: body-marker (computed string absent from the request)
- proof attached: transaction = second proof (242). evidence = detection/verification results, `verification_proof`=tx, why_it_matters. `verified` defaults True (tx attached). confidence 0.9.
- C1: the random words appear nowhere in the request, so a shell/echo cannot produce `A-B`; `_send` requires `status<400` and non-empty. Negligible attribution risk.
- C2: honest — two-pair confirmation is a real reproduction.
- C4: correct.
- other defects: `verification_proof` is set to the HttpTransaction object (not a string), so `proof_for` won't re-key on it, but the finding is already strongly proven.
- VERDICT: SOUND.

### llm-output-handling — llm_app.py:254-271
- kind: active · severity: HIGH (260) · cvss: REFLECTED_XSS (6.1) (271) · CWE-79 (271) · LLM05:2025 Improper Output Handling
- positive condition: `text/html` response (248) carries an assembled `<b data-nv=<token>>` tag the request spelled out piecewise (250-252).
- signal: body-marker (structural, unescaped `<`)
- proof attached: transaction = tx (268). evidence = detection_result, `verification_proof`=`m.group(0)` (a string → reverifiable), why_it_matters. `verified` defaults True. confidence 0.9.
- C1: requires the tag to come back unescaped in an HTML content-type; a JSON API or escaped output won't match. Low risk.
- C2: honest, structural proof like reflected-XSS.
- C4: correct (CWE-79 reassigned via `replace`, 270).
- other defects: none.
- VERDICT: SOUND.

### llm-system-prompt-leak — llm_app.py:288-303
- kind: active · severity: LOW (292) · cvss: INFO_DISCLOSURE (5.3) (303) · CWE-200 (303) · LLM07:2025 System Prompt Leakage
- positive condition: ≥2 `_LEAK_MARKERS` phrases present in the reply and absent from both the leak prompt and the baseline reply (279-285).
- signal: body-marker (phrase heuristic)
- proof attached: transaction = tx (300). evidence = markers, excerpt, verification note. `verified=False` (301, honest). confidence 0.5.
- C1: phrasing heuristic; a verbose model self-description can match ("you are a…"), hence verified=False + "read the excerpt."
- C2: honest.
- C4: LOW + verified=False + hedged — appropriate.
- other defects: none.
- VERDICT: SOUND (honestly low-confidence).

### missing-csrf-token — csrf.py:58-85
- kind: passive · severity: LOW · cvss: CSRF (4.7) · CWE-352 · A01:2021 Broken Access Control
- positive condition: HTML content-type (47); ≥1 `<form method=post>` whose `<input name>`s include none matching `_TOKEN_HINT` (49-56).
- signal: body-marker (HTML form parse)
- proof attached: no transaction. evidence = count, note, verification. `verified=False` (83, honest).
- C1: a SPA shell has no server-rendered `<form>` → nothing emitted; a benign search POST form with no token is flagged, but note states header/JS/SameSite defenses are invisible. Honest.
- C2: honest — "absence of a field is not absence of a defense."
- C4: LOW + verified=False — appropriate.
- other defects: none.
- VERDICT: SOUND (conservative, honestly hedged).

### static-csrf-token — csrf.py:137-160
- kind: site · severity: MEDIUM · cvss: CSRF (4.7) · CWE-352 · A01:2021 Broken Access Control
- positive condition: page fetched twice; a token field (`_TOKEN_FIELD`) present both times with byte-identical value and `len>=6` (124-134).
- signal: body-diff (token value equality across two GETs in one session)
- proof attached: transaction = second (159). evidence = static_token_fields, note. `verified=True` (160).
- C1: two GETs in the same session; a CDN-cached page could serve the same token twice independent of app behaviour, but low.
- C2/C4: **over-claim** — title "Static / predictable" and note "a predictable/static token can be embedded by an attacker" conflate "unchanged across two requests in one session" with "predictable." A **per-session** CSRF token (double-submit pattern) is a legitimate, secure design and is *expected* to be identical across requests within a session; flagging it MEDIUM/CWE-352 as weak is a false positive and the "predictable" wording is unsupported (the value is a per-session secret, not guessable).
- other defects: none.
- VERDICT: OVER-CLAIMS — legitimate per-session tokens are reported as static/predictable at MEDIUM, verified.

---

## (a) Ranked top-10 most serious problems in scope

1. **api-server-error (api_server_error.py:46-74) — C1 WRONG.** Any 5xx on the passive baseline is attributed to the application; a Cloudflare 520-527/530, an edge 502/504, or a 503 throttle is reported (verified=True) as "the endpoint's response to its own documented request." The edge/throttle guard added to the sibling malformed_input check was not propagated here — the exact audited defect, still live.
2. **api-auth-not-enforced (api_auth.py:142,163-200) — C1 FP-PRONE at CVSS 9.8.** `_is_substantive` passes any non-JSON ≥40-byte body, so a 200 SPA shell / login page to the anonymous caller yields a verified HIGH/9.8 "served anonymously," even when it differs from the authenticated response.
3. **authorization-bypass (authorization.py:122-159) — C1/C2 FP-PRONE+OVER-CLAIMS.** A 200 with ≥64 bytes from a variant (SPA shell / soft page) is reported, verified, HIGH/8.1 as a proven authorization bypass, with no control and no comparison to the forbidden resource. Plus a dead `dot-segment` variant (httpx normalises it away).
4. **mass-assignment (mass_assignment.py:92-96) — logic bug / C1.** No success-status gate: a 4xx/5xx validation error that *echoes* the injected marker is reported as the field being "accepted." Inconsistent with its own sibling api_read_only, which gates on 2xx.
5. **static-csrf-token (csrf.py:131-160) — C2/C4 OVER-CLAIMS.** A legitimate per-session CSRF token is unchanged across two in-session requests by design; the check reports it MEDIUM/verified as "static / predictable," wording the evidence does not support.
6. **vertical-privilege-escalation (authorization.py:213-259) — C1 FP-PRONE.** No control request; a Next.js page route (`/dashboard`,`/settings`,`/config` all match the privileged regex) returning the same 200 shell to both identities is reported HIGH/8.1 (honestly verified=False, but overweighted).
7. **api-read-only-field-writable (api_read_only.py:116-148) — C2 OVER-CLAIMS.** Echo-of-body create endpoints reflect the marker in a 2xx without honouring/persisting the read-only field; reported verified=True at 0.9. Directly contradicts mass_assignment's verified=False stance on the same echo signal.
8. **idor-bola (idor.py:184-206) — C2 provenance.** Sets `verified=True` with no `transaction` attached; the proof is two similarity ratios in evidence, breaching the Finding "verified ⇒ proving transaction" contract and leaving nothing to replay. (Detection logic itself is sound.)
9. **api-version-sibling-reachable (api_versions.py:127-159) — C1 FP-PRONE.** Exact-string-equality control (weaker than the project's own similarity pattern); per-request-varying shells (embedded nonce/CSRF) defeat it, so `/internal`,`/staging`,`/legacy` shell pages are reported (honestly verified=False).
10. **excessive-data-exposure (bopla.py:58-94) — C4 classification FP.** A token-issuing endpoint legitimately returning `refresh_token`/`session_token` is flagged MEDIUM/CWE-213/7.5 as exposing sensitive properties; no status gate; verified=True without a transaction.

(Honourable mention / C3 record: business-logic-numeric-tampering carries severity MEDIUM but CVSS 8.1 — a severity↔score disagreement; graphql-batching pairs CWE-770 with OWASP A05 + INFO_DISCLOSURE.)

## (b) Shared-helper defect affecting many checks at once

**No shared "is this response actually the application?" attribution guard, despite the pieces existing.** `scanner/crawler/page_signals.py` already provides `looks_like_spa()` and `detect_challenge()`, and the in-flight malformed_input.py fix adds `_edge_generated()` / `_throttled()` (Cloudflare 520-527/530, CloudFront/Akamai/Fastly body markers, 503+Retry-After). None of this is factored into a shared helper and **no in-scope check calls any of it** (grep-confirmed). The only attribution defence is a whole-scan `record.waf_challenge` gate (api/state.py:3107/3238) keyed on where the *crawl* landed — it does not re-examine the per-probe responses that authorization-bypass, api-auth-not-enforced, vertical-priv, api-server-error, and api-version-sibling each judge on their own. Consequently a CDN/edge error page, a 429/503 throttle, an SPA/Next.js 200 shell, a soft-404, or a login page can satisfy the positive condition of every status/length/substantiveness-based check above. A single shared predicate (reused from `page_signals` + the new edge/throttle logic) applied at each check's "is this a real application response worth judging?" gate would fix the whole class in one place; today each check reinvents (or omits) it, and most omit it.

Secondary shared issue: `finding_for_input` / the Finding contract let `verified=True` be asserted with no captured `transaction` (idor-bola, excessive-data-exposure, all three graphql posture ids). Because `detection/verify.reverify` only re-tests marker-bearing HIGH/CRITICAL findings, these verified flags are set by the check and never measured, yet the report's "N% carry reproducible, verified evidence" line counts them — the contract's honesty premise (engine.py:84-88) is quietly weakened across these checks.
