# NovaScan detection-check audit — injection/XSS/OOB scope

READ-ONLY audit. No files edited, no scans run, no network traffic sent. The worst
cases were confirmed by running the checks in-process against fake
Cloudflare/429/503/SPA-shell/soft-404 responders. CVSS scores were read from the
constants with `.venv/bin/python`.

## Simulation scripts (scratchpad), and what each proved

- `scratchpad/sim.py` — DynamicPage (per-response CSP nonce), SpaShellWithHex (catch-all
  SPA shell whose chunk filenames contain `9f1337ab`/`c1351e0d`), RateLimitEveryOther
  (nginx 429 on every 2nd request), Nginx503NoRetryAfter (bare 503, no Retry-After),
  ExpressLike404 (upload 400 echoing filename, then `Cannot GET <path>` 404).
  PROVED: ldap-injection fires on a per-response-nonce page; ssti + php-code + js-code
  fire CRITICAL/HIGH on the SPA shell (1337/1351 in chunk hashes); nosql + xpath boolean
  fire under the 429-every-other limiter; malformed-input fires on the bare nginx 503;
  file-upload reports CRITICAL "code execution" against the soft-404 path echo.
- `scratchpad/sim2.py` — HtmlEncodesButValidatorEchoesJson (safe HTML page + JSON 400
  echoing raw value), StyleEscapedTextRaw (CSS-escaped in <style>, HTML-escaped in text),
  EmailValidationEcho (422 re-rendering the address), WafBlocksFalseClause (403 on the
  false payload), ExpressJsonParse (JSON.parse SyntaxError).
  PROVED: reflected-xss reports HTML XSS when the break-out survives only in the JSON 400
  body; css-injection fires via the HTML-text reflection though the CSS context was safe;
  mail-header-injection fires on a value-echoing 422; nosql boolean fires on the WAF 403;
  nosql error-based fires on a plain JSON.parse SyntaxError.
- `scratchpad/sim3.py` — alternating 429 limiter at both parities; a 190-char JSON API
  with a per-response request_id.
  PROVED: SQLi boolean-based fires at one limiter parity; ldap filter-differential fires
  on the small JSON API whose only variation is a request_id.
- Also measured `SequenceMatcher.ratio` with default autojunk vs autojunk=False: a single
  nonce change collapses the ratio to ~0.33 on 1k–20k bodies with autojunk on, vs ~0.99
  off — the 0.95/0.90 thresholds don't mean what they look like on large pages.

## Shared facts

- **Prober contract (scanner/transport.py).** `ProbeResult.ok` is True iff a transaction
  came back (L73-75). On 429/503/5xx the executor returns a NORMAL ProbeResult with that
  status (executor.py:82-91) — checks see `.ok == True` and must gate on status themselves.
  On a connection failure / scope block the executor returns `transaction=None, error=...`
  (executor.py:66-79), so `.ok` is False and the probe is skipped. ScanStopped (budget/
  time/cancel) propagates from GovernedProber (governor.py:35-41) and is caught in the
  orchestrator (orchestrator.py run()).
- **Backoff is engine-side only (engine.py:391-411).** A 429/503/Retry-After slows the
  NEXT request for that host and increments backoff_events/rate_limited_hosts, but the
  throttled response itself is still handed to the check as an ordinary transaction. No
  check except malformed_input looks at status for throttling, and none consults the
  engine's rate_limited_hosts.
- **verified rule (base.py:99-143).** finding_for_input sets verified=True whenever a
  transaction is attached (L125-126); checks override to True for blind OOB (no tx) or
  False for heuristics. Several checks attach the "proving" response even when the signal
  came from a different context/responder → verified=True is weaker than it reads.
- **Finding sanitisation (engine.Finding.__post_init__).** Credentials masked + body capped
  (evidence.py capture/redact). Idempotent. Does not affect detection (markers compared on
  the raw in-flight response before this point).
- **reverify (verify.py).** Opt-in, HIGH/CRITICAL + marker-based only, ONE replay, GET/
  query/path only (request_body is never captured — executor.py:90 → verify.py:120-129
  skips POST-body findings). It re-confirms a static-shell "1351", so it does NOT catch the
  digit-oracle FPs.
- **dedup_key = (check_id, target_url, param, location)** (engine.py:164-172) — excludes
  evidence/transaction, so one OOB callback matched by four OOB checks yields four findings.
- **CVSS constants (measured):** FULL_COMPROMISE 9.8, INJECTION_DATA_ACCESS 9.1,
  RESPONSE_SPLITTING 8.2, REFLECTED_XSS 6.1, STORED_XSS 5.4, REMOTE_FILE_READ 7.5, SSRF 8.6,
  XXE 8.6, REDIRECT_PHISHING 6.1, WEAK_HARDENING 4.3, UNRESTRICTED_UPLOAD 8.8,
  DESERIALIZATION_SURFACE 8.1, INFO_DISCLOSURE 5.3, _CSS_INJECT 5.4, _MAIL_INJECT 6.5.

---

## Per-finding blocks

### sql-injection — detection/checks/sqli.py:62
- kind: active · severity: HIGH (static class attr L67) · cvss: FULL_COMPROMISE (9.8) · CWE-89 · A03:2021 Injection
- positive condition: first of four sub-oracles wins (L93-107). error-based: quote produces a vendor SQL error absent from baseline, balanced quote clears it, quote error reproduces (L110-127). union-based: needle=markerA+markerB surfaces in body twice (L157-212). boolean-based: true≥0.95 AND false<0.90 similarity to base, reproduced (L255-303). time-based: payload delays ≥base+0.7·delay, zero-delay control <base+0.5·delay, reproduces (L214-253).
- signal: body-marker (error/union) · body-diff (boolean) · timing (time-based)
- proof attached: transaction = reproduction probe (requote L144 / verify[2] L188 / reinject L251 / false_r L281); evidence error_signature / surfaced_token / verification_proof; verified=True via default (tx present); confidence 0.95/0.95/0.8/0.9
- C1: (a) time-based is throttle-polluted — a host that tarpits long/odd values can clear base+0.7·delay on both the delayed probe and the reinject while the zero-delay control lands in a fast window; only guard is the single control (L229-232), no status/≈-requested-delay check. (b) boolean-based fired under a 429-every-other limiter (parity makes true≈base, false≠base); reproduction doesn't defeat a deterministic responder. (c) UNION FALSE POSITIVE CONFIRMED: a punctuation-stripping reflector echoes `CONCAT('dqa..','dqb..')` as `dqa..dqb..`, forming the needle without any DB execution. existing guards: _norm strips only the payload (L51-55); no 429/503/block gate; looks_filtered consulted for UNION only.
- C2: union note "attacker-chosen data reached the output … unreflected" is false in the strip-reflector case; titles assert "error-based"/"UNION-based" execution.
- C4: union filter-bypass branch is explicitly a coverage note, not a 2nd vuln (L173-178) — correct.
- other defects: UNION needle can form by reflection+sanitization; baseline never rechecked for throttling.
- VERDICT: FP-PRONE — strong oracles, but no shared throttle/block gate and the UNION needle-forms-by-sanitization logic FP.

### nosql-injection — detection/checks/nosql_injection.py:39
- kind: active · severity: HIGH (L44) · cvss: INJECTION_DATA_ACCESS (9.1) · CWE-943 · A03
- positive condition: error-based — baseline lacks a NoSQL error, trigger surfaces one (L67-76); else boolean via confirm_boolean_pair (L78-87).
- signal: body-marker / body-diff
- proof attached: transaction = trigger response / false_r from reproducing run; verified=True default; confidence 0.75/0.8
- C1: error FALSE POSITIVE CONFIRMED — NOSQL_ERROR_SIGNATURES (injection_misc.py:13-17) include `SyntaxError:.*unexpected`, `failed to parse`, `unterminated string`; a plain Express JSON.parse SyntaxError 400 was reported as NoSQL injection. boolean FALSE POSITIVE CONFIRMED — a WAF that 403s only the false payload (contains `this.password`) makes false diverge from base; also fired under 429-every-other. existing guards: reproduction only (L62-66).
- C2: "NoSQL injection (error-based)" over-claims on a generic JSON-parse error.
- C4: none.
- other defects: error signatures too generic (shared).
- VERDICT: FP-PRONE — generic error signatures + WAF/limiter-driven differential.

### xpath-injection — detection/checks/xpath_injection.py:37
- kind: active · severity: HIGH (L42) · cvss: INJECTION_DATA_ACCESS (9.1) · CWE-643 · A03
- positive condition: error trigger surfaces an XPath error absent from base (L64-73); else boolean via confirm_boolean_pair (L75-84).
- signal: body-marker / body-diff
- proof attached: transaction = trigger / false_r; verified=True default; confidence 0.8/0.8
- C1: boolean FALSE POSITIVE CONFIRMED under 429-every-other (shared _diff weakness). error signatures (injection_misc.py:28-32) are XPath-specific → error branch sound (`unclosed token` slightly generic). No block gate.
- C2: shared boolean over-claim only.
- C4: none.
- other defects: shares _diff throttle-blindness.
- VERDICT: FP-PRONE (boolean branch); error branch SOUND.

### ldap-injection — detection/checks/ldap_injection.py:40
- kind: active · severity: HIGH (L45) · cvss: INJECTION_DATA_ACCESS (9.1) · CWE-90 · A03
- positive condition: error trigger surfaces a directory/JNDI error absent from base (L65-74); else filter-differential: ratio(wildcard, false) < 0.90 and wildcard-normalized non-empty, reproduced (L84-106).
- signal: body-marker / body-diff
- proof attached: transaction = trigger / wildcard tx; verified=True default; confidence 0.8/0.7
- C1: FILTER-DIFFERENTIAL FALSE POSITIVE CONFIRMED — it compares the wildcard and false RESPONSES to each other (no stable base anchor, L95-99), so any body with a per-response nonce/CSRF/CF-ray/request-id satisfies ratio<0.90. Fired on a Next.js-style per-response-nonce page and a 190-char JSON API varying only by request_id. `*` and `)(!(dast=dast))` don't even have to reach LDAP. existing guard: reproduction (L102-106) — useless against per-response randomness, which reproduces every time.
- C2: title + verified=True claim a confirmed vuln from "two responses differ."
- C4: none.
- other defects: no stable baseline; autojunk ratio destabilizes it further on >200-char bodies.
- VERDICT: WRONG — fires on ordinary dynamic pages; verified=True unjustified.

### crlf-injection — detection/checks/crlf.py:40
- kind: active · severity: HIGH (L45) · cvss: RESPONSE_SPLITTING (8.2) · CWE-113 · A03
- positive condition: injected unique header name appears as a response-header key; reproduced with a fresh name (L61-93).
- signal: header
- proof attached: transaction = verification response; evidence injected_header (reverifiable via _header_present); verified=True default; confidence 0.9
- C1: low — random per-run `x-dast-<hex>` header name makes incidental presence essentially impossible; keys on header not body, so block pages are irrelevant.
- C2: none — proof genuinely shows the header.
- C4: none. other defects: none.
- VERDICT: SOUND.

### reflected-xss — detection/checks/reflected_xss.py:79
- kind: active · severity: HIGH (L84) · cvss: REFLECTED_XSS (6.1) · CWE-79 · A03
- positive condition: marker probe returns HTML (or unset) content-type AND marker reflects (L114-123); for a reflected context, primary break-out escape survives verbatim AND a structurally different verifier survives (L133-149; broke_out xss_context.py:311-313).
- signal: body-marker (escape survival)
- proof attached: transaction = verifier response; evidence verification_proof (reverifiable); verified=True default; confidence 0.9
- C1: FALSE POSITIVE CONFIRMED — content-type is gated ONLY on the benign-marker probe (L114), never on the break-out/verifier responses (L176-185). A page that HTML-encodes `q` (safe) but whose validator returns a JSON 400 echoing the raw value when `<` is present: the marker probe sees the safe 200 HTML page; the break-out probes land in the never-checked JSON 400; broke_out matches in the JSON body → reported as HIGH HTML XSS. existing guard: _html_response (L65-76) on the first probe only.
- C2: title "reflected unencoded in HTML text" when survival was in a JSON error body.
- C4: none. other defects: break-out survival not re-tied to the marker's context/content-type.
- VERDICT: FP-PRONE — apply the content-type gate to the proving responses too.

### stored-xss — detection/checks/stored_xss.py:39
- kind: flow · severity: HIGH (explicit Finding L97) · cvss: STORED_XSS (5.4) · CWE-79 · A03
- positive condition: polyglot token's break-out survives verbatim on a swept endpoint (polyglot_broke_out xss_context.py:323-330; L88-90).
- signal: body-marker
- proof attached: NO transaction (Finding built directly L93-115, no transaction=); verified=True hardcoded (L114); confidence 0.9
- C1: random `dasts<hex>` + exact `token"'><svg onload=alert(1)>` substring makes incidental match unlikely; real gap is no content-type gate on the sink page (a token surfacing in JSON/text-plain would still be flagged).
- C2: verified=True with NO proving transaction attached — nothing to render/replay, yet it counts toward "% carry reproducible, verified evidence."
- C4: none. other defects: should attach the sweep response (res.transaction) as proof; add a content-type gate.
- VERDICT: OVER-CLAIMS — verified=True but no transaction; missing content-type gate.

### dom-xss — detection/checks/dom_xss.py:68
- kind: flow · severity: HIGH (L73, explicit L121) · cvss: REFLECTED_XSS (6.1) · CWE-79 · A03
- positive condition: injected `window.__dastdom('<sentinel>')` binding actually fires in a real browser (renderer.probe True) (L111-116).
- signal: inference via genuine browser execution
- proof attached: NO transaction; verified=True (L135); evidence proof_url; confidence 0.95
- C1: none found — sentinel is a random per-probe binding only the scanner installed; execution is browser-confirmed; only runs when a renderer is present.
- C2: verified=True justified (real execution), no transaction like all blind findings — honest.
- C4: none. other defects: none.
- VERDICT: SOUND.

### css-injection — detection/checks/css_injection.py:47
- kind: active · severity: MEDIUM (L52) · cvss: _CSS_INJECT (5.4) · CWE-79 · A03
- positive condition: marker lands in a CSS context (L64-68) AND the CSS payload string appears verbatim in the body, twice (L96-104).
- signal: body-marker
- proof attached: transaction = 2nd survival response; verified=True default; confidence 0.8
- C1: FALSE POSITIVE CONFIRMED — step 2 checks `payload in text` ANYWHERE in the body, not within the CSS context. When the value is also reflected in HTML text (search term echoed in both `<style>` and `<p>`), html.escape leaves `{ } : ( ) / .` intact there, so the payload matches in the HTML-text reflection even though the `<style>` block CSS-escaped it safely. existing guard: context gate on the marker probe only (L64-68).
- C2: title/note claim "survived unencoded inside a <style> context" when survival may be in HTML text.
- C4: none. other defects: no CSS-context re-anchoring of the survival check.
- VERDICT: FP-PRONE — confirm survival at the CSS reflection offset.

### aspx-cookieless-xss — detection/checks/aspx_cookieless_xss.py:62
- kind: site · severity: HIGH (L67, explicit L123) · cvss: REFLECTED_XSS (6.1) · CWE-79 · A03
- positive condition: endpoint looks ASP.NET (path or header/body markers, L91-99) AND the exact needle `")><svg onload=alert(1)>` appears unencoded in two `(S(...))`-segment injections (L101-117).
- signal: body-marker
- proof attached: transaction = last confirming response; evidence verification_proof=_NEEDLE (reverifiable); verified=True (L139); confidence 0.85
- C1: a catch-all/SPA 200 reflecting the raw path unencoded could match, but needs the fixed needle verbatim twice AND an ASP.NET-looking host — low. Both injections use the SAME fixed needle (not per-run random), so a page statically containing that literal double-confirms.
- C2: "two independent break-outs" slightly overstates independence (one hardcoded needle).
- C4: none. other defects: fixed needle weakens the two-confirmation control.
- VERDICT: SOUND (minor: randomize the needle).

### command-injection — detection/checks/command_injection.py:31
- kind: active · severity: CRITICAL (L36) · cvss: FULL_COMPROMISE (9.8) · CWE-78 · A03
- positive condition: `<left>$((7*7))<right>` → `<left>49<right>` (unique random markers), then `<left>169<right>` for 13*13 (L52-58; _echo_eval L82-90).
- signal: body-marker (computed arithmetic inside random markers)
- proof attached: transaction = verification response; evidence verification_proof=`<left>169<right>`; verified=True default; confidence 0.95
- C1: none found — the product is wrapped in per-run random hex markers, so no static page can contain it; reflection excluded because `$((7*7))` differs from `49`. Robust.
- C2: none. C4: none. other defects: none.
- VERDICT: SOUND — this is the correct template the digit-only oracles should copy.

### command-injection-oob — detection/checks/oob_command_injection.py:43
- kind: active · severity: CRITICAL (L48) · cvss: FULL_COMPROMISE · CWE-78 · A03
- positive condition: collaborator interaction on the unique token after spraying curl/wget payloads (L71-78).
- signal: OOB-callback
- proof attached: NO transaction (blind, documented L98-104); verified=True (L97); evidence oob_url/interactions; confidence 0.97
- C1: token unique and attributable; gap is no SSRF/RFI disambiguation — a plain URL-fetcher (link unfurler, app echo-then-fetch) calls back and is reported as command injection. A callback proves outbound fetch, not that a shell ran it.
- C2: title "server executed an injected command" stronger than a bare HTTP callback proves.
- C4: none. other defects: shared OOB attribution/dedup.
- VERDICT: OVER-CLAIMS (mildly) — callback ⇒ fetch, execution inferred.

### path-traversal — detection/checks/path_traversal.py:26
- kind: active · severity: HIGH (L31) · cvss: REMOTE_FILE_READ (7.5) · CWE-22 · A01
- positive condition: PASSWD_SIG `root:[^:\n]*:0:0:` absent from baseline, then present in two different traversal encodings (L46-74).
- signal: body-marker
- proof attached: transaction = 2nd leaking response; evidence signature; verified=True default; confidence 0.9; reverify uses PASSWD_SIG (verify.py:96-97)
- C1: none found — the /etc/passwd signature is highly specific and baseline-gated; two independent encodings required; a block/CDN page won't contain `root:x:0:0:`.
- C2: none. C4: none. other defects: none.
- VERDICT: SOUND.

### ssti — detection/checks/ssti.py:25
- kind: active · severity: HIGH (L30) · cvss: FULL_COMPROMISE (9.8) · CWE-1336 · A03
- positive condition: template payload renders `191*7` as `1337` with literal `191*7` absent, then `193*7`→`1351` absent (L48-54; _eval L77-85).
- signal: body-marker
- proof attached: transaction = verification response; evidence verification_proof="1351" (reverifiable); verified=True default; confidence 0.9
- C1: FALSE POSITIVE CONFIRMED — the products `1337`/`1351` are NOT nonce-wrapped. A static SPA shell whose chunk filenames contain those digits (`app-9f1337ab.js`, `main-c1351e0d.js`) satisfies "1337 present AND 191*7 absent" and "1351 present AND 193*7 absent" against one unchanging body; any catch-all/soft-404 returning the same 200 passes. reverify re-confirms the static "1351", so it stays verified. existing guard: literal-expression-absent (L84) — defeated, a static shell contains neither literal.
- C2: "expression evaluated"/verified=True false on a static-shell match.
- C4: none. other defects: no random nonce; no baseline-body-diff gate; catch-all-200 blind.
- VERDICT: WRONG — the digit-only oracle false-positives on SPA shells / soft-404s (the Cloudflare-class defect, in a different check).

### php-code-injection — detection/checks/code_injection.py:96 (base _ArithmeticCodeInjection L28)
- kind: active · severity: CRITICAL (L33) · cvss: FULL_COMPROMISE (9.8) · CWE-94 · A03
- positive condition: identical to SSTI — `191*7`→`1337` then `193*7`→`1351`, literal absent (L52-58; _eval L82-92).
- signal: body-marker
- proof attached: transaction = verification response; verification_proof="1351"; verified=True default; confidence 0.9
- C1: FALSE POSITIVE CONFIRMED (same as SSTI) — fired CRITICAL against the SPA shell carrying `1337`/`1351`.
- C2: "interpreter ran our input" false on a static-shell match.
- C4: none. other defects: shared digit-only oracle, no nonce/baseline-diff.
- VERDICT: WRONG — SPA-shell / soft-404 false positive at CRITICAL.

### js-code-injection — detection/checks/code_injection.py:103
- kind: active · severity: CRITICAL (L33) · cvss: FULL_COMPROMISE · CWE-94 · A03
- positive condition / signal / proof: identical shared logic to php-code-injection.
- C1: FALSE POSITIVE CONFIRMED — fired CRITICAL on the same SPA shell.
- C2/C4/other: same as php-code-injection.
- VERDICT: WRONG — same digit-only-oracle SPA-shell false positive.

### remote-file-inclusion — detection/checks/rfi.py:34
- kind: active · severity: CRITICAL (L39) · cvss: FULL_COMPROMISE · CWE-98 · A03
- positive condition: collaborator callback after spraying bare / `/shell.php` / `?.php` include URLs (L63-72).
- signal: OOB-callback
- proof attached: NO transaction; verified=True (L95); evidence oob_url; confidence 0.97
- C1: token unique/attributable; shared OOB ambiguity — a plain URL-fetcher (SSRF, link preview) calls back and is reported as RFI/RCE, not distinguishable from SSRF by the callback. guard: path carries `.php`, but RFI vs SSRF unresolved.
- C2: "Remote file inclusion" + CRITICAL from a generic outbound fetch over-claims code inclusion.
- C4: none. other defects: overlaps SsrfCheck for the same callback (both fire).
- VERDICT: OVER-CLAIMS — callback ⇒ fetch, not confirmed remote-code inclusion.

### http-parameter-pollution — detection/checks/hpp.py:51
- kind: active · severity: LOW (L56) · cvss: WEAK_HARDENING (4.3) · CWE-235 · A03
- positive condition: `A,B`/`B,A` merge present (strong) OR both markers present and not a verbatim raw-echo of the duplicate query (L69-76).
- signal: body-marker
- proof attached: transaction = polluted response; verified = merged (True only on comma-merge, L105); confidence 0.8 merged / 0.5 both
- C1: "both values consumed" (0.5) can be satisfied by a reflective page/soft-404 echoing both markers; raw_echo guard (L74) only catches the exact `name=A&name=B` substring, not two separate reflections. Mitigated: that branch is verified=False with a confirm note.
- C2: honest — verification note (L89-93) says a plain echo could produce it.
- C4: weak branch correctly non-verified with a note — good classification.
- other defects: none significant.
- VERDICT: SOUND — self-labels the weak branch honestly.

### open-redirect — detection/checks/open_redirect.py:38
- kind: active · severity: MEDIUM (L43) · cvss: REDIRECT_PHISHING (6.1) · CWE-601 · A01
- positive condition: 3xx with Location host == MARKER_HOST (dast-open-redirect.example.net), reproduced (L62-85; _redirects_to_marker L28-35).
- signal: header
- proof attached: transaction = reproduction response; evidence payload/redirect_host; verified=True default; confidence 0.9
- C1: none found — Location host must exactly equal the sentinel host (only appears if the app reflected the payload); engine follow_redirects=False so no request to sentinel.
- C2: none. C4: none. other defects: none.
- VERDICT: SOUND.

### file-upload — detection/checks/file_upload.py:38 (two emitted titles)
- kind: active · severity: HIGH, or CRITICAL when `executed` (computed L71-72) · cvss: UNRESTRICTED_UPLOAD (8.8) · CWE-434 · A05
- positive condition: upload response contains filename or marker (L65), then a candidate URL on the same host returns the marker (L68; _retrieve L96-107); CRITICAL when ext==.php and `<?php` NOT in served text (L71).
- signal: body-marker
- proof attached: NO transaction (Finding built directly L124-147, no transaction=); verified=True (L146); confidence 0.95
- C1: FALSE POSITIVE CONFIRMED — _retrieve fabricates candidate URLs (`uploads/<fn>`, `../../hackable/uploads/<fn>`, L115-116); a soft-404/SPA catch-all that echoes the path (Express `Cannot GET /uploads/<marker>.php`, 404) contains the marker → counted as "retrieved"; `<?php` absent from that 404 → `executed=True` → reported CRITICAL "Arbitrary file upload leading to code execution." existing guards: same-host (L102) only; no status gate on retrieval; no check the body is the file vs. an error page echoing the name.
- C2: "leading to code execution"/CRITICAL asserted from a 404 lacking `<?php`.
- C4: none. other defects: retrieval accepts any status that echoes the marker; no transaction stored despite having the served response.
- VERDICT: WRONG — soft-404/path-echo yields fabricated CRITICAL RCE.

### ssrf — detection/checks/ssrf.py:29
- kind: active · severity: HIGH (L34) · cvss: SSRF (8.6) · CWE-918 · A10
- positive condition: collaborator callback on the unique token after injecting the OOB URL (L58-64).
- signal: OOB-callback
- proof attached: NO transaction (blind, documented L88-93); verified=True (L87); evidence oob_url; confidence 0.98
- C1: unique token ⇒ attributable; the correct home for "app fetched our URL." Reverse ambiguity: RFI / OOB-cmdi also report the same callback, and dedup keeps them separate (L164-172), so one fetch can mint multiple findings.
- C2: honest. C4: none. other defects: shared OOB non-dedup.
- VERDICT: SOUND (duplication is a shared-infra issue below).

### sql-injection-oob — detection/checks/oob_sqli.py:34
- kind: active · severity: CRITICAL (L39) · cvss: FULL_COMPROMISE · CWE-89 · A03
- positive condition: collaborator callback after spraying DB-outbound payloads (Oracle UTL_HTTP etc.) (L61-69).
- signal: OOB-callback
- proof attached: NO transaction (blind, documented); verified=True (L87); evidence oob_url; confidence 0.97
- C1: unique token attributable; the HTTP-capable payloads route through the app's SQL layer, so a reflective fetch of the URL by the app (SSRF) would also call back and be reported as CRITICAL blind SQLi — no proof the DB (vs the app) fetched.
- C2: "database made an out-of-band callback" asserts the DB specifically; a callback can't prove DB vs app.
- C4: none. other defects: shared OOB attribution.
- VERDICT: OVER-CLAIMS — "database" inferred from a generic server-side fetch.

### xxe — detection/checks/xxe.py:40 (two emitted titles)
- kind: flow · severity: HIGH (L45, explicit L121) · cvss: XXE (8.6) · CWE-611 · A05
- positive condition: in-band — POST XML body resolves file:///etc/passwd, PASSWD_SIG in response (L77-87); OOB — parser callback on token (L89-105).
- signal: body-marker (in-band) / OOB-callback (OOB)
- proof attached: in-band stores NO transaction (Finding built directly L118-131, no transaction= although res.transaction exists at L80); OOB blind; verified=True (L130); confidence 0.95/0.97
- C1: in-band keyed on PASSWD_SIG — robust (specific; endpoint must accept the XML body). OOB callback attributable. Gap: the in-band branch HAS a proving response but doesn't attach it, so the HIGH finding ships with no transaction.
- C2: in-band verified=True but no transaction attached (should pass transaction=res.transaction). OOB honest.
- C4: none. other defects: in-band proof not attached.
- VERDICT: SOUND signal, OVER-CLAIMS on evidence — attach the in-band transaction.

### mail-header-injection — detection/checks/mail_injection.py:42
- kind: active · severity: MEDIUM (L47) · cvss: _MAIL_INJECT (6.5) · CWE-93 · A03
- positive condition: email-shaped field reflects `\r\nBcc: <token>` verbatim, twice (L55-62; _reflects_crlf L84-95).
- signal: body-marker
- proof attached: transaction = 2nd reflection; verified=False explicitly (L80); confidence 0.55; evidence has a "verification" next-step note
- C1: a validation/error template that echoes the raw value (my sim: a 422 "Invalid e-mail" re-render) reflects the CRLF+Bcc verbatim and is flagged — the field isn't actually used in a mail header. no guard distinguishes "reflected in an error page" from "reaches a mail header."
- C2: title says "Potential", verified=False, note says confirm over SMTP — honest.
- C4: correctly a potential/unverified finding.
- other defects: fires on any value-echoing error page (MEDIUM-weight noise).
- VERDICT: SOUND labeling, FP-PRONE signal — correctly hedged but will fire on reflective error pages.

### insecure-deserialization-exposure — detection/checks/deserialization.py:47
- kind: passive · severity: MEDIUM (L52) · cvss: DESERIALIZATION_SURFACE (8.1) · CWE-502 · A08
- positive condition: a magic-byte signature (Java rO0AB / .NET / PHP O: / pickle) matches a decoded client-controlled cookie or query value (L55-68; _SIGNATURES L28-37).
- signal: body-marker on stored cookie/param values
- proof attached: NO transaction; verified=False (L117); confidence 0.75; evidence value_preview + verification note
- C1: the PHP `a:\d+:\{[^}]*[si]:\d+` and pickle `gA[JKMNS]...` patterns can match benign base64; passive, verified=False, labeled "exposure." A CDN/analytics cookie could incidentally match.
- C2: "Serialized object exposed to the client" is an exposure claim, not an exploit; verified=False, detail hedges ("If the server deserializes it…"). Honest.
- C4: CVSS DESERIALIZATION_SURFACE scores 8.1 (HIGH-band) on a MEDIUM, verified=False EXPOSURE note — an informational observation inheriting an RCE-shaped 8.1 vector. This is the C4 concern in scope.
- other defects: signatures can match benign data.
- VERDICT: OVER-CLAIMS (C4) — exposure note carries an 8.1 RCE-shaped CVSS.

### insecure-deserialization-active — detection/checks/deserialization_active.py:54
- kind: active · severity: HIGH (L59) · cvss: DESERIALIZATION_SURFACE (8.1) · CWE-502 · A08
- positive condition: input already carries a serialized blob; corrupted copy produces a deserialization-specific error absent from baseline (L67-78).
- signal: body-marker
- proof attached: transaction = corrupted response; evidence error_marker (reverifiable); verified=True default; confidence 0.7
- C1: _DESER_ERRORS (L32-39) are runtime-specific (InvalidClassException, unserialize(), UnpicklingError); `Error at offset \d+` is somewhat generic. Only fires when example_value already matches a blob signature, so the surface is narrow; a CDN 500 won't carry these markers.
- C2: "server deserializes a client-supplied blob" backed by a baseline-absent error — but only ONE corrupted send (no reproduction pass unlike siblings).
- C4: HIGH + 8.1 defensible (confirmed live sink).
- other defects: single corrupted probe — a flaky 500 on the corrupted value (baseline clean) would pass.
- VERDICT: SOUND (add a reproduction pass to match sibling rigor).

### malformed-input-handling — detection/checks/malformed_input.py:108
- kind: active · severity: LOW (L113) · cvss: INFO_DISCLOSURE (5.3) · CWE-388 · A05
- positive condition: working baseline (not 5xx, no stack trace), then a malformed value yields _app_error (stack-trace OR a 5xx that is not edge-generated and not a 503+Retry-After), reproduced (L119-160; _app_error L88-93).
- signal: status-code / body-marker
- proof attached: transaction = confirm response; verified=True default; confidence 0.75
- HEAD behaviour (`git show HEAD:...`): `_provokes_error` flagged ANY `status_code>=500 or _STACK_TRACE`, with NO edge/throttle exclusion and oversized=20000 chars for EVERY location — the exact reported defect: a 20k-char URL value made nginx refuse the oversized request line and Cloudflare returned its own 520, reported as "application unhandled exception." Working tree adds: oversized capped to 4000 in URL / 20000 in body (L54-58, L96-105); `_edge_generated` excludes CF 520-527/530 with `Server: cloudflare`, CloudFront `X-Cache`, and CF/CloudFront/Akamai/Fastly body markers (L62-79); `_throttled` excludes 503+Retry-After (L82-85).
- C1: STILL FP-PRONE CONFIRMED — the throttle guard only matches 503 WITH Retry-After. nginx `limit_req` returns 503 with NO Retry-After by default; a bare nginx 503 for long/`%`-containing values was reported as a malformed-input unhandled error. Also any origin/edge 500/502/503/504 NOT from the four named vendors (generic nginx 502, ALB 503, k8s ingress 503) passes `_app_error`. The CF guard requires `Server: cloudflare` AND a 520-527 status, so a CF 1015/429/502 is only excluded if `cf-error-details`/`/cdn-cgi/` body markers happen to be present.
- C2: title "malformed input triggers an unhandled error" attributes to the app; signal field just says "5xx"/"stack-trace" (L147).
- C4: none — correctly LOW/INFO-shaped.
- other defects: throttle exclusion should cover 429 and any 503/5xx regardless of Retry-After, and consult the engine's rate_limited_hosts/backoff_events (recorded but never read here); edge exclusion is a 4-vendor allow-list that misses generic reverse-proxy 5xx.
- VERDICT: FP-PRONE (improved from WRONG at HEAD) — narrowed, but bare-503 throttling and non-named-vendor edge 5xx still attributed to the application.

---

## (a) TOP 10 MOST SERIOUS PROBLEMS IN SCOPE (ranked)

1. **file-upload fabricates CRITICAL RCE on a soft-404 / path echo** (file_upload.py:68-72, _retrieve L96-107). A catch-all/Express 404 that echoes the requested path contains the marker → "retrieved"; `<?php` absent from that body → `executed=True` → CRITICAL "upload → code execution." Confirmed. Gate retrieval on a 2xx returning the file bytes; don't infer execution from `<?php` absence in an arbitrary body.
2. **ssti / php-code-injection / js-code-injection false-positive on SPA shells / soft-404s** (ssti.py:48-54, code_injection.py:52-58). The `1337`/`1351` products aren't nonce-wrapped, so a static 200 whose body contains those digits double-confirms (and reverify re-confirms). Confirmed; HIGH/CRITICAL. Wrap products in per-run random markers (as command-injection does) and require the proving body to differ from the baseline.
3. **ldap-injection filter-differential fires on any dynamic page** (ldap_injection.py:84-106). It compares the two mutated responses to each other with no stable base, so a per-response nonce/CSRF/request-id alone satisfies it; verified=True at confidence 0.7. Confirmed. Anchor to a reproduced-stable baseline and add a randomness guard.
4. **reflected-xss attributes a non-HTML responder's echo to the HTML page** (reflected_xss.py:114 vs 176-185). Content-type is gated only on the marker probe, so a break-out surviving in a JSON/error body is reported as HTML XSS. Confirmed. Re-apply _html_response to the proving responses.
5. **css-injection confirms via the wrong context** (css_injection.py:96-104). Payload survival is matched anywhere in the body, so a safe CSS context plus an HTML-text reflection flags CSS injection. Confirmed. Re-anchor survival to the CSS reflection offset.
6. **Shared boolean/filter differential has no throttle/block gate** (_diff.py + sqli._differential L285-303). SQLi/NoSQL/XPath boolean oracles fired under a 429-every-other limiter, and NoSQL boolean under a WAF that 403s only the false payload. Confirmed. (See shared defect #1.)
7. **UNION SQLi needle can form by reflection+sanitization** (sqli.py:191-212). A punctuation-stripping reflector makes markerA+markerB adjacent, surfacing the needle with no DB execution. Confirmed. Separate the markers with content a sanitizer can't collapse, or require the concat syntax absent from the response.
8. **NoSQL error signatures too generic** (injection_misc.py:13-17). A plain Express JSON.parse SyntaxError is reported as NoSQL injection. Confirmed. Drop `SyntaxError:.*unexpected`/`failed to parse`/`unterminated string` or require a Mongo/BSON-specific token.
9. **malformed-input still attributes throttle/edge 5xx to the app** (malformed_input.py:82-93). Bare nginx 503 (no Retry-After) and generic non-named-vendor edge/upstream 5xx pass `_app_error`. Confirmed. Treat any 503/429 as throttling regardless of Retry-After, consult the engine's rate_limited_hosts/backoff_events, and generalize edge exclusion beyond four vendors.
10. **OOB family over-claims the sink and isn't de-duplicated** (ssrf / rfi / oob-cmdi / oob-sqli). One collaborator callback can mint up to four separate findings (dedup_key is per check_id, engine.py:164-172), each asserting a specific sink ("database made a callback", "server executed a command", "remote file inclusion") that a bare HTTP callback can't distinguish. Attribute a lone callback to the least-assumptive sink, or correlate before emitting multiple CRITICALs.

## (b) SHARED-INFRASTRUCTURE DEFECTS (fix once, fixes many)

- **_diff.py / sqli._differential — no non-application-responder gate.** The boolean-pair
  oracle (SQLi, NoSQL, XPath) and LDAP's differential compare similarity ratios only. A
  429/503 block page, a WAF 403 firing only on the "false" payload, a per-response nonce,
  or a deterministic alternating limiter all satisfy "true≈base, false≠base" and reproduce.
  Fix: (i) refuse a probe whose status is a block/throttle status (403/406/419/429/503/5xx)
  the baseline lacked — `looks_filtered` already exists in payloads/variants.py and can be
  reused; (ii) establish a reproduced-STABLE baseline (two base fetches ~identical) and
  reject inputs whose own baseline is unstable (dynamic pages). This de-FPs LDAP,
  SQLi-boolean, NoSQL-boolean and XPath-boolean at once.
- **SequenceMatcher.ratio with autojunk** (_diff.py:28-29, sqli.py:58-59). On bodies >200
  chars, Python's autojunk heuristic collapses the ratio (a single-nonce change drops it to
  ~0.33 on 1k–20k bodies, vs ~0.99 with autojunk=False). So `sim_true >= 0.95` routinely
  FAILS on large real pages (false negatives) while small pages pass — the 0.95/0.90
  thresholds don't mean what they appear to. Pass `autojunk=False` wherever a ratio gates a
  decision.
- **Digit/product oracles without a per-run nonce** (ssti.py, code_injection.py).
  command_injection.py wraps its product in random hex markers and is immune; SSTI and both
  code-injection checks don't and false-positive on static shells. Standardize on the
  marker-wrapped form across all arithmetic-evaluation oracles.
- **No catch-all-200 / soft-404 / SPA-shell baseline in the active pass**
  (orchestrator._active_pass). Nothing fetches a known-bogus sibling to learn "this host
  returns the same 200 for everything," so every body-marker/differential check inherits the
  blindness (SSTI, php/js-code-injection, file-upload, reflected-xss all confirmed firing
  against catch-all/soft-404 responders). A shared "is this endpoint a catch-all?" probe
  computed once per host and passed to checks would neutralize a whole FP class.
- **verified rule + evidence** (base.py:99-143, evidence.py). verified defaults to True
  whenever a transaction is attached, and several checks attach the "proving" response even
  when the positive signal came from a different context/responder (reflected-xss JSON body,
  css-injection HTML text). verified=True is also hardcoded on findings that attach NO
  transaction (stored-xss, in-band XXE) — the report's "% carry reproducible, verified
  evidence" counts these, overstating evidential strength. reverify (verify.py) only revisits
  HIGH/CRITICAL marker findings and re-confirms a static-shell "1351", so it doesn't catch
  the digit-oracle FPs; and it can't replay POST-body findings because executor.py:90 never
  captures request_body.
- **OOB callback attribution** (oast + ssrf/rfi/oob-cmdi/oob-sqli). A single token callback
  is accepted by every OOB check independently, with no sink disambiguation and no cross-check
  dedup (dedup_key excludes evidence/transaction and is per check_id). The collaborator records
  method/path/headers but the checks ignore them; even minimal use (did the callback carry a
  curl/wget UA? did it hit the `.php` path?) would reduce "one fetch → four CRITICALs" and the
  "database/command/inclusion" over-claims.
