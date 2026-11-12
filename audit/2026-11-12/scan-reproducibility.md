# NovaScan reproducibility audit (read-only)

I ran no scans and made no edits. I only read code, ran SELECT queries on dast-postgres-1 and grepped /app/data/audit.jsonl in dast-worker-1; I did not touch scan_logins or scan_credentials. All paths are under /Users/tahseenkhan/Documents/Ahsanbhai/Dast unless stated.

## Headline findings

**1. The 1-hour scan was mostly asleep.** In ab0681f2, every malformed-input "oversized" probe (a 20,052-char URL) got a Cloudflare 520 with `Retry-After: 60`. The engine treats any `Retry-After` as rate limiting and holds the next request for 60 s. That happened twice per input: 27 inputs × 2 = 54, which is exactly the 54 "backoff events". So about 54 of the 60 testing minutes were spent sleeping. Only 27 of 153 inputs were tested, and the flow and site passes never ran. All 27 malformed-input findings are those 520s, so they are false positives.

**2. "82 vs 10" is mostly noise, not coverage.**
- ab0681f2's 82 findings break down as:
  - 52 duplicates: csp-unsafe-inline ×26 and missing-x-xss-protection ×26, each with a single distinct evidence and CSP value.
  - 27 Cloudflare-520 false positives.
  - 3 singletons (auth-coverage-differential, email-dmarc-weak, tls-configuration).
- It found 6 issue types; each 2-page scan found 8. The 2-page scans had admin-interface-exposure, dns-rebinding and security-txt-missing, which ab0681f2 never reached because its site pass didn't run.

**3. The two patches help but are not enough.**
- **`dynamic.py` `_settle`** (wait for networkidle, capped at 6 s, then 250 ms) fixes the common case. Remaining gaps:
  - Playwright's networkidle fires after the first 500 ms with no network traffic. That gap can occur between the JS chunks loading and the app's first `api.me()` call, because hydration is CPU time with no network. This is likelier with 4 concurrent scans on one worker or on arm64.
  - An `/auth/me` slower than 6 s still reads "Loading…".
  - The GRC layout also awaits `landingPath()` and then does a client-side `router.replace`. That happens after the network goes idle and is not waited for.
  - Nothing checks the content. It needs a stability check: the `a[href]` count unchanged across two samples about 300 ms apart and no visible "Loading" text, capped at about 10 s.
- **New warning in `coverage_warnings`.** It would have fired on all four 2-page scans (dynamic, login set, 0 links, 2 pages). It misses:
  - Dynamic scans authenticated by bearer token, OAuth, dynamic token or cookie (it requires `record.login`).
  - Runs with any stray link, since `links_found` also counts out-of-scope links.
  - 3-page shells: a `verify_url` adds a third start page.
  - Any partial collapse, such as 26 pages dropping to 5.
  - It does not mark the scan partial, and does not stop the diff from calling findings "fixed".
- **Even with a perfect crawl**, nexusline would still hit #1 unless the uncommitted malformed_input.py change (4000-char URL values, Cloudflare 52x ignored) stops the 520s. I could not verify that without a scan. The engine rule that causes the holds is unchanged.

## Scan facts used (DB and audit log)

| scan | status | duration | pages | links | inputs | requests | backoffs | findings |
|---|---|---|---|---|---|---|---|---|
| ab0681f2 (17:19) | stopped, "time limit reached" | 1:01:04 | 26 | 25 | 153 (49 query + 104 header) | 3196 | 54 | 82 |
| 97207cde | completed | 2:12 | 2 | 0 | 8 (header) | 596 | 0 | 10 |
| 6dafa78a | failed (browser login: "Invalid credentials") | 0:20 | – | – | – | – | – | – |
| 770b3de5 | completed | 2:42 | 2 | 0 | 8 | 596 | 0 | 10 |
| 6a85360e | completed | 2:42 | 2 | 0 | 8 | 596 | 0 | 10 |
| f58ef8dc | completed | 4:37 | 2 | 0 | 8 | 596 | 2 | 10 |

- One `session.authenticated` event per scan: no mid-scan re-logins happened.
- In the 2-page scans the crawl took about 2 s (login, then the first engine request 2 s later). In ab0681f2 it took about 17 s (17:19:48 to 17:20:05).
- The audit log writes two `request.allowed` lines per request: a pre-flight guard, then a wire hook after the throttle. 6425 lines ≈ 2 × 3196 + 33.

## Sources of variance and silent coverage loss

### V1 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/http_engine/engine.py:393
- **Mechanism:** `limited = response.status_code in _RATE_LIMIT_STATUSES or retry_after is not None`. Any response with `Retry-After`, of any status, sets a hold of min(Retry-After, 60 s) (line 410). `_throttle` makes the next request wait it out (lines 378–389). Cloudflare 520 ("origin dropped the connection") carries `Retry-After: 60`.
- **Evidence (ab0681f2 audit log):**
  - 17:20:22.401: oversized probe sent.
  - Reproduction: pre-flight 17:20:22.854, wire 17:21:22.838 (60.0 s later).
  - Next SSRF probe: pre-flight 17:21:23.050, wire 17:22:23.003.
  - Per-minute counts alternate for an hour: about 117 requests, then 1.
  - All 27 malformed-input findings: status 520, server cloudflare, retry-after 60.
  - f58ef8dc: two 60 s holds on header-input probes of `/` and `/dashboard` (21:57:59 to 21:59:00, 21:59:57 to 22:00:57). Three identical scans got none (596 requests each). Its runtime was 4:37 against 2:12–2:42.
- **Effect on findings:** About 90% of the testing budget was spent sleeping. 126 inputs were never tested, and the flow and site passes were skipped (see V3). 27 false positives.
- **User told?** Partly, and misleadingly: "rate-limited 54 times (429/503); some probes were delayed… Lower the rate limit" (api/state.py:1663). The status codes are wrong, the effect was skipped passes rather than delays, and the remedy is wrong: the trigger was the scanner's own probe, not the target's rate limit.
- **Fix direction:** Honour `Retry-After` only on 429/503 (optionally 3xx), and never hold on 5xx edge errors. Record seconds slept per host in the result. Keep the malformed_input size cap.

### V2 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/crawler/dynamic.py:384-396 (`_settle` at 63-74)
- **Mechanism:** Link discovery and XHR-input capture both depend on how long the page renders before the crawler reads it and moves on. This is the known case, patched in the working tree; residual races are listed in the headline section.
- **Evidence:**
  - The 2-page scans have 8 inputs, all header inputs, and zero API query inputs. So the app's own `/api/v1/...` calls were missed as well as the links.
  - ab0681f2 captured 49 query inputs from XHRs using the same old 400 ms wait. The difference was latency, not configuration.
  - GRC frontend `app/(app)/layout.tsx:167-243` gates on `Promise.all([api.me(), api.systemModules()])`, then may await `landingPath()` and `router.replace`, showing "Loading…" until then.
- **Effect on findings:** 26 pages / 153 inputs against 2 pages / 8 inputs.
- **User told?** The new warning covers only the 0-link / 2-page case. Partial renders and missed XHRs are silent.
- **Fix direction:** Add a content-stability wait after networkidle. Record a per-page link count. Revisit pages that yielded 0 links once at the end of the crawl.

### V3 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/detection/orchestrator.py:371-376
- **Mechanism:** The passes run in a fixed order: passive, then active (every input × every check, one at a time), then flow, then site. A `ScanStopped` anywhere aborts everything after it.
  - So a time-limited scan never runs the flow checks: stored XSS, IDOR, authz, DOM XSS, client storage, mass assignment.
  - Nor the site checks: sensitive files, CORS, host header, cache poisoning, server config, admin interface, HTTP methods.
  - Reverify after the deadline raises `ScanStopped`, which `_reverify_findings` (api/state.py:2876) catches, so nothing gets reverified.
- **Evidence:** ab0681f2 sent 0 requests to `.git/config` (a site-pass probe); the four 2-page scans sent 8 in total. ab0681f2 lacks the 3 site-pass findings.
- **Effect on findings:** The longer scan reports fewer issue types.
- **User told?** The "Partial results… (time limit reached)" banner (reports/html_report.py:1110-1123), which does not say which passes or how many inputs were skipped.
- **Fix direction:** Run site and flow before the per-input sweep, or reserve a slice of the budget for them. Add `passes_completed` and `inputs_tested/inputs_total` to the result.

### V4 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/executor/executor.py:63-91 (engine.py:436)
- **Mechanism:** 429, 503 and 520 come back to checks as ordinary transactions, never retried.
  - Marker and diff checks read them as negatives (false negatives).
  - Checks that look for 5xx errors produce false positives.
  - Passive checks inspect the error pages.
  - Reverify flips `verified=False` when its replay is throttled (detection/verify.py:161-175).
  - Only otp_bruteforce, password_reset, rate_limit, weak_lockout, and the patched malformed_input recognise throttling at all.
- **Evidence:** All 27 malformed-input false positives are 520s.
- **User told?** Only the generic backoff warning.
- **Fix direction:** After a throttle, wait and resend once. If it is still throttled, return a `ProbeResult` with `error="throttled"` so checks skip it, and count "probes lost to throttling".

### V5 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/detection/orchestrator.py:415-431 (dedup key at detection/engine.py:164-172)
- **Mechanism:** Passive checks run per crawled endpoint, and the dedup key includes `target_url`, so one site-wide header issue becomes one finding per page.
- **Evidence:** 26 + 26 findings, each with 1 distinct evidence and 1 distinct CSP value.
- **Effect on findings:** The finding count scales with pages crawled. A crawl that shrinks from 26 to 2 pages looks like 48 fixes.
- **User told?** Silent.
- **Fix direction:** Collapse identical header findings into one finding with a list of affected URLs.

### V6 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/api/state.py:1909-1915 + reports/diff.py
- **Mechanism:** `current_complete` checks only status "completed" and no `stop_reason`. A completed 2-page scan diffed against the 26-page baseline puts the baseline's 75 missing findings under "fixed". Nothing compares a scan's coverage with earlier scans; `api_contract_drift` exists for API definitions only.
- **User told?** Silent. The new warning only asks a human to compare page counts.
- **Fix direction:** Treat a scan as not comparable when its pages, inputs or endpoint set fall below a threshold of the baseline's, and send those findings to `not_retested`. Add a coverage-regression warning against the last completed scan of the same target.

### V7 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/crawler/dynamic.py:277-300,370-381 and detection/orchestrator.py:144-163,437
- **Mechanism:** Inputs are stored in request-interception order. The app's parallel XHRs and Next.js `_rsc` prefetches race, and header inputs come last in visit order. The deadline cuts this list at a position that depends on that order. Several caps also take the first N in list order:
  - `_budgeted_inputs` keeps header inputs for the first 10 endpoints only (the crawler emits up to 50).
  - IDOR 40 inputs, stored XSS 60, DOM XSS 40, authz 40, CORS 8, cache poisoning 6.
  - Auth-coverage samples `endpoints[:15]` (api/state.py:2750).
- **Evidence:** ab0681f2 stored inputs #1–49 as query and #50–153 as header. The deadline hit at #27 (`/api/v1/records/risk/archived?limit`, last probe 18:19:39). The header cap dropped 64 header inputs (16 endpoints) before testing.
- **User told?** The caps are silent; the deadline gets the partial banner.
- **Fix direction:** Sort inputs and endpoints canonically before testing. Give every endpoint a first pass before going deeper. Report how many were capped.
- I checked for Python set or dict iteration deciding what gets tested and found none: the code uses lists and order-preserving dedupe. The order problem is event order, not hash order.
- Detection is serial within a scan (one request in flight), so there are no races inside a scan. The races are in the browser (XHR order, hydration against networkidle, fill against hydration) and across scans (see V22).

### V8 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/executor/executor.py:65,81
- **Mechanism:** The timer starts before `engine.request()`, so `elapsed_ms` includes pacing, the backoff ladder (1–30 s) and the 60 s hold. detection/checks/sqli.py:105,218-231 derives its threshold from the baseline's `elapsed_ms`. A held baseline gives a threshold of about 62.8 s, so time-based SQLi can't fire on that input; a held probe looks like a sleep.
- **Evidence:** Every SSRF probe after a reproduction in ab0681f2 was held 60 s.
- **User told?** Silent.
- **Fix direction:** Time only the actual send (or use `resp.elapsed`).

### V9 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/api/state.py:136,148 (worker/main.py:83)
- **Mechanism:** The job timeout is scan + 600 s. But before the testing deadline even starts, a scan spends the crawl budget (scan/3 = 1200 s at 3600), login, and the TLS probe. After it, the hold can overrun by up to 75 s and the post-pass helpers are ungoverned. That can sum past 4200 s, at which point arq cancels the job. The `BaseException` branch (3350-3368) never calls `save_findings`, so every finding is lost. The networkidle patch makes long crawls more likely (50 pages × up to 15 s page load + 6.25 s settle).
- **Evidence:** ab0681f2 only fit (3664 s) because its crawl took 17 s.
- **User told?** "Interrupted" stop reason, with no findings saved.
- **Fix direction:** Set the job timeout to at least scan + crawl + margin. Save partial findings in the `BaseException` path.

### V10 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/api/state.py:3214-3228
- **Mechanism:** On the hard stop (`wait_for` at timeout + 120 s), `findings = []` throws away everything gathered so far.
- **User told?** "Time limit reached (hard stop)" with 0 findings, which reads like a clean partial.
- **Fix direction:** Keep the partial findings list where the hard stop can return it.

### V11 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/crawler/dynamic.py:222 (api/state.py:3105-3108)
- **Mechanism:** `DynamicCrawler` never sets `challenge`, `seed_status` or `spa_suspected`, so `waf_challenge` is always None in browser mode. The WAF warning and the withholding of interstitial findings never happen.
- **User told?** Silent. The new warning would blame a "slow API" instead.
- **Fix direction:** Run `detect_challenge` on the first rendered page.

### V12 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/crawler/dynamic.py:462-483
- **Mechanism:**
  - `exclude_patterns` (logout, signout) is applied only to GET-form submissions (line 357), not to `<a href>` links, so a logout link would be followed at whatever position it sits in the crawl.
  - There is no template collapse, so record IDs (`/risks/101`…) eat the 50-page budget as data changes.
  - There is no robots.txt, sitemap or JS-bundle mining.
- **Evidence:** nexusline signs out with a `<button>` (GRC frontend components/Topbar.tsx:208), so it was not hit here.
- **User told?** Silent.
- **Fix direction:** Apply `_excluded` to links and reuse the static crawler's template collapse.

### V13 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/crawler/dom_probe.py:52-76 (api/state.py:2252-2261)
- **Mechanism:** The DOM renderer opens a fresh browser context with no session. So DOM XSS, client-storage and postMessage checks render the login screen on an authenticated SPA. It also uses `load` plus fixed 300/200 ms waits, the same latency race as the crawl.
- **User told?** Silent.
- **Fix direction:** Pass the `BrowserSession` storage state and reuse `_settle`.

### V14 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/crawler/browser_login.py:395-450
- **Mechanism:** Fields are filled after networkidle (up to 8 s) plus 300 ms. If React hydrates after that, controlled inputs can reset. `landing_url` and the replayed headers are whatever the page held at capture time.
- **Evidence:** 6dafa78a at 20:07:59 failed with "Invalid credentials" between successful runs. The GRC backend (backend/app/api/v1/auth.py:62) sends that text only for a wrong password; lockout and throttling have their own messages.
  - Caveat: all 7 scans have `saved_target_id` NULL and were created as "quickscan", so the credentials may have been retyped. I can't tell which without decrypting, which I did not do. The non-secret config columns are identical across all 7.
- **User told?** Yes: the scan failed with `authentication_failed`.
- **Fix direction:** Read the value back after filling and refill if it is empty.

### V15 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/api/state.py:3094
- **Mechanism:** `session.headers = {**crawl.app_headers, **session.headers}` lets the login-time headers win, contrary to the comment beside it. Headers the app rotated during the crawl are reverted for the active pass. `app_headers.update` (dynamic.py:286-289) is last-writer-wins across concurrent XHRs.
- **Effect:** None for nexusline, whose headers (`X-Requested-With`, `X-Nexusline-Session`) are static.
- **Fix direction:** Let the crawl-observed values win.

### V16 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/http_engine/session.py:116-140
- **Mechanism:** Browser-login scans re-login only after a 401: there is no proactive refresh, and after 3 re-logins the session is declared lost. nexusline's token lives 60 min and is renewed only by the browser keep-alive (GRC lib/sessionKeepAlive.ts). Its page routes answer 200 regardless, so only API calls reveal expiry.
- **Evidence:** ab0681f2's last probe was 59.9 min after login. A fixed crawl with the full budget will cross expiry.
- **User told?** Yes, via the `session_lost` warning when it trips.
- **Fix direction:** Report the re-login count. Re-login proactively on an interval.

### V17 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/api/state.py:2324-2780 (post-pass helpers)
- **Mechanism:** All 8 helpers return `[]` on any exception: TLS config, smuggling, email DNS, cloud storage, websocket, fixation, logout, auth coverage.
- **Effect on findings:** For example email-dmarc-weak or tls-configuration can vanish on a DNS hiccup.
- **User told?** Silent.
- **Fix direction:** Turn helper errors into coverage warnings.

### V18 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/crawler/dynamic.py:389-390, crawler.py:252-254, executor.py:78-81
- **Mechanism:** A page that fails to load (15 s timeout) is skipped, and a probe that errors becomes "nothing". Neither is counted.
- **User told?** Silent.
- **Fix direction:** Count both and warn above a threshold.

### V19 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/crawler/dynamic.py:326 (crawler.py:200, api/state.py:3320)
- **Mechanism:** Hitting `max_pages` or `max_depth` with the queue still non-empty leaves no flag, so the scan reports "completed" and the diff treats it as complete. `_MAX_BODIES = 200` (dynamic.py:97) is also silent.
- **Fix direction:** Set a "truncated by page budget" flag and surface it.

### V20 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/detection/checks/ssrf.py:37,96-103 (also oob_*, xxe, rfi)
- **Mechanism:** The OAST poll window is 3 × 0.2 s, about 0.4 s. Later callbacks are never attributed.
- **Effect:** For nexusline the OAST host was localhost, so these probes were pure cost (and each one sat through a 60 s hold).
- **Fix direction:** Sweep all tokens once more at the end of the scan.

### V21 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/api/state.py (seed-keyed findings; dynamic.py:224-230)
- **Mechanism:** The seed's spelling flows into fingerprints.
- **Evidence:** auth-coverage-differential and email-dmarc-weak have `target_url` `https://app.nexusline.io/` in 186cadd4 and `https://app.nexusline.io` in 97207cde. Their fingerprints differ, so triage verdicts and suppression rules don't carry over. The diff patch normalises URLs for the diff only. The crawlers' `visited` sets also use raw strings.
- **Fix direction:** Canonicalise `seed_url` when the scan is created.

### V22 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/worker/main.py:70 (state on the target, and across scans)
- **Mechanism:**
  - Pacing is per scan, while a worker runs 4 scans at once, so parallel scans of one host add up.
  - Cloudflare and rate-limiter state, app data and the CVE intel feed all change between runs.
- **Evidence:** f58ef8dc started 77 s after 6a85360e ended and was the only one of the four to get holds.
- **Fix direction:** A per-host pacer shared across scans, and record the intel feed version in the result.

### V23 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/detection/checks/sqli.py:192-193 (low)
- **Mechanism:**
  - Random uuid4 markers per probe (also command_injection.py:83-84, crlf, css, hpp…) mean different payload bytes and evidence each run; fingerprints are unaffected.
  - `_finalize` (orchestrator.py:454-464) keeps the first of equal-confidence findings, so which evidence is shown depends on order.
- **Fix direction:** Derive markers from the scan id, input key and check.

### V24 — /Users/tahseenkhan/Documents/Ahsanbhai/Dast/scanner/scope/egress.py:63,110-124,187 (low)
- **Mechanism:** The DNS pin cache is per process with no TTL and picks the lowest IP. The browser resolves separately, so the engine and browser can hit different edge IPs, and a worker restart can change the pin.
- **Fix direction:** Add a TTL and log the pinned IP per scan.

## (a) Why ab0681f2 ran about 61 minutes
1. `.env:7` sets `DAST_SCAN_TIMEOUT_SECONDS=3600` (the worker env confirms it). The 1800 s is only the code default, as documented in docker-compose.yml:72-76.
2. The 3600 s deadline starts after login and crawl (api/state.py:3164-3169):
   - start 17:19:42, browser login 17:19:48, crawl about 17:19:49–17:20:05 (26 pages at 400 ms each);
   - so the deadline fell at about 18:20:05.
3. The last probe got past the governor at 18:19:39. It then sat out the 60 s `Retry-After` hold and was sent at about 18:20:39; the next send hit the deadline and stopped the scan.
4. The ungoverned post-pass steps (TLS config on :443, the anonymous replay of 15 endpoints) ran from 18:20:39 to 18:20:46.

Total: 61:04. About 54 of those minutes were holds from the scanner's own oversized probes (V1).

## (b) Ranked by impact
1. **V1** `Retry-After` hold on 520s: about 90% of the budget.
2. **V2** crawl settle race: 26 vs 2 pages.
3. **V3** pass order: the long scan lost 3 issue types and reverify never ran.
4. **V6** a collapsed "completed" scan diffs as fixes, with no cross-scan coverage check.
5. **V4** throttled responses scored as real: false positives and negatives.
6. **V5** per-page duplication: 52 of 82 findings.
7. **V7** order-dependent subsets under the deadline and caps.
8. **V9 and V10** whole-scan loss: job-timeout arithmetic, and the hard stop discarding findings.
9. **V11** no WAF detection in browser mode.
10. **V13** DOM checks run unauthenticated.
11. **V8** timing measurements include scanner sleeps.
12. **V16, V14, V12** session expiry, login fill race, browser-crawl exclusions.
13. **V17–V19** silent errors and truncation.
14. **V20–V24, V15.**

## (c) Proposed reproducibility test
**Fixture:** a local SPA that mimics GRC.
- `/` is a JS-rendered login page. `/dashboard` shows "Loading…" until `GET /api/me` and `GET /api/modules` return, with latency L, then draws N links. Each linked page fires one XHR with query parameters.
- One page polls forever.
- A request line over 8 KB answers 520 with `Retry-After: 60`, and a 429 limiter is configurable.
- `security.txt` is missing and an admin path exists, so site-pass findings are observable.
- Patch `engine._sleep` so holds are counted but take no wall time.

**Matrix:** L ∈ {0, 700 ms, 3 s, 7 s}, 3 runs each, plus one run with a tiny `DAST_SCAN_TIMEOUT_SECONDS`.

**Compare for each run:**
- the `urls_visited` set, `pages_crawled` and `links_found`;
- the set of input keys (method, endpoint, location, name);
- the set of finding `diff_key`s, not counts;
- `stop_reason`, backoff events and seconds slept, `requests_sent`, `passes_completed` and `inputs_tested` (the last two are new fields to add).

**Assert:**
- Runs at the same L give identical sets.
- For L under the cap, sets equal the L=0 reference. Otherwise a coverage warning is present and the diff shows 0 "fixed".
- A 520 with `Retry-After` causes no hold.
- A time-stopped run still has its site-pass findings, or explicitly reports that the site pass was skipped.
- The job timeout always exceeds the worst-case total.

**Live canary on nexusline (with permission):** make it a saved target, not a quickscan, so the config is guaranteed identical. Run twice back to back and twice an hour apart. Set-diff the finding keys (`check_id`, normalised `target_url`, `param`, `location`) and the input keys (`url`, `method`, `location`, `name`) with SQL, and compare `pages_crawled`, `links_found`, `backoff_events` and `stop_reason`. Any drop must coincide with a warning.

Queries that reproduce this audit's evidence:

```sql
select left(scan_id,8), check_id, count(*) from findings
 where scan_id in (select id from scans where target ilike '%nexusline%') group by 1,2 order by 2,1;
select left(scan_id,8), location, count(*) from injectable_inputs
 where scan_id in (select id from scans where target ilike '%nexusline%') group by 1,2;
select target_url, param, transaction->>'status_code', transaction->'response_headers'->>'retry-after'
 from findings where check_id='malformed-input-handling' and scan_id like 'ab0681f2%';
```
