# Fix progress

Measured with `tests/test_hostile_env.py` (testing-plan layer 1): a hardened clean app
behind each responder that broke the NexusLine scan. Any finding there is a false
positive by construction. Real detection is guarded by `benchmark/` (1.000) and by
true-positive tests that the same environments must not hide a real exposure.

| environment | false findings before | after |
|---|--:|--:|
| plain clean app (control) | 0 | 0 |
| CDN edge errors (Cloudflare 520 + Retry-After) | 0* | 0 |
| rate limiter, every 3rd request | 3 | 0 |
| rate limiter, every 2nd request | 6 | 0 |
| WAF block page | 2 (High) | 0 |
| site-wide bot challenge | 10 | 0 |
| catch-all SPA shell | 1 | 0 |
| soft-404 that echoes the path, upload rejected | 1 (**Critical**) | 0 |
| login wall (sign-in page for every route) | 13 (incl. High) | 0 |
| **total** | **36** | **0** |

\* Already 0 because of the earlier malformed-input patch; at HEAD that check reported
the 520s as application errors (27 on NexusLine).

## Done

**Phase 0 — safety**
- user enumeration moved behind the destructive-checks switch; reports now list every
  destructive check that was skipped; the false "OTP brute-forcing IS tested" note fixed.
- login bursts (default credentials, user enumeration, weak lockout, OTP) stop at the
  first lockout/throttle and never read a lockout page as success.
- cache poisoning probes only through a per-probe cache-buster, refuses when the buster
  would not isolate the request, and confirms by re-fetch.

**Phase 1 — who answered (RC1), first parts of RC2**
- `detection/responder.py`: one classifier for every response — application, throttled,
  CDN error page, bot challenge, WAF block — plus catch-all detection.
- Applied to: the passive pass (all passive checks at once), the shared boolean
  differential, LDAP, malformed input, file-upload retrieval, admin-path discovery,
  sensitive files, security.txt, DNS rebinding, and the login-burst helper.
- Engine: `Retry-After` and backoff only on 429/503. A CDN 520 no longer pauses the scan
  (the ~54-minute sleep); it is counted and reported as "answered by the CDN's error page".
- Executor: timings use time on the wire, not time including the scanner's own pauses.

**Phase 1b — lost probes, and comparisons against responses the app did not give**
- `detection/retry.py`: a probe refused with 429/503 is sent once more (after the wait
  the engine already honours) and, if still refused, counted against the check that
  lost it. Applies to every check pass, the API baseline, re-verification, the second
  identity, the anonymous caller and the crawler. Stops retrying after 10 refused
  retries in a row (a hard block), re-arms on the next success.
- The six checks whose finding *is* "no throttling" (missing rate limit, weak lockout,
  OTP, password-reset rate limit, default credentials, user enumeration) declare
  `observes_throttling` and get the raw prober: a retry would hide the limiter from
  them. Guarded by a test that fails if any of them loses the flag.
- Report: "N probes still refused after a retry, lost by: sql-injection (9), …" and
  "N crawl pages refused", instead of "results may be incomplete". When every refusal
  was recovered it says coverage is complete.
- Re-verification: a throttled replay is recorded as a replay error, not "not
  reproduced" (it demoted real Highs). API coverage: new `refused` status (a 429
  baseline used to read as TESTED, a WAF 403 as "needs credentials").
- Classifier: throttle and generic WAF phrases count only on 4xx/5xx. On a 200 they
  matched SPA i18n strings ("please try again later") and pricing pages, and every
  passive check skipped those pages. F5's 200 rejection page still counts.
- Gated on "the application answered": SQL injection (baseline, error confirmation,
  boolean pair, time control), IDOR, authorization bypass (also: a WAF 403 is not an
  access rule; a variant landing on the SPA shell is not a bypass), vertical privilege
  escalation (also: equal SPA shells are not escalation), business logic (numeric and
  coupon reuse).
- Check defects the new destructive sweep exposed:
  - OTP brute force matched `token`, so the hidden `csrf_token` of any login form was
    the "OTP field": ten wrong "codes", no throttle, **High** finding. Now only fields
    a person types into, never anti-forgery/nonce/state fields.
  - Weak lockout compared raw bodies, so a fresh CSRF token per render made every
    response "different": it could never fire on apps that do CSRF correctly.
  - Admin discovery listed `/login`, `/dashboard`, `/portal`: a Low "administrative
    login interface exposed" on nearly every app. Those paths now count only when the
    page's title or headings call it administrative.

| new environment / sweep | false findings before | after |
|---|--:|--:|
| limiter refusing everything (`rate-limited-always`) | 1 (**High** SQLi) | 0 |
| limiter refusing each first attempt | 0 (but the exposed `.env` was missed) | 0, `.env` found |
| destructive checks across all 11 environments | OTP **High** on the login wall | 0 |
| auth app behind a limiter, destructive | 0* | 0 |

\* 0 only because nothing retried yet; with the retry and no opt-out it was 3
(missing rate limiting, weak lockout, password-reset rate limit).

**Phase 1c — evidence a page could carry without the app doing anything**

Three classes, each fixed at a shared helper and tested with the shape that fired
(every new test fails against the previous code):

- *Fixed oracles* (`detection/checks/_arith.py`). SSTI and PHP/JS code injection
  looked for 191*7 = 1337 and 193*7 = 1351; the harness's SPA shell, given
  content-hashed chunk names `app-9f1337ab.js` / `main-c1351e0d.js`, produced 2
  Critical + 1 High. Each probe now multiplies two random operands (8–9 digit
  product, under 2**31), the second round goes through the template that worked, the
  response must be the application's, and a locale-grouped product (Freemarker's
  `276,257,763`) still counts and replays. ASPX cookieless XSS now needs its random
  marker to survive, not just the well-known needle.
- *"Signed in" / "registered" / "served the resource" read off a body*
  (`detection/signed_in.py`). Logout-not-invalidated read a JSON 401, an SPA shell
  or a 429 as "still signed in", and reported a session it never logged out of when
  no logout path existed (or `/logout` was the catch-all). It now needs the replay to
  match the pre-logout page and differ from an anonymous fetch, and a logout endpoint
  that is not the catch-all. Registration counted any 2xx without a password field,
  and any redirect, as an account created: it now needs a success phrase the sign-up
  page did not already carry, or a redirect away from the form that is not an error.
  API auth not enforced (9.8, verified) counted an SPA shell, a sign-in page, or HTML
  where the API answers JSON; its replay "proof" was the string `200`, replayed with
  the scan's credentials, and is gone. API version siblings compared the control
  byte-for-byte, which a per-request nonce defeats; now by status and size.
- *A reflection read as execution or acceptance* (`xss_context.context_at`).
  Reflected XSS matched a break-out anywhere in any response (a validator's JSON 400,
  a WAF page, an inert HTML comment); it must now land in the context it was built for,
  in HTML, from the application. Stored XSS: same gates on the sink page, which is now
  attached and replays. CSS injection must survive inside the `<style>` block, not in
  a `<p>`. Mass assignment and read-only-field-writable took a 422 quoting the field,
  or an endpoint echoing its request, as binding: they need a 2xx, and a control field
  no model has must not come back. Mail header injection skips validation re-renders.

Found by the full suite: email SPF/DMARC read a failed DNS lookup as "no record"
(RC8). `recon/email_security._resolve_txt` returned an empty list for a timeout, an
unreachable nameserver or no network, so a domain with both records got "No SPF
record" and "No DMARC record" (Low, 0.9) whenever DNS was slow; its timeout was also
set on a resolver it never used. Now NXDOMAIN/NoAnswer means absent, anything else
means unknown: that half is not judged and the report says SPF/DMARC was not
assessed. The suite stubs the lookup (tests/conftest.py), which also makes
test_api_siem deterministic: it was the "flaky" test, failing whenever DNS was down.

Subdomain takeover (2026-11-13): it reported High when the home page contained a
provider's "unclaimed" phrase, and five of the sixteen ("Repository not found", "No
such app", "project not found", "Help Center Closed", "Sorry, this page is no longer
available.") are things applications say. Its evidence claimed a dangling DNS record
it never looked up. It now needs the host's CNAME chain to point at that provider
(`recon/dns_records.resolve_cname_chain`, passed in as `resolve_cname`): High when it
does, nothing when the host resolves elsewhere, Low "DNS not checked" when the lookup
failed. Apex domains dangling through A/ALIAS records are not covered.

Not changed: the scan's own form login still treats "no password field" as logged
in (scanner/http_engine/auth.py `_judge`). That decides whether a scan is really
authenticated, a coverage question for phase 5, not a false finding.

Out-of-band attribution (2026-11-13, `detection/checks/_oob.py`). A callback proves
a server-side fetch and nothing more, but four checks each read their own callback as
proof of a specific sink. One URL-fetching sink, run through the four checks, gave
**four** findings: SSRF plus three Criticals (remote file inclusion, command injection,
SQL injection). Now it gives one SSRF.
- Command injection: the fetch command sets a per-probe nonce as its User-Agent
  (`curl -A`, `wget -U`). Only a callback carrying the nonce counts; an app fetching
  the URL sends its own client's User-Agent.
- SQL injection (OOB): the token is joined to the collaborator base by SQL
  concatenation (or the shell in `COPY…TO PROGRAM`), never written as one URL, so a
  URL fetcher lifting a URL from the parameter reaches the base without the token.
  The title says "a SQL context", not "the database".
- Remote file inclusion: an HTTP callback cannot separate inclusion from a fetch, so
  the finding claims the fetch.
- `reconcile_oob` (called from the orchestrator's `_finalize`): per injection point,
  findings with sink-specific proof are kept; bare fetches collapse to one, SSRF
  first.
- The four copies of the poll loop (five with XXE) are one `await_callback`.
Not changed: the poll window is still about 0.5 s and late callbacks are not
attributed (scan-reproducibility V20, a phase 5 item). Severity of the fetch-only
RFI finding is left to phase 2's per-branch CVSS.

Login-burst furniture (2026-11-13, `detection/checks/_login_probe.py`). The four
burst checks (default credentials, user enumeration, weak lockout, OTP) stopped on a
throttle/lockout *phrase* ("too many attempts", "try again later") on any status. A
normal login or OTP page that inlines those phrases in its own help text or bundle
then looked throttled from the first response, so every check aborted and reported
nothing — a false negative that hid a genuinely missing control on exactly the pages
that mention rate limiting. Now a phrase counts only when it is **new** relative to
the first (baseline) response, compared as a set of surface phrases (`throttle_phrases`
in responder, `body_phrase_emerged` for a check's own regex) so a page's own
"attempts remaining" does not mask a "locked" that shows up mid-burst. Status/header
refusals (429/503/Retry-After, WAF, bot challenge, 403+lockout) still stop the burst
on their own, from any point — `is_refusal_response`. Default-credentials rejects its
baseline only on a real refusal, not on a furniture phrase. Tests:
tests/test_login_burst_furniture.py (four furniture FNs that fail against HEAD, plus
emerging-throttle cases that still stop).

**Phase 2c — aggregation and the dedup key (RC7)** (2026-11-13,
`detection/aggregation.py`). The key `(check_id, target_url, param, location)` was
wrong both ways: a host-wide condition was one finding per page (a 26-page crawl of a
site missing six headers: 52 findings, the NexusLine count), and distinct things one
check found at one URL collapsed into the most confident (Apache + OpenSSL + PHP kept
only Apache; two JWT weaknesses, two secret kinds, Unix + Windows paths, CSP
directives kept one).
- `normalize()` in the orchestrator's `_finalize`: security-headers split per missing
  header; a `subject` for multi-finding checks (component+version, directive, cookie
  attributes, CORS behaviour, or the branch's fixed title), joining the key only when
  set so no other fingerprint changes; host-level findings merged to one per host and
  subject (target `scheme://host/`, pages in `affected_urls`). Same crawl: 7 findings.
- `findings.subject` is stored (migration c18062792150). Old scans are not rewritten;
  every fingerprint consumer handles both shapes. Triage carries a verdict only when
  all replaced fingerprints agree, and only from the instance the old key kept (a
  revealed PHP finding does not inherit Apache's verdict). Diff and "seen before"
  normalize both sides. Retest refetches the proving page and compares both shapes:
  it used to close a host-level finding still on every page as **fixed**. Suppression
  rules: host-wide when made from a host-level finding; an older path rule hides one
  only if every affected page matches. Issue list, drill-down, rules and tickets find a
  fingerprint in either shape.

**Phase 3 — per-check defects, by class** (2026-11-13). Of 58 defective ids, those
not already fixed in phases 1–2c are grouped by shared cause and fixed class by class.
- *Class 1 — correct configuration reported as a finding.* missing-x-xss-protection
  and missing-feature-policy removed with the legacy-headers check (the clean-app
  fixtures set `x-xss-protection: 0` only to keep it quiet). access-by-ip removed:
  it fired on scanning by IP. insecure-cookie judged the merged Set-Cookie header, so
  one cookie's flags covered the others; now per cookie, named, CWE 614/1004/1275 by
  what is missing (`scanner.transport.set_cookies` / `cookie_parts` for every check).
  dangerous-http-methods: app 2xx only, verbs both OPTIONS answers list, "advertised",
  LOW 3.7. permissive-cross-domain-policy: INFO, like flash-content-present.
- *Class 2 — CSP read without the browser's rules.* Governing directive with
  default-src fallback; 'unsafe-inline' ignored beside a nonce, hash or (scripts)
  'strict-dynamic'; host/scheme sources ignored under 'strict-dynamic'; several
  policies must all allow; inline styles titled apart; data: in style-src not "any
  origin". New: missing base-uri, only where scripts are trusted by nonce or
  'strict-dynamic'. Google's recommended strict CSP is no longer flagged.
- *Class 3 — body patterns read where they match* (`checks/_reader_text.py`).
  Error markers and paths read the text a person sees (no scripts, styles, comments
  or attribute values; JS/CSS/binary bodies not read); PHP "Warning:" needs PHP's
  "on line N" tail; paths need a left boundary, /etc/ dropped. Internal IPs: octets
  validated, version contexts excluded, response headers read too (the whole body
  still, since an internal address in an inline config is the leak). Mixed content:
  only elements that load something; an http URL that redirects to https is not
  "insecure access". Secrets: the scanner's own token echoed back is excluded; Maps
  browser keys and Supabase anon keys are public-by-design LOW (a bare AIza key stays
  HIGH: it may be a Gemini or server key); an AWS key *ID* is MEDIUM with the secret
  key detected separately; "logo@2x.png" is not an email; evidence carries a masked
  sample. **Not yet covered by its own regression tests** (writing them was stopped
  twice by the assistant's safety filter); the existing 159 tests for these checks
  and the full suite pass.

**Phase 4 — reports** (2026-11-13).
- *4c — mappings (R16, R28, R29).* Every emitted web CWE has an OWASP Top 10
  category (from OWASP's 2021 lists; deviations commented: CWE-269 in A01), the shared
  groups carry the same CWEs into PCI DSS / SOC 2 / HIPAA / GDPR / API Top 10, and
  STRIDE covers the eleven that read "Not determined". The audit's #1 case is
  tested: authorization bypass + vertical privilege escalation make A01 a gap, not
  "No issues observed". Mass assignment is API3:2023 (was API6). The coverage note has
  no CWE, OWASP category or CVSS impact (it was CWE-200 / A01 / 5.3: PCI, SOC2 and
  GDPR gaps). `tests/_emitted.py` reads every emitted CWE and id from the source;
  `tests/test_mapping_coverage.py` fails on an unmapped one or a dead control CWE.
- *4d — attestation snapshot (R32, R19).* The scope rules and authorizations covering
  the target are recorded when the scan starts (`scans.attestation`); the HTML,
  compliance, JSON and CLI reports print that record and when it was taken. A scan
  from before says "Not recorded at scan time". The CLI no longer lists every
  target's grants.
- *4e — incomplete scans never read clean (R18, R34, R36, R6, R37).* One rule,
  `reports/completeness.py` `scan_completeness(status, result)`: failed, refused,
  running, stopped/cancelled or any stop_reason, session lost, target unreachable →
  not complete, with a one-sentence reason. The result now records `session_lost` and
  `unreachable` as fields (older records are read from the warning / note text). Every
  surface that decided "clean" reads it: HTML posture "Incomplete" (no meter mark),
  banner on every shortfall (was stop_reason only; no longer vouches "findings are
  genuine"), analysis text, empty report "Verified —" (was 100%), HTML compliance cards
  "Not assessed"; executive posture "incomplete" / headline / not-covered line; the
  compliance report marks every control without findings "not assessed" and reads
  "Scan incomplete", and a light profile no longer counts as an active assessment;
  JUnit drops the passing case and adds an `<error>` case; SARIF
  executionSuccessful + an error notification; JSON and compliance JSON carry
  `completeness`; the e-mail summary and subject; Slack/Teams/webhook "ended before
  completing"; the API's ScanOut and target last-scan carry `completeness`, so the
  dashboard shows "incomplete" not "clean" and the scan page warns on every shortfall.
  CI (decided 2026-11-13: a partial scan fails the build): `dast-scan` (local and
  remote) and novascan_ci.py exit 3 for an incomplete scan when the gate did not trip
  (1 still wins), after writing/downloading its reports; `--allow-partial` restores
  0/1 with a warning. Local `dast-scan` now writes a stopped scan's reports (it exited
  before writing them).
  The diff uses the same rule (a session-lost scan marks nothing fixed), and the brief,
  e-mail and dashboard count "not re-tested" and "severity up" — never "Nothing
  changed" over them. `tests/test_scan_completeness.py`, plus exit-code tests in
  test_cli, test_cli_remote and test_ci_client (all fail against HEAD).
- *4f — triage applied everywhere (R12, R13, R41).* One rule, `reports/triage.py`
  `closed_status`: false_positive and accepted_risk close a finding; fixed closes it
  only when the verdict post-dates the scan (fixed before, still observed = regressed,
  open). `ScanReport.summary()` / `findings_sorted()` / compliance now read open
  findings only; `closed_findings` / `triaged_out()` keep the rest visible. HTML: totals,
  posture and charts exclude them, a "Closed by triage" panel lists them with the
  note; brief and HTML totals now agree; compliance maps them to no control and says
  how many; SARIF carries them with `suppressions` (external/accepted + verdict);
  JUnit `<skipped>` (an all-closed scan passes); JSON lists all with
  `excluded_by_triage` and a `triaged_out` count; the e-mail counts the attached
  report's totals (was the scan-time count). Trend: a false positive is `dismissed`,
  never `fixed`. Campaign roll-ups read partial when a member scan did not complete
  (4e's rule had missed them: status was "completed" whenever none was running).
  `tests/test_triage_in_reports.py` (13; 12 fail against HEAD) + an e-mail test.

**Phase 2a — finding kind** (2026-11-15; classification by market standard, on the
product owner's instruction: Burp/ZAP "Information", Invicti "Best Practice").
`detection/taxonomy.py` classifies all 122 emitted ids as vulnerability (direct
impact), hardening (missing defence, disclosure without direct impact, policy and
resilience, mail hygiene) or note (coverage note, security.txt, robots.txt, Flash,
cross-domain policy); any finding emitted at INFO severity is a note (every INFO branch
in the code is informational). `Finding.kind` is derived, so stored findings have it
with no migration; a note's CVSS is forced to no impact (security.txt was 5.3). Notes
never set the HTML posture, the OWASP chart or the HTML compliance panel (R14, R15),
map to no compliance control (R17), never lead or count as open issues in the brief
(R9, R10), sit at the bottom of priority, and are passing JUnit cases (R40). JSON, the
findings API and the issue list carry `kind`. Guardrails: every emitted id classified,
no dead ids, one kind per id. `tests/test_finding_kind.py` (12; the 7 surface tests fail
against HEAD). Policy docs now say CI fails a partial scan by default.
- *4g — MITRE and mobile mappings (R27, R43).* `reports/mitre.py`: an explicit ATT&CK
  entry for every emitted id (from the audit's corrected column, extended to all 122),
  replacing the first-substring match with its T1595/T1592 fallback; notes and
  defence-in-depth headers map to none and the report says "None applies"; JSON
  carries `mitre_attack`. STRIDE covers the six mobile CWEs (250, 489, 530, 732, 798,
  926); the mobile section is "MASVS findings", stating that a category without
  findings is not a passed control. Guardrails: every emitted id has a MITRE entry, no
  dead entries, every technique named; every mobile CWE has STRIDE and MASVS entries.

**Phase 5 — scan execution** (2026-11-15).
- *5a — passes share the deadline (V3, V7, V9, V10).* `detection/passes.py`. Order is
  passive → site → flow → active → account (the site checks that burst logins or
  create accounts, last because they can lock the scan's account or trip a limiter).
  Passive/site/flow may use 15/10/25 % of the engine's time on their first turn, the
  active sweep the rest less a 10 % account reserve, and the engine stops 5 % (≤300 s)
  short of the deadline so re-verification still runs. A pass that used its share
  resumes from its unit in a catch-up round, so a scan with time to spare finishes
  everything; a check that swallows the stop is not counted done. Inputs are tested
  breadth-first in canonical order (shallow endpoints first, headers last), and the
  header budget picks endpoints canonically, so a deadline or a cap cuts the same
  subset every run. The result carries `passes` (state, done/total per pass),
  `inputs_tested`/`inputs_total`/`inputs_capped`; a stopped scan's completeness
  reason names what it did not finish. A hard stop keeps the findings so far (it set
  `findings = []`), a queue-level kill saves them (it saved none), and the job timeout
  covers crawl + probing + hard stop + post-scan (it was scan + 600).
  `tests/test_pass_schedule.py` (11; 10 fail against HEAD).

- *5b — "fixed" only where the scan re-tested it; silent losses reported (V6,
  V17-V19).* `reports/comparability.py`. A completed scan that tested less than its
  baseline can no longer call the missing findings fixed: a narrower configuration
  (passive only, light profile, no destructive checks, not signed in, the other site
  type) puts every one in "not re-tested"; otherwise a finding is fixed only if this
  scan tested its page (the result now keeps `endpoints_tested`) and, when the
  baseline tested its input, that input; a post-scan finding only if that step ran
  without error. Pages or inputs under half the baseline's raise a coverage warning
  on the scan and appear on the diff (and, for a scan from before endpoints were
  kept, make it not comparable). The post-scan steps (TLS, smuggling, mail DNS, cloud
  storage, WebSocket, fixation, logout, auth coverage) share a 480 s budget and an
  error or timeout in one is "not assessed" in the coverage warnings, never silent;
  a scope violation still propagates. The crawlers count pages that failed to load
  and in-scope pages left queued at the page limit, both warned about.
  `tests/test_scan_comparability.py` (13; all fail against HEAD).

- *5c — browser mode sees the same app run to run (V2, V11-V16).* One wait for every
  browser surface (crawl, login, DOM renderer): network idle, then until links,
  fields and text stop changing between two samples and nothing says "Loading", up
  to 10 s (an app shell that drew its links 1.5 s after load read as 0 links). The
  WAF challenge check runs on the first rendered page (never set in browser mode). A
  sign-out link is never followed (the exclusion applied to forms only), and record
  pages collapse by template as in the static crawler. The DOM checks (DOM XSS,
  client storage, postMessage) render inside the scan's session through the
  crawler's own `open_session_context` (each probe opened a signed-out browser).
  The browser login reads every field back after filling and refills any the page
  reset. Headers the app sent during the crawl win over the login-time ones. A form
  or browser login is renewed every 25 min (`DAST_SESSION_REFRESH_SECONDS`), never
  for a session someone else logged into, and the result reports
  `session_renewals`. `tests/test_browser_mode.py` (7, real Chromium; all fail
  before).
- *5d — cross-scan stability (V20-V22, V24).* Each OOB check files a probe whose
  callback had not arrived in its poll window; the engine polls them all once more
  at the end of the scan (`DAST_OAST_SWEEP_WAIT_SECONDS`, default 5) and reports a
  late callback with `late_callback`. The seed is stored canonical (`canonical_url`,
  the diff's rule moved to scanner/inputs.py). Pacing is per host across every
  engine on the loop, not per scan. The DNS cache expires (`DAST_DNS_CACHE_SECONDS`,
  default 300; pinning still picks only permitted addresses) and the result records
  `pinned_addresses`. V23 (random markers) left as is: markers fixed per scan
  would still differ across scans, and predictable markers weaken detection; which
  equal-confidence evidence is kept is already deterministic since 5a's ordering.
  `tests/test_scan_determinism.py` (6; 5 fail before, 1 guard).

**Phase 2b — provenance** (2026-11-15). `detection/provenance.py` classifies all 122
ids as confirmed (the target demonstrated it), observed (read directly from what it
sends or publishes) or inferred (timing, response differences, a control that did
not appear, a version matched to advisories); a time-based or boolean branch and a
"Possible …" title lower it to inferred, a note is observed, an unlisted id is
inferred. `Finding.provenance` is derived. The HTML lead says "was confirmed" only
when it was ("was observed", "is indicated … confirm it by hand"), DNS/TLS findings
name the host instead of "GET https://…" (R23); a finding without a request says
what its proof is by provenance, and transport findings by check (R24); the
reproduction "Expected" line fits the proof (timing, differential, absence) (R25);
the brief counts what needs a person instead of the `verified` share (R5). JSON,
the findings API and the issue list carry `provenance`.
`tests/test_finding_provenance.py` (10; 6 fail against HEAD, 4 registry guards).

**Phase 2c — CVSS agrees with severity, per finding** (2026-11-15; ratings by market
standard on the product owner's instruction). Severity stays the operative rating
(`--fail-on`, triage); CVSS is scored per finding in the same NVD band.
`detection/scoring.py` calibrates in `Finding.__post_init__`, so every path is covered,
stored findings included: a vector that fits the severity is kept; a branch at another
severity takes `_BY_BRANCH[(id, severity)]`; `RATED_APART` lists the only ids whose Risk
Level differs on purpose, with the reason the report prints (cross-site scripting,
including AI output written as HTML: FIRST scores reflected XSS 6.1, Burp/ZAP/Invicti
rate it High). Class vectors corrected to their severity with new presets in
`detection/cvss.py` (each records its rationale): disclosure Low 3.7
(`MINOR_EXPOSURE`), hardening 3.1 (`WEAK_HARDENING` now AC:H), credential-attack
enablers 4.8 (lockout, password policy, registration, reset abuse; they were C:H/I:H
7.4), data-store injection 8.2 (LDAP/XPath/NoSQL/GraphQL), SSTI 8.2 (evaluation, not
execution), OTP without a limit 7.4 with no availability impact, reset-link poisoning
6.8 (was a 9.8 bypass), CORS by branch (credentialed 7.4, uncredentialed 4.7, wildcard
3.4), cleartext WebSocket 4.8, untrusted certificate 3.1, mail spoofing 3.4, session
fixation/logout reuse 4.8. One weakness, one rating: in-band SQL injection is Critical
like the out-of-band route, and a cracked JWT secret is Critical like an unverified
signature. The HTML cell prints the recorded reason for a rated-apart id; the
"CVSS rates this class … in the abstract" sentence no longer appears for calibrated
findings. The GraphQL check's positional ids (`graphql-field-suggestion`,
`graphql-batching`) were invisible to the id extractor and so missing from every
registry; `tests/_emitted.py` now reads ids passed positionally to a helper's
`check_id` parameter, and both are classified (kind, provenance, MITRE, executive) with
vectors of their own. The AI-feature branches are built under their own id instead of
relabelled afterwards. Guards: `tests/test_cvss_calibration.py` (every registered
check, every literal branch read from the source by `emitted_branches()`, every branch
vector in band, no dead entries, exceptions only where the bands differ; 48 of 90 fail
against HEAD), the class test in test_severity_cvss_consistency tightened from "one band
apart" to the same band, and an autouse guard in tests/conftest.py that fails any test
in which the scanner produced a finding whose score contradicts its severity.

**Phase 2d — observed at the edge or the application (RC8)** (2026-11-15).
`detection/attribution.py`: when the stack detector (or the finding's own response
headers) finds a CDN in front of the host, TLS, untrusted-certificate, smuggling and
cache-poisoning findings record `observed_at: edge` and the CDN's name; a finding read
from a response is `application` (edge-written responses were already refused by the
responder classifier); DNS/mail and request-sequence findings stay unstated. Only the
evidence changes, so titles, targets and fingerprints are unchanged. Applied once in
run_scan after stack detection; the HTML lead says the edge was observed and the origin
was not tested, with an "Observed at" row; JSON, the findings API and the issue list
carry `observed_at`. `tests/test_observed_at.py` (8; 7 fail against HEAD, one an
end-to-end scan behind a Cloudflare-fronted seed).

**Phase 3 (rest)** (2026-11-15).
- *Class 4 — session cookies by name substring.* `scanner/session_cookie.py`: framework
  names exactly (and their prefixes), otherwise a session word as a whole word and none
  that marks another purpose (CSRF, OAuth flow state, CDN/bot, load balancer,
  analytics). The fixation and logout probes matched `auth|token|sess|sid` anywhere, so
  a CSRF cookie surviving login was fixation; the hygiene checks' exact list missed
  `_app_session` and next-auth. `tests/test_session_cookie_names.py`; the fixation test
  that asserted `csrf_token` counts was correcting the wrong way and now asserts it
  does not.
- *Class 5 — timing cohorts sampled in sequence.* `detection/checks/_timing.py`:
  samples in alternating pairs with the order swapped each pair, and the gap must hold
  inside every pair. Password-reset timing used to sample one address's group after
  the other's, so latency rising during the run separated them; it is also no longer
  `verified` (timing is inferred). Tests in test_check_password_reset_quality.
- *Class 6 — claims about tests never run.* postMessage: the message now comes from a
  hidden frame on a separate origin (`https://dast-postmessage-origin.invalid`, served
  by the browser, never requested); it was posted by the page itself, so a handler that
  checks `event.origin` still fired (`tests/test_postmessage_origin.py`, real
  Chromium). secret-in-url: the passive pass fetches canonical endpoints, so its query
  branch never ran; `SecretInLinkCheck` reads the crawler's query inputs and the values
  the app's own links carried, value masked (`tests/test_secret_in_link.py`). Cloud
  buckets: the crawlers collect the buckets pages and scripts refer to
  (`scanner/storage_refs.py`), the bucket step probes those too, and only a referenced
  public bucket is High; a public bucket with a guessed name is a note saying ownership
  is not established (`tests/test_bucket_ownership.py`).
- *Class 3 regression tests* — `tests/test_body_patterns.py` (11 cases: error markers,
  PHP's tail, paths, version numbers and octets, header addresses, loading elements,
  the https redirect, the scanner's own credential, the AWS key id, the Maps key, image
  names). Writing them found a miss the class-3 change had introduced: `page_markup`
  dropped `<script>` blocks with their opening tag, so a plain-HTTP `<script src>` was
  never reported as mixed content; the opening tag is now kept.

### Proof run (2026-11-16)

DVWA (signed in, security low) and Juice Shop (browser mode) twice each, and two
public scanner test sites, ginandjuice.shop (PortSwigger) and demo.testfire.net (IBM),
twice each at 5 requests a second. Every report was compared run against run by
fingerprint, and the findings were re-sent by hand against the live target.

Repeatability: DVWA 36 = 36; both public sites identical in both runs (15, 19); Juice
Shop differed by one finding whose URL carried Socket.IO's per-connection `sid`.

Fixed (tests in `tests/test_crawl_reach.py`, `tests/test_password_forms.py`, and the
existing formfill, aggregation, security-header, session-keeper and calibration tests):

- *Browser crawl reach.* Fragments were stripped, so a hash-routed app was one page
  (Juice Shop: 2 pages, 2 endpoints). `crawl_target` keeps `#/route` and `#!/route`.
  Both crawlers dropped a query parameter with a blank value (`parse_qsl`), so Juice
  Shop's own `/rest/products/search?q=` gave no input and its SQL injection was never
  tested; one shared `discovery.query_inputs` keeps them. The browser crawl now reads
  robots.txt and the sitemap as the static crawler does. Result: 20 pages, 60 inputs,
  the SQL injection found (Critical, confirmed by hand).
- *Transport-library ids.* Engine.IO and SignalR polling requests are not inputs (the
  `sid` was read as a session id in the URL), and a WebSocket finding is keyed on
  `ws(s)://host/path` (`websocket.ws_endpoint`), so it is one finding in every scan.
- *Directory listing* was checked at seven fixed folders and missed Express's
  serve-index page; it now also checks the folders robots.txt names and those of
  crawled pages (bounded), with serve-index and Jetty signatures. Juice Shop's `/ftp/`
  and DVWA's `/docs/` and `/vulnerabilities/` are reported.
- *The scan changed the account it tests with.* DVWA's change-password form is GET:
  the crawler submitted it with its fill value in both boxes, and the active pass did
  the same, so the admin password changed and re-login failed. The crawler never
  submits a GET form with a password field, and the fields of a form that sets a
  password (two password fields: change-password, sign-up) are tested only with
  destructive checks on, said in the coverage warning (`inputs.sets_password`).
- *Session reported lost.* The session keeper took any signed-in page with a password
  form for the login page: DVWA's brute-force, CSRF and CAPTCHA exercises read as a
  sign-out 725 times in one scan (logged with a diagnostic wrapper), the three
  re-logins went, and the rest of the scan ran logged out (partial). With the login
  page known, only a form that submits to it says the scan was bounced. A probe that
  sent its own credential (a payload in `PHPSESSID`, a forged bearer token) is also no
  longer read as a sign-out.
- *Score outside its band.* file-upload's Critical branch scored 8.8; the severity was
  assigned to a local variable, which `tests/_emitted.emitted_branches` did not read.
  It now resolves local assignments, found exactly this branch, and the branch scores
  9.8 like command injection.
- *Duplicates and noise.* phpinfo.php was reported by two checks (one kept, with the
  richer evidence); "Missing Content-Type" and the page policies were reported on
  redirects (now only the headers that act on a response: HSTS and Referrer-Policy on
  a redirect, Content-Type and nosniff where there is a body); a private bucket the
  app merely refers to (GitHub's github-cloud) is no note.
- *DOM XSS missed on both apps* (`tests/test_dom_sources.py`, 7; each fails against
  the code before it). The checks that need a browser (DOM XSS, browser storage,
  postMessage) ran only in browser mode, so DVWA (JavaScript rendering off) never
  rendered a page; they now run in every active scan when Playwright is installed
  (about a second per page; `DAST_BROWSER_CHECKS=0` turns them off, and the coverage
  warning says when they did not run). Query payloads were sent fully percent-encoded
  with an `&&` guard, and DVWA's page decodes its URL with `decodeURI`, which keeps
  `%26`, `%3D` and `%2F`: they now go in as a link carries them. Juice Shop's search is
  a box its script turns into `#/search?q=`, linked from nowhere: the browser crawl now
  searches once with each search box, and a hash-route parameter is a DOM source,
  tried first. A payload the server itself wrote (DVWA's reflected-XSS page) is left
  to the reflected check instead of also being called DOM-based.
  Result: Juice Shop `#/search` `q` and DVWA `xss_d` `default` reported (High,
  browser-confirmed).

Found and not fixed:

- ginandjuice.shop's catalog `category` SQL injection is not reported (a quote gives a
  generic 500; true/false conditions change the product list), nor DVWA's blind SQL
  injection page. Left for the product owner to review in the SQL check directly.
- Angular forms the page's script submits (no action, no method) are read as GET forms
  to the current URL: a few useless inputs on `/`, no findings.

### NexusLine scan and the GRC review (2026-11-16)

app.nexusline.io (the product owner's own GRC app; go-ahead given) was scanned signed
in as its demo tenant (browser login, 5 rps, logout, password, MFA and organisation
security settings excluded). The GRC team checked the report against their code: 21 of
28 findings were false, including all 20 High. Each defect below was fixed as a class.

- *A forged Host header never left the scanner.* The IP-pinning transport rewrote
  every request's `Host` to the real name, so DNS rebinding (and the password-reset
  Host-header test) reported any named target as serving the app for any Host:
  NexusLine answers 403, ginandjuice.shop 421. A Host header the request carries is
  now kept; only the address connected to changes (`tests/test_engine_pinning.py`,
  through the real engine and the real check).
- *LDAP injection from two validation errors.* The filter differential compared the
  wildcard and false-clause responses with each other only. NexusLine's id parameters
  answered both with FastAPI's 422 (replayed: "invalid character: found `*` at 36" and
  "invalid length: found 51"), 87% alike, under the 90% cutoff. The wildcard must now
  be answered as the baseline was, with a success (`tests/test_injection_variants.py`,
  the real bodies). NoSQL and XPath already compare against the baseline.
- *PR:N on endpoints that need a login.* After an authenticated scan each finding's
  request is sent once more without credentials, once per endpoint, from a fresh engine
  (`detection/login_required.py`): an auth challenge sets PR:L (the severity follows the
  score when it leaves its band), the app serving it records that a login is not
  needed. The issue list and the brief read their exposure from it.
- *Reports said more than the evidence.* `needs_manual_check` (inferred, or confirmable
  but not confirmed on replay) is now the one rule: the HTML posture, the brief's
  posture and headline, the compliance section, the compliance report (a control with
  only such findings is "to confirm", not a gap) and the priority score rate from the
  rest and name the others "to confirm". "89% verified" and the per-finding "✓
  verified" (a reproduced difference reproduces too) became "Confirmed or observed N
  of M" and confirmed / observed / inferred: confirm by hand, in the report and the UI.
  "These findings are real" is gone from the partial-scan narrative. "Inputs tested"
  showed the inputs the crawl found (333); it is now tested of total (106 of 273), with
  the found count beside it, in the report, the brief and the UI. DNS rebinding moved
  from server-side request forgery to request handling flaws
  (`tests/test_report_claims_nexusline.py`, `tests/test_login_required.py`,
  `tests/test_compliance_report.py`).

Real, for the GRC team: TLS 1.0/1.1 at the Cloudflare edge, a 500 on a NUL byte in
free-text GET filters, CSP `unsafe-inline`, DMARC `p=none`, no security.txt.

### Social Scheduling SaaS scan and its owner's review (2026-11-17)

A local Next.js app (the product owner's, `localhost:3810`, publishing mocked) scanned as
`member@demo.test` with `reviewer@demo.test` as the second identity (the owner account
has MFA). The owner checked all 40 findings against the code and the running app: none
of the 8 High or 2 Medium held. Fixed as classes:

- *A refusal with status 200 read as access.* The settings pages show "Only owners and
  admins can manage the team." to everyone else, with 200; two such pages, one per
  identity, were seven High vertical privilege escalations. `refusal_in_page`
  (`detection/signed_in.py`, visible text only) now stops vertical escalation,
  authorization bypass, IDOR, API-auth-not-enforced and the login-required replay from
  reading one as access.
- *Development server sockets.* Next.js's `/_next/webpack-hmr` was CSWSH (High) and
  ws:// (Medium). Known live-reload sockets (Next.js, webpack-dev-server, Angular CLI,
  LiveReload, BrowserSync; `scanner/websocket.py`) are not tested as the application;
  the coverage warnings say a development build is being served.
- *A JWE called a Python pickle.* Serialization signatures were searched anywhere in a
  value, and three base64 characters turn up by chance in any long token. They now
  match only at the start, where a serialized blob's magic bytes are.
- *One Sign-out form, 19 CSRF findings.* One finding per form (action and fields are
  its subject; host-level, so the pages are listed), and forms the framework defends by
  Origin (Next.js server actions, SvelteKit form actions) are skipped. The finding is
  inferred now: its own note always said a header token or SameSite cookie is invisible.
- *A redirect as "serves any Host".* DNS rebinding needs content: both the real-Host and
  forged-Host answers must be 2xx (the root answered 307 to /login for both).
- *Missed:* `X-Powered-By: Next.js` (no version) is now a note naming the header.

`tests/test_nextjs_false_positives.py` (7), plus the CSRF and Host tests; each fails
against the code before it.

### A third owner's review: a live site's two scans (2026-11-17)

The owner of a site scanned twice (the first stopped at its time limit, the second
completed) checked the report. Three defects were NovaScan's:

- *"14 regressed" beside "no earlier scan to compare against".* The stopped scan was
  no baseline, but the history rule counted every finding it shared as having come
  back. History now says a finding came back only against a finished baseline; with
  none, the latest stopped scan is the comparison, labelled as unfinished (14 unchanged,
  3 new).
- *SRI asked of Google Fonts.* Its CSS differs per browser, so no hash can hold; the
  same is true of loaders their vendors update in place (Maps, Tag Manager, Analytics,
  Stripe.js, reCAPTCHA, Turnstile, hCaptcha, the Facebook pixel, Adobe Fonts). Not
  reported for those.
- *Critical from an Ubuntu banner.* `Apache/2.4.52 (Ubuntu)` was told to "upgrade from
  2.4.52". A banner naming a distribution (Ubuntu, Debian, RHEL and its rebuilds,
  Fedora, Amazon Linux, SUSE) now says fixes may be backported, asks for the installed
  package (`apt list --installed apache2`, `rpm -q --changelog httpd`) against the
  distribution's tracker, and gives the package update as the fix, at lower confidence.

Also: `docker-compose.yml` never passed `DAST_SCAN_REQUEST_BUDGET` to the containers,
so a scan started from the UI could not be given more than 25,000 requests.

### A fourth owner's review: shaheenom.com (2026-11-22)

A Laravel app the owner scanned (partial — stopped at the 3h time limit, 194/239
inputs). Of 36 findings the owner confirmed 15 false positives; six were scanner-side
defect classes, fixed here, each with a teeth-test built from the app's own behaviour:

- *LDAP injection (2 High) on a non-deterministic endpoint.* The balance report
  re-encrypted a field and gained invoices between calls, so the wildcard and false
  payloads — which ran the identical query — produced different pages and "reproduced"
  (both pairs differed). A differential now first proves the endpoint is stable (the
  baseline value reproduces); if two identical requests diverge as much as the payload
  pair, nothing is reported. Shared in `_diff.py` (`reproduces_baseline`), so SQL/NoSQL/
  XPath/LDAP all inherit it.
- *Static CSRF token (11 Medium).* The check fetched a page twice in the *same* session
  and flagged the per-session token as static — a token constant within a session is
  the correct synchronizer-token shape (Laravel). It now compares across *two fresh
  sessions* via a new `FreshSessionProber` (own engine, jar cleared per request); only
  a token identical across independent sessions is global/static. Without a fresh-
  session prober the check stays silent.
- *Predictable session id (Medium).* Same root cause: the "reused" verdict fired because
  the scan reused one session, so the same 40-char Laravel id came back. The id-quality
  check now draws identifiers from fresh sessions; the reused/sequential verdicts hold
  only across independent sessions, else they are suppressed (low-entropy/expiry still
  judged on the single value).
- *Admin path /user/login (Info).* A 401/403 on a generically-named path (`user/login`
  is the `user/{id}` route answering 403 for id="login") was read as a hidden admin
  interface. A bare denial on an ambiguous name is now dropped; only a login form or a
  200 that calls itself administrative counts. Curated admin tools (phpmyadmin,
  wp-admin, adminer) still report on 401/403.
- *XSRF-TOKEN flagged for missing HttpOnly (partly correct).* Laravel/Angular's double-
  submit cookie is read by the page's JS and echoed in a header, so it must not be
  HttpOnly. The cookie check now exempts known double-submit CSRF cookies from HttpOnly
  (Secure/SameSite still apply).
- *Script SRI on a commented-out select2 (partly correct).* The `<script>` was inside an
  HTML comment, so the browser never loads it. SRI and the CSRF form scan now read
  `page_markup()` (comments and script/style contents stripped), not the raw body.

Stands (not touched): TLS 1.0/1.1, missing CSP/HSTS/Permissions-Policy, Secure missing
on session/guest_id cookies, SPF/DMARC, CORS `*`, no security.txt, the real stylesheet/
script SRI, the email exposure, the coverage note, the six unreplayed 500s (robustness).

Not scanner false positives, and out of a dynamic scanner's reach (recorded for the
owner, not fixed in a check): the raw-SQL `keyword` concatenation (SQLi), the Google
service-account key committed to git, the commented-out driver-action permission checks,
the unauthenticated customer-id writes with a hardcoded salt, and the three open
broadcast channels. These need authenticated deep-crawl of specific actions, code
reading, or secret scanning.

Tests: `test_injection_variants.py` (LDAP non-determinism), `test_passive_checks.py`
(SRI in a comment), `test_check_security_headers.py` (XSRF HttpOnly ×3),
`test_check_content_discovery.py` (ambiguous denial; curated tool still reported),
`test_check_session_token_quality.py` (reused-in-one-session suppressed) and
`test_check_api_security.py` (static only across sessions). Each fails against the code
before it.

#### "The authenticated session was lost" on both shaheenom scans' sites

Read from the dev database (no requests to the sites). Neither scan had what the
warning claimed ("a token expired, or re-authentication failed"):

- *shaheenom.com:* the layout's Laravel sign-out form (`POST /logout`, hidden `_token`)
  was an attack input with the page's real token as its value — the crawler never
  followed logout links, but took inputs from a logout *form* (and the browser crawler
  from a logout link's query) — so a baseline probe signed the scan out (renewed once).
  Sign-out URLs are now one predicate (`scanner/session_ending.py`, with Devise's
  `sign_out` and `log_out` added) used by both crawlers' forms and links, a gate on every
  active-pass input and endpoint (`drop_session_ending`, whatever found them), and the
  API baseline (a spec's `GET /logout` is not "read-only").
- *analytics.shaheenom.com:* signed out three times in a 1h42m scan, every re-login
  verified, and the fourth sign-out was not tried: `max_reauths=3` was a lifetime cap.
  The keeper now gives up only when re-login fails, or when it is signed out again
  after 3 renewals within 500 probes (with a 25-login ceiling). A probe still signed
  out straight after a verified re-login marks that endpoint as refusing the session
  (an API wanting a token): one login, not counted, never the scan's loss.
- *The warning* now says which of five ways the session was lost, names the first
  sign-outs (endpoint, answer, the request just before — probes run one at a time),
  and two new notes list endpoints that refuse a signed-in session and sign-out inputs
  left untested.

What signed the analytics scan out is not recorded anywhere (that is what the new
sign-out list is for); its next scan will name it. `tests/test_session_signouts.py`
(9); the keeper, crawler and API-baseline tests each fail against the code before.

### A fifth owner's review: analytics.shaheenom.com, and the evidence gate (2026-11-22)

The owner of the Next.js dashboard checked its 46 findings: the one Critical and all four
Highs were false, 23 Lows were noise. Fixed as classes:

- *LDAP injection (4 High) from a crash.* Evidence read "baseline 200, wildcard 200,
  false 500": the false clause broke a Postgres date cast, and a page against an error
  page was read as a filter differential. Both sides of a differential must now be a
  query that ran — a success or a not-found (`answered_as_query` in `_diff.py`, used by
  LDAP and the shared boolean helper; the helper's case is defensive, not reproduced).
- *Critical from `Apache/2.4.58 (Ubuntu)`.* All 48 upstream CVEs were fixed by Ubuntu
  backports. A distribution build's version match is now a Low "patch level
  unconfirmed" finding listing the CVEs to check against the installed package, with
  the advisories' severity kept as `upstream_worst_severity`.
- *Parameter pollution (23 Low) on `_rsc`.* Next.js echoes the request URL escaped
  (`&amp;`, `\u0026`), which the echo guard only recognised verbatim; it now reads every
  encoding. `_rsc` (and jQuery's `_` timestamp) are framework cache keys, no longer
  inputs at all — 78 of the scan's 337 inputs were `_rsc`.
- *Wording.* A Report-Only CSP is named as such; a 500 that shows no stack trace says so
  and drops the "never expose stack traces" line.

Not reproduced: "a live session cookie in every curl block". Every NovaScan output for
the scan (HTML/PDF, JSON, SARIF, the UI's copy-as-cURL) carries the placeholder or a
4-character masked prefix, and no iron-session value; asked which file was shared.

**The evidence gate.** Across the four owner-labelled reports 93 of 150 findings were
false, and every false High or Critical rested on a difference, a timing or a version
string. The 9 benchmarked checks produced none; all came from the 60 unmeasured. Now a
finding that needs a manual check (`needs_manual_check`) is held at Medium after replay
verification (`gate_by_evidence` in `provenance.py`, applied where a scan stores its
findings, partial scans included), its rating kept as `severity_before_gate`, its CVSS
lowered to agree (`scoring.unconfirmed`: AC:H, then High impacts to Low).
`tests/test_evidence_gate.py` (9); each class test fails against the code before it.
Next, per the analysis: a clean-app precision suite in CI (known-good Next.js,
Laravel, Django, Rails, FastAPI, Express, WordPress), with the owner-labelled findings
as replay fixtures.

### The precision suite (2026-11-22)

`precision/`: four clean apps on their frameworks' own defaults — FastAPI (Starlette
sessions), Django 5.1 (contrib.auth), Laravel 13 + Breeze (nginx + PHP-FPM per the
Laravel docs; every 11.x release is now refused by Composer for security advisories),
Next.js 15 + Auth.js v5 — each with two users, owned records, filters, edit forms and a
JSON API. `python -m precision` builds them (Docker Compose, 127.0.0.1:27320-27323),
scans each signed in with a second identity and every check, and fails on any Medium+
finding; coverage is gated first (signed in, session kept, minimum pages/inputs).
Opt-in pytest gate: `DAST_PRECISION=1 pytest tests/test_precision_suite.py`.

Its first afternoon found six scanner defects, none in the benchmark's 9 checks:

- *The crawler did not follow redirects.* An app whose `/` redirects was crawled as one
  page with no links and reported complete and clean. A redirect's Location is now a
  link through the same scope and sign-out gates, at the page's own depth.
- *A probe's own cookie signed the scan out.* Laravel answers an unreadable session
  cookie with a fresh anonymous one; the client stored it over the scan's, so the next
  request was signed out (3 sign-outs on a clean app — the likeliest cause of
  shaheenom.com's). The executor restores the jar after any probe that sends its own
  cookie or credential.
- *A signed session cookie read as a JWT.* itsdangerous (Starlette/Flask) is
  `base64(json).timestamp.signature`: "JWT without exp", the session's CSRF token printed
  as the header. A JOSE header must name `alg` (`jose_header`, both JWT checks).
- *Vertical privilege escalation between peers.* The second identity was assumed
  lower-privilege (the CLI calls it the IDOR identity), and `/dashboard` is on the
  privileged-path list. Now a path counts only when the app links it for the primary and
  not for the secondary, yet the secondary opens it.
- *The site's own address as an internal IP disclosure* (every page of an app reached
  by IP). The page's own host is excluded.
- *SRI asked of Bunny Fonts*, Laravel's default font CDN (generated CSS, like Google
  Fonts).

Also found and fixed in the apps themselves (they must be clean): a Laravel search
action that 500ed without a query, `php artisan serve` serving `.htaccess`, Auth.js
redirecting to its container address (AUTH_URL), an Edge middleware importing
node:crypto. One true Low stays: the Next.js search page joins a repeated `?q=` as
`A,B`. All four apps pass; precision/RESULTS.md. Full unit suite: 3096 passed.

Then Express 4 (express-session, helmet), Rails 8.1 (the built-in authentication
generator; force_ssl/assume_ssl off for plain http, DATABASE_URL set) and WordPress 7.1
(official image, WP-CLI install). Two more scanner defects:

- *A successful sign-in judged failed.* The login check took any password field for the
  login form; WordPress's profile page ("New password") made a good sign-in read
  "the login page came back again". A page is the login form only if a password form
  on it submits to the login page or the sign-in endpoint (`_shows_login_form`).
- *Rails' sign-out was probed.* Rails 8 signs out with `DELETE /session` (`button_to`,
  `_method=delete`, the page's authenticity token): no sign-out word in the URL, four
  sign-outs in one scan. `input_ends_session` also stops a request that deletes the
  session resource (by method or `_method` override); the sign-in form to the same
  `/session` stays tested.

And app bugs the suite was right about: Express's error handler turned a 413 into a 500;
Ruby 3.4's `Date.iso8601` raises ArgumentError over 128 characters. All seven pass; no
known-true exemption was needed.

### A sixth owner's review: the contracts app on 18.142.229.98 (2026-11-23)

Scan 26b4ad1d ran on the live image built 2026-11-22 16:34 UTC, before this session's
fixes. Of 11 finding classes the owner confirmed 9 (low-risk) and called 2 false:

- *"JWT stored in the browser" (Medium) — the scanner's own token.* A bearer-token scan
  seeds localStorage with its token under 7 guessed keys so a token-in-storage SPA is
  signed in; the client-storage check read them back ("occurrences: 7"). The DOM renderer
  now drops seeded values it reads back unchanged; a key the app overwrote, and what a
  recorded browser session brought, are still the app's. Real-browser test.
- *Parameter pollution ×30.* 18 on `_rsc` (now not an input) and 12 on `tab`/`q`, all
  "both values on the page"; replaying the stored responses through the escaped-echo
  guard (`hpp._echoes_query`) recognises every one as Next.js echoing its URL.

The owner's code review found serious issues no scan was set up to reach — lifecycle
skips approval, any role reads live signing links, self-approval by removing reviewers,
webhook SSRF with the response echoed, rate limits keyed on client X-Forwarded-For.
Built, the gaps a scanner can reach (each with a test that fails without it):

- *A published API definition is used.* After the crawl, each in-scope origin seen
  is asked for a definition at framework defaults (`/openapi.json`, `/v3/api-docs`,
  `/swagger/v1/swagger.json`, ...) plus any definition URL crawled; the first that
  parses feeds the scan through the uploaded-definition path
  (`scanner/importers/discover.py`, `AppState._discovered_definition`). Writes are held
  back unless destructive checks are on (no operator chose them), out-of-scope servers
  dropped, and the report says how many writes waited. On the precision FastAPI app
  (docs now on, as FastAPI defaults): 8 read operations tested, 3 writes held back,
  still no Medium+. `DAST_DISCOVER_API_DEFINITION=0` turns it off.
- *A NUL in a JSON body.* The malformed-input check now covers JSON fields.
- *A bearer token after sign-out.* The logout check captured only cookies; a JSON
  login's token is now captured, sign-out is called the way the API declares it (or a
  common API path, with POST and the token), and the old token is replayed: "Access
  token remains valid after logout", with its remaining lifetime from `exp`.
- *A rate limit keyed on X-Forwarded-For* (destructive checks only): once a burst is
  throttled, five requests each claiming a different documentation-range address must
  go through while the endpoint stays throttled without the header before and after.

## Still open (in order)

1. Proof run, rest: the NexusLine-like fixture SPA run repeatedly.
2. Mobile (deferred by the product owner, 2026-11-15).
