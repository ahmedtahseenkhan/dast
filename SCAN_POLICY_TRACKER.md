# Scan policies, speed and targeting — build tracker

Internal planning document. Not shipped in client bundles (the bundle is an allowlist).

Source: the 2026-12-04 review of Acunetix and Invicti scan profiles, scan policies,
security checks, discovery, predictive risk scoring and authentication docs, compared
with NovaScan. The build order below is the one agreed in that review.

**Standing rule.** Nothing here may reduce detection coverage by default. A setting
that trades coverage for time is opt-in, is recorded on the scan, and the report says
what it left out. See the coverage-over-speed rule in project memory.

Legend: ✅ done · 🔨 in progress · ⬜ not started · ⏸ needs a decision

| # | Item | Status | Notes |
|---|---|---|---|
| 1 | Scan policies generated from check metadata | ✅ | Built and proven on DVWA; full suite at the end |
| 2 | Per-target speed and time settings | ✅ | Tests at once, browser pages, time limit, request budget, live estimate |
| 3 | Retest-open-findings scan mode | ✅ | A real scan of only the open findings' checks, pages and inputs |
| 4 | Attack settings inside a policy | ✅ | Locations, inputs per page, route samples, header endpoints; payload tiers not built |
| 5 | Authentication: verify, TOTP, personas, shared profiles | ✅ | Check sign-in, TOTP, sign-out signals, shared sign-in profiles, personas (up to five other accounts) |
| 6 | Scan time window | ✅ | Waits for the window, stops at close, continues in the next |
| 7 | Discovery workspace plus exposure score | ✅ | Passive for every host; one home-page request for hosts already authorized (decided 2026-12-05) |
| 8 | Changed-pages incremental scan | ✅ | Opt-in "Scan changed pages": full crawl and passive checks, active pass on new or changed pages only; carried findings never called fixed |

---

## 1. Scan policies

**Goal.** An operator picks what a scan tests: everything, a focused class, or exactly
what a compliance framework asks about, and can save their own. The report names the
policy and says which checks it left out, and compliance never calls a control clean
when the policy excluded every check for it.

**Design decisions**

- The existing `profile` field carries the policy id everywhere (scans, saved targets,
  schedules, group scans, CLI, CI client). `deep` and `light` keep their meaning, so
  every stored scan, target and schedule stays valid. The API also accepts `policy`.
- Built-in policies are computed from metadata each check already declares (OWASP
  category, CWEs, risk class, severity, kind), so a new check joins the right
  policies without a hand list.
- Compliance policies are computed from the framework mappings: a check is in the
  PCI policy when it can emit a CWE that a PCI control maps.
- Post-scan steps (TLS, smuggling, mail DNS, cloud storage, WebSocket, session
  fixation, logout, auth-coverage) are catalog entries too, so a focused policy does
  not spend time on them.
- A custom policy stores its enabled checks and the catalog it was saved against.
  With "include new checks" on (the default), a check added in a later release is
  enabled automatically, as Invicti does.
- A policy narrows; it never widens. Destructive checks still need the destructive
  opt-in, out-of-band checks a reachable collaborator, browser checks the browser.

**Tasks**

- [x] 1.1 Check catalog: every engine check plus post-scan steps, with OWASP, all CWEs
      it can emit, risk, stage, kind, prerequisites, summary. Guardrail tests read the
      source so a check cannot under-declare its CWEs.
- [x] 1.2 Built-in policies generated from the catalog.
- [x] 1.3 Engine and post-scan steps run only the policy's checks.
- [x] 1.4 Custom policies: table, migration, repository, `/checks` and `/policies` API.
- [x] 1.5 Policy accepted on scans, saved targets, schedules, group scans, CLI, CI client.
- [x] 1.6 Report honesty: policy recorded on the result, coverage panel, compliance
      "not assessed" by policy, diff comparability by check set.
- [x] 1.7 UI: policy picker on New scan, schedules and targets; Policies page with a
      searchable tree, clone and edit.
- [x] 1.8 Docs: the profile section of the how-to.
- [x] 1.9 Verification: unit and API tests, a real focused scan against a recall target,
      full suite.

**What was built (2026-12-04)**

- `detection/catalog.py`: 90 entries (83 engine checks read off `build_default_engine`
  with every collaborator, plus 7 post-scan steps). Prerequisites are found by building
  the engine without each collaborator. Checks declare every CWE they emit
  (`also_cwes`, added to 10 checks).
- `api/policies.py`: 19 built-ins. General: Full scan (`deep`, 90), Light (41),
  Vulnerabilities only (64), Crawl only (0). Focused: Injection (20), Cross-site
  scripting (6), SQL injection (3), Access control (11), Authentication and session (14).
  Compliance, one per framework: PCI DSS 87, HIPAA 81, SOC 2 81, GDPR 81, ISO 27001 90,
  NIST 90, OWASP Top 10 90, OWASP API Top 10 66, ASVS 90, CWE Top 25 37.
- Custom policies: `scan_policies` table (migration `903fa1e5624f`), `GET /checks`,
  `GET|POST /policies`, `GET|PATCH|DELETE /policies/{id}`; built-ins read-only (409),
  names unique, unknown check ids 422, delete refused while a target or schedule uses it.
- The `profile` field carries the policy id on scans, targets, schedules, group scans
  (new), rerun; `policy` and `scan_policy` accepted; unknown ids are refused before any
  scope or authorization is recorded. CLI and CI client: `--scan-policy` (`--profile`
  kept; the CI client's `--policy` already meant the gate file).
- Runner: the policy is resolved at start (a deleted one fails the scan with a reason);
  the engine is built with the policy's checks; the start-of-scan certificate check,
  every post-scan step and the counting-session-id pass are skipped when left out.
- Reports: `result.policy` records id, name, checks and excluded; coverage warning for a
  narrower policy; compliance marks a control not assessed when the policy ran none of
  its checks and caveats a partly tested one; the diff compares recorded check sets; the
  HTML report and SARIF name the policy.
- UI: policy picker on New scan, Schedules and Group scans; policy names on Scans,
  Targets, Schedules and scan detail (with the left-out checks); new Scan policies page.
- Docs: how-to (Markdown, HTML, PDF) and the technical documentation's policy section.

**Decisions made while building**

- The CLI flag is `--scan-policy`, not `--policy`, because the CI client's `--policy`
  already names the gate file.
- The authenticated-coverage comparison is not a policy entry: it is a coverage note
  that says how much of the result depends on credentials, so it always runs.
- A full-policy scan is built with no filter at all, so it runs exactly the catalog it
  always did.
- Not built: a "High and critical" policy. Check classes declare one default severity,
  and several medium-class checks report High (exposed `.env`, `.git`), so a severity
  policy would silently drop them. It needs per-check "can rate" metadata first.

**Verification log**

- Unit and API: `tests/test_check_catalog.py` (8), `tests/test_scan_policies.py` (20, five
  of them whole scans against a mocked app), `tests/test_policy_reports.py` (7). The CWE
  guardrail was mutation-tested: removing one declaration fails it.
- Existing comparability and compliance suites: 54 passed.
- UI: type-check clean; screenshots of the Policies page (dark, light, 900 px), cloning,
  editing and New scan reviewed in the preview harness; no console errors.
- Real target, DVWA (recall login and exclusions, 80 pages), 2026-12-05, machine awake:

  | Policy | Time | Requests | Findings in its class vs the full scan |
  |---|---|---|---|
  | Full scan | 686 s | 4,931 | 6 XSS, 3 SQLi (39 findings in all) |
  | Cross-site scripting | 56 s | 132 | the same 6 XSS, nothing missing or extra |
  | SQL injection | 328 s | 2,736 | the same 3 SQLi, nothing missing or extra |

  A first SQLi run took 75 minutes. It was not the scanner: `pmset -g log` showed the
  laptop asleep over every silence in DVWA's access log; the rerun took 5.5 minutes.
- Found while proving it: coverage warnings named checks a focused policy never
  includes (destructive login checks, out-of-band, MFA and business-logic reminders).
  Each such warning now appears only when the policy includes the checks it names.

---

## 2. Per-target speed and time settings

- [x] A `speed` object (tests at once 1-8, browser pages at once 1-8, time limit in
      minutes, request budget) on scans, saved targets, schedules, group scans, rerun
      and target-scan overrides (merged field by field). Migration `5427bb7abd2c`.
- [x] Deployment values are the defaults and the ceilings (`GET /scan-limits`); the time
      limit cannot exceed the deployment's because the queue's job timeout is derived
      from it; the request budget may go to `DAST_SCAN_REQUEST_BUDGET_MAX`. Past a
      ceiling is a 422 before anything is authorized.
- [x] Concurrency is applied per run through context variables, so concurrent scans in
      one worker keep their own; the crawl gets a third of a scan's own time limit.
- [x] Live estimate instead of a static one: `eta_seconds` extrapolated from units done
      (after 5 % and 30 s), never past `deadline_at`, which is exact.
- [x] The result records what the scan ran with (`result.speed`).
- [x] CLI and CI client: `--concurrency`, `--browser-concurrency`, `--time-limit`,
      `--request-budget`. UI: "Speed and limits" on New scan (rate limit moved there),
      Schedules, Group scans; the scan page shows the estimate and the settings.
- [x] Docs: how-to section 7, sizing guide, technical documentation, `.env.example`.
- [x] Tests: `tests/test_scan_speed.py` (9, one a whole scan).

Decision: "Gentle / Normal / Fast" presets became plain numbers ("Tests at once" 1-8
with the server default shown), because a preset hides what it changes.

## 3. Retest-open-findings scan mode

- [x] `POST /scans/{id}/retest` (and "Retest open findings" on a scan's page) starts a real
      scan of only that scan's open findings: a policy of just their checks, their pages
      and inputs with no crawl, and the scan's target, settings, login and session
      keeping. Destructive checks need `allow_destructive` again. Column `retest_of`,
      migration `cdbb4cb0e909`.
- [x] Each finding id maps to the check that reports it: checks declare the other ids
      they emit (`also_emits`, 10 checks), guarded by a source-reading test like the
      CWEs; `entry_for_finding` in the catalog.
- [x] On completion: fixed where the finding's check ran, its page and input were tested
      and the scan finished; confirmed where it reproduced; otherwise not re-tested and
      the verdict is kept. Each outcome is in the finding's history. The scan's diff
      panel reads "Retest results" against the scan it retested.
- [x] The diff now judges a narrower scan finding by finding (was all-or-nothing): a
      finding whose check the policy left out, or whose check needs the destructive
      opt-in the scan lacked, is not re-tested; the rest can be fixed.
- [x] A retest is never the auto-baseline of a later scan; technologies and scheduled
      report emails prefer a host's newest full-catalog scan over a focused scan or a
      retest.

**Found and fixed on the way (the defect class, not just the case):** the existing
one-finding retest sent no credentials and re-inspected site, flow and post-scan
findings passively, so a finding behind a login, an exposed file or a TLS weakness came
back absent and was closed as fixed while still there. It now refuses those with the
reason and points to the scan retest. The ticket sync, which triggers it, inherits this.

Tests: `tests/test_retest_scan.py` (7, two whole scans: a fixed XSS is closed and a
still-missing header confirmed, the next full scan's baseline is the original; a
destructive finding without the opt-in is left alone). Docs: how-to and technical doc.

## 4. Attack settings inside a policy

- [x] A custom policy's `attack`: input locations to attack, max inputs per page,
      instances of each route, endpoints with header inputs (`detection/attack.py`).
      Every field left out is full coverage or the deployment default; built-in policies
      have none. Clones carry them; an explicit null clears them.
- [x] Applied per run through a context variable; the engine's input plan
      (`_plan_inputs`) replaces the old budget and counts each reason.
- [x] Reported: counts in the result, the keys of every left-out input (up to 5,000),
      and a coverage warning that names them. The diff treats a left-out input as not
      tested, so a finding on it is never called fixed.
- [x] UI: "Inputs to attack" in the policy editor; the summary line on every policy.
- [x] Payloads per technique (2026-12-05): an opt-in attack setting; each injection
      check (SQLi UNION/boolean/time, command separators, path traversal, open redirect,
      CRLF, RFI, template injection, the two out-of-band checks) tries only its first N
      payloads of each technique. Reported in the coverage notes; a scan that used it
      calls no injection finding fixed (`Retest.payload_limited`). Default: every
      payload. Measured on DVWA against the recall suite (14 hand-verified issues), each
      run from a freshly reset database:

      | Payloads per technique | Found | Requests | Time |
      |---|---|---|---|
      | all | 13 of 14 * | 4,858 | 15 min |
      | 3 | 12 of 14 (file inclusion and *) | 2,557 | 8 min |
      | 1 | 13 of 14 (file inclusion missed) | 1,614 | 6 min |

      The real cost of the limit is the file inclusion, whose working traversal is not
      among the first three. * The command injection those runs missed had nothing to do
      with the limit (one payload is enough, and the limit-1 run found it): see the next
      item.
- [x] Found while measuring: a probe that got **no answer** (time-out, dropped
      connection) was neither retried nor counted, so a check read it as "no proof". The
      full DVWA scan missed its OS command injection in 2 of 4 runs, both while the
      machine was under load (a test suite running alongside, scans 50% slower), and
      found it in 3 of 3 runs of the check alone and 4 of 4 full scans unloaded. The
      retry layer now sends an unanswered probe once more (never a scope refusal) and
      counts one still unanswered against its check; the coverage notes name them
      (`detection/retry.py`, `tests/test_throttle_retry.py`). The first version also
      re-sent probes that are slow by design: the time-based SQL injection probes that
      make DVWA's database sleep past the time-out, plus the out-of-band ones. Those are
      now marked `expecting_delay` and left alone. And only real network failures count
      as "no answer" (time-outs, refused or dropped connections): logging the rest showed
      600 per scan were the HTTP client refusing to *send* a header value, which led to
      the next item.
- [x] Found the same way, older than this branch: SQL-injection UNION payloads start with
      a space, and written into an empty header input (`Referer: " UNION SELECT …"`) the
      HTTP client refused to send them, 60 probes per DVWA page, silently. Header values
      are now trimmed of surrounding whitespace, which is all a server ever receives
      (RFC 9110), so those probes are sent.

Tests: `tests/test_attack_settings.py` (6, one a whole scan: XSS on a query input is not
attacked under a body-only policy, the input is recorded as left out, the warning names
it, and an earlier finding there is not called fixed).

## 5. Authentication

- [x] **Check sign-in before a scan** (`POST /sign-in-check`, button in the login box):
      signs in through the runner's own code path (extracted into `AppState._sign_in`,
      used by both), fetches the check page signed in and out, and says whether the
      scan can tell them apart, plus the sign-out signals it will watch. No scan is
      created; the attestation is required because it sends a login.
- [x] **One-time codes** (`scanner/http_engine/otp.py`, RFC 6238 vectors in the tests):
      `login.totp_secret` (base32 or `otpauth://`), optional code field name, digits,
      period, algorithm. HTTP form logins submit the code form after the password; browser
      logins fill the code field. Every re-login sends a fresh code. Stored encrypted,
      reported only as `has_totp`.
- [x] **Operator sign-out signals**: `signed_out_contains` (text or `/regex/`) and
      `signed_out_redirect`, read by the session keeper before its own signals. The
      sign-in check warns when the text also matches the signed-in page.
- [x] **Sign-in profiles** shared across targets (`api/routes_sign_in_profiles.py`,
      migration `be679d0e2803`): a name, host patterns (`*` alone refused) and one
      credential set, encrypted, never returned. Used only where picked: quick scan, sign-in
      check, group scan (must fit every address), saved target (stores the id, so a new
      password reaches every target). Never applied by URL match. A wrong host is refused
      before scope is touched or anything authorized; its login passes the same scope rule
      as a typed one. A second account still rides beside a profile. In use: not deletable.
- [x] UI: Sign-in profiles page (list with hosts, who it signs in as, used by; create,
      edit, replace secret, delete), "Sign in with" in New scan (greys out profiles not
      for the target's host) and Group scans (names the addresses it does not fit),
      profile chip on Targets.
- [x] Docs: how-to section and technical documentation.
- [x] **Personas** (2026-12-05): up to five other accounts, each with a label, a level
      (`lower` or `peer`) and a login or token (`scanner/personas.py`,
      `detection/identities.py`). The main account crawls and should be the most
      privileged; IDOR asks every persona for its objects (one finding per input naming
      each that read it), privilege escalation asks only `lower` ones for the pages the
      app links for the main account and not for them. Not a full pairwise matrix: that
      would mean crawling as every persona, so each persona's own objects are not
      tested against the others. The older second account is the persona "second
      identity", titles unchanged. A persona that cannot sign in is reported (coverage
      warning, `result.identities`, the scan page) instead of silently skipping the
      checks, which the single second account used to do.
- [x] UI: "Other accounts" card in New scan (label, level, login or token, add/remove),
      the summary rail, each account's sign-in result on the scan page.
- [x] Command line: `--persona LABEL:LEVEL:USER:PASSWORD` (on the main login page) and
      `--persona-token LABEL:LEVEL:TOKEN`, repeatable, for local and `--server` scans.
- [x] Check sign-in signs the other accounts in too and lists how each did, so a bad
      password shows before the scan.
- [x] Found on a Next.js + Auth.js SaaS app (2026-12-05): the browser login failed the owner's
      working sign-in as "asked for a one-time code (MFA)". The page the owner lands on
      has a dropdown whose options run together as "INSTAGRAMFACEBOOKLINKEDIN" next to a
      text field, and "MFA" sat inside it. The same unanchored words ("otp", "mfa", "2fa",
      "totp") were in five places: the browser login's outcome check and code-field
      tagger, the HTTP login's code-field finder, the form filler's never-fill list, and
      the OTP brute-force check ("footprint" holds "otp"). All now match whole tokens
      after camelCase is split, and a form control is never read as a field's label
      (`tests/test_otp_field_words.py`, 17, one in a real browser; the old script fails
      it). The 2026-11-17 note that this app's owner "has MFA" was the same misreading.
- [x] Found while building it (older than personas): "since last scan" could call an
      IDOR or privilege-escalation finding fixed when the later scan had no other
      account signed in, since the check ran and found nothing to compare. It now counts
      as re-tested only when the accounts that found it signed in again (any account
      for a finding from before personas; a lower one for privilege escalation).

Tests: `tests/test_personas.py` (19), `tests/test_sign_in.py` (14),
`tests/test_sign_in_profiles.py` (9: secret never
returned, host rules, quick scan, group scan checked before anything is recorded, saved
target follows a rotated password and blocks delete, login host authorized at use, sign-in
check uses the profile, second account beside a profile, a token profile saved without
authorizing and authorized at use).

Real target, DVWA, 2026-12-05: a profile saved through the API (DVWA's login with its CSRF
field, extra field and pre-login cookie), its sign-in check (signed in, signed-in and
signed-out views distinguishable, three sign-out signals), then a quick scan picking it
under the XSS policy, run the way the worker runs one (rehydrated by id). It signed in,
stayed signed in, crawled 31 pages in 58 s and reported the same 7 findings as the CLI
scan that typed the login directly (57 s): 5 high, 1 medium, 1 info. The runner refactor was checked against every
authentication scan test file (digest, OAuth, dynamic token, form e2e, token session,
static, cookie, header verification: all pass).

## 6. Scan time window

- [x] `window` on scans, saved targets, schedules and group scans: days, local opening and
      closing time (overnight allowed), IANA time zone, "carry on in the next window"
      (`scheduling/window.py`, migration `0a0cd16bb388`). Bad time zones, equal times
      and out-of-range days are a 422.
- [x] Outside the window a scan is `waiting` with its start time; the scheduler tick
      releases it; the runner re-checks at start; a waiting scan cancels at once.
- [x] Inside, the deadline, crawl and post-scan budgets end at the window's close; the
      stop reason says the window closed.
- [x] Resume: the engine records the inputs its active pass did not finish; a
      continuation scan tests just those on the pages already found (or the whole scan if
      the crawl was cut). Automatic for a window stop with "carry on"; "Continue" on any
      stopped scan (a time limit or budget stop too).
- [x] UI: window editor in New scan and Schedules, window on the brief and schedule
      rows, the waiting message on the scan page, Continue button, continuation label.
- [x] Docs: how-to and technical documentation.

Tests: `tests/test_scan_window.py` (8, one a whole scan its window closes on: it stops
with that reason and leaves a waiting continuation).

Note for CI: a pipeline scan with a closed window waits like any other scan, so the CI
client's own timeout decides how long the job waits.

## 7. Discovery workspace plus exposure score

- [x] Persisted discovered hosts (`discovered_hosts`, migration `039ec12a6819`): first and
      last seen, addresses, CNAME chain, sources, ignored or not.
- [x] Seeds and exclusions (settings), plus the domains of saved targets and scanned
      hosts by default; a background run per root with a timeout; certificate logs only
      while the existing related-hosts switch is on, DNS otherwise.
- [x] Rules-based exposure score with its reasons (`reports/exposure.py`): name signals,
      dangling CNAME to a takeover-prone service, private address, never or long ago
      scanned, open issues from scans the caller can see. Deterministic and passive.
- [x] Discovery page: settings, runs, ranked table with the reasons on click, Scan (opens
      New scan pre-filled, with its own attestation), Ignore and Restore, CSV.
- [x] Certificate organisation names (2026-12-05): with certificate logs on, the
      organisation names in the settings are searched for in crt.sh (certificates whose
      subject names the organisation), finding hosts under its other domains. Off with the
      switch: the name never leaves.
- [x] Reverse DNS (2026-12-05): the PTR names of every address found, DNS only, kept only
      under domains discovery already knows. No third-party reverse-IP service: it would
      be sent the organisation's addresses and mostly answers with strangers on shared
      hosting. Tests stub reverse DNS like the other lookups (no live DNS in the suite).
- [x] **Light request, authorized hosts only** (decided 2026-12-05: of keeping it
      passive, requesting only attested hosts, or bulk attestation, the middle one).
      A host already authorized for scanning, on a scheme its scope rules allow, gets one
      GET of its home page per run (`check_authorized`, on by default, switch on the
      page): through the scan scope gate and egress policy, HTTPS then HTTP, no redirects.
      Sign-in form +10, default server page +10, directory listing +15, versioned Server
      header +5, plain HTTP only +10; no answer is noted, not scored. Every other host is
      still sent nothing. Stored on the host (migration `5d1e0c7f3a92`), shown in a "Home
      page" column and the CSV.
- [x] Bulk authorization from the discovery list (2026-12-05): pick hosts, "Authorize
      for scanning" with who authorized it, the scheme and the confirmation. Each host goes
      through the same function as creating a target (`_scope_and_authorize`: scope rule,
      attestation, egress policy, ownership verification), reports its own outcome, and one
      refusal does not stop the rest. Only hosts on the discovery list are accepted.
      Newly authorized hosts get their home page fetched at once (setting permitting).
      "Group scan" hands the picked hosts to a new group scan. `POST /discovery/authorize`;
      tests in `tests/test_discovery_workspace.py` (12).

Tests: `tests/test_discovery_workspace.py` (10: an authorized and an unauthorized host
in one run, only the first is requested; the switch off sends nothing; HTTPS failing
falls back to HTTP where scope allows; what a page showed scores with its reasons).

## 8. Changed-pages incremental scan

- [x] (2026-12-05) "Scan changed pages" on a finished whole scan (`POST /scans/{id}/incremental`,
      `scans.incremental_of`, migration `7c4f2a9e1b38`). The whole site is crawled and
      passively and site-checked as usual; the active pass leaves out the inputs of pages
      whose input signature (the method, location and name of each input on the page) is
      the same as in the scan compared with. Left-out inputs are counted
      (`inputs_unchanged`) and recorded, so the diff never calls a finding there fixed.
- [x] Carried findings: the compared scan's open findings on unchanged pages are listed as
      carried, not re-tested, on the scan page and in the coverage notes.
- [x] Like a retest: compared with the scan it carries on, never a later scan's baseline,
      never a host's "newest full scan" (continuations were also missing from that rule;
      fixed in the same change).
- [x] Stated limit, in every such scan's coverage notes: code that changed behind the same
      inputs is not re-tested, so full scans still need to run.
- [x] Proof on a local app that changes between scans (v1: two reflected inputs; v2: a new
      page and a changed one): v1 full found 2; v2 changed-pages found the new page's and
      the changed page's, carried the third, called nothing fixed, 7 inputs attacked and
      17 requests; v2 full found the same 3 with 14 inputs and 26 requests.

Tests: `tests/test_incremental_scan.py` (3, one a whole baseline, changed-pages and later
scan sequence).

Personas on a real target, Juice Shop, 2026-12-05: an API scan (access-control policy) of
`GET /rest/basket/{id}` signed in as admin, with Juice Shop's user jim as a peer persona and
a deliberately broken lower persona. By hand jim's token reads admin's basket and an
anonymous request gets 401. The scan reported one IDOR finding on that endpoint naming jim,
and named the broken persona with its login's 401 in the coverage warnings.

Full suite on the commit snapshot (items 1-7 passive, 2026-12-05): 3,438 passed, 2 failed,
both a regression from the sign-in profile rework of /quickscan (token endpoints built
before being authorized; the same class also blocked saving a profile whose identity
provider was not yet authorized). Fixed, and the 18 files that touch those endpoints
re-run on the snapshot: 294 passed. Committed as 8085515 on branch
scan-policies-and-sign-in (not pushed).

Personas on a multi-role Next.js + Auth.js SaaS app (the user's own), 2026-12-05:
main sign-in owner (browser), member and reviewer as lower personas, access-control policy.
It found four NovaScan defects, all fixed:

1. The owner's working browser sign-in failed as "asked for a one-time code (MFA)":
   "MFA" inside a dropdown's run-together options (see item 5). Also explains the old note
   that this app's owner "has MFA".
2. Check sign-in said a check page "looks the same signed out" when it answered 404 to a
   signed-in visitor; it now names the status and suggests the page the login landed on.
3. A check page that redirects signed-in visitors (a dashboard to its default view) could
   not be told from the signed-out redirect to the login page, so the sign-in check warned
   and the logout check skipped; signed-in and signed-out views now compare where each is
   sent (`detection/signed_in.py`), and a replayed session still sent to the signed-in
   target counts as signed in, not out.
4. With the other accounts signed in, IDOR had no object reference to test (the ids are in
   page paths, /posts/<id>) and privilege escalation found no page hidden from them; both
   were silent, so "no findings" read as "tested". The checks now count what they tested
   (`result.access_tested`) and the coverage notes say when it was nothing, naming the
   id-bearing page paths.

By hand: member and reviewer are refused the owner's settings pages (no escalation). The
reviewer, assigned to one client, can read and is offered to comment on another client's
posts by URL; the app's own role table grants reviewers `post:read` agency-wide and scopes
only approval, so this is the app's design, not a scanner miss. Flagged to the user as a
product question.

**Object pages and teammates (2026-12-05, the next task after the above):**

- [x] A persona can be marked `shares_data` ("Less privilege, same team"; CLI level `team`):
      a teammate who may see the main account's data is never asked for its objects, only
      for the admin pages. A peer that shares data is refused (nothing to test). Without
      this, an agency member reading the team's posts would be a false IDOR finding.
- [x] IDOR tests crawled object pages: a path with exactly one identifier (number, UUID,
      cuid, ObjectId, ULID), up to 3 per template and 20 per scan, one finding per template.
      Absent ids keep the id's shape (a cuid stays a cuid) so the control is "no such
      object", not "malformed id".
- [x] Object text, not whole pages: what the main account's page shows that neither the
      absent-id page nor a sibling page in the same layout shows. The sibling was added
      after the first real run: the app's 404 page has no layout, so its banner and 14-item
      menu counted as "the object's text" (36 lines for a 3-line post), and an account
      shown the layout around a different post would have passed the 80% bar. With no
      sibling page, nothing is concluded. A test with a realistic layout fails the old rule
      (0.84 shown) and passes the new one (0.06).
- [x] Coverage notes: when every other account shares the data, IDOR says it asked
      nobody; paths with several ids are named as not tested.
- [x] UI: three choices per account (must not see its data / same team / another customer
      or tenant); docs.

Real run on the same app: owner main, member as same team (not asked), reviewer as "must
not see": one IDOR finding on a post page naming the reviewer, object text = the post's
caption and its "No comments yet." line, shown 100% to the reviewer, anonymous visitor
redirected to login. Accurate per the by-hand check; whether the reviewer may read it is
the app's policy question above.


## Verification before review (2026-12-06)

Precision suite (7 clean apps) and recall suite (DVWA 14, Juice Shop 7) on the PR #3 head.
Recall passed; precision failed on one app, and the fixes below came out of it.

- [x] **UNION SQL injection read an echo as the database** (older than these PRs; this run
      reached the form because it got further before its time limit). A stock CMS's
      expired-form page links back to the hidden "referer" field after URL sanitising,
      which drops quotes, pipes and spaces: `'dqa…'||'dqb…'` came back as the joined
      token. Medium finding on a clean app. A token now counts only if it surfaces more
      often than in a copy of the same payload with `SELECT` misspelt, which no database
      runs (`_beyond_echo`, `detection/checks/sqli.py`). Comparing counts keeps a real
      injection on a page that also echoes the input. On the live field: old code reports
      it (24 requests), new code does not (54).
- [x] **Replay could never confirm a UNION or CRLF finding.** Both saved the verification
      request but stored the detection probe's token/header as the replay proof, so a real
      finding always came back "did not reproduce" and was held at Medium. They now store
      `verification_proof` / `verification_header` (`detection/verify.py` reads them first).
      Every other proof-storing check was checked and already paired correctly.
- [x] **Out-of-band SQL injection, same class:** the Oracle payloads joined `'{base}/'` and
      `'{token}'`, which a page that strips punctuation before fetching a URL would join
      itself. The token now sits in `TRIM(…)`: letters a filter cannot strip stand between.
      PostgreSQL (`echo`) and OOB command injection (User-Agent nonce) were already safe.
- [x] **A probe queued behind a slow page lost its verdict.** DVWA's exec page pings its
      input; with the host's DNS slow, a hostname-like payload held PHP's session lock for
      16 s (limit 15), every probe behind it timed out, and the one resend had the same 15 s:
      the OS command injection was missed (27 probes lost). The resend of an unanswered
      probe now waits up to 60 s (`detection/retry.py`, executor passes `meta["timeout"]`).
      Measured with the container's DNS made to hang 16 s per lookup: old code missed command
      injection and file inclusion (99 of 102 resends lost); new code found both (34 of 73
      recovered) but reached the 30-minute limit at 28 of 58 inputs, which it reports. The
      target's work is the same either way; the old code finished sooner only by abandoning
      requests the server still processed. Coverage over speed: kept.

Tests: `tests/test_sqli_union_time.py` (stripping echo, injectable page that also echoes),
`tests/test_replay_proof_pairing.py` (UNION and CRLF replay), `tests/test_oob_xxe_graphql_cve.py`
(stripping fetchers, every OOB SQL payload through five sanitisers),
`tests/test_throttle_retry.py` (a one-request-at-a-time target, executor timeout). The new
tests fail on the old code.

Final run on the fixed tree: precision 7 of 7 pass (WordPress 45 inputs, no Medium+);
recall DVWA 14/14 (15 unanswered probes, all 15 answered on the longer resend, 58/58 inputs,
11 min) and Juice Shop 7/7; full suite 3514 passed, 2 skipped.


## Code review of PR #4 (2026-12-08)

PR #3 had merged into PR #2's branch after #2 reached `main`, so its commits never did;
PR #4 carries them to `main` with the verification fixes. An independent review of PR #4
reported 10 issues; each was checked against the code. 9 are fixed below; 1 is kept as is.

- [x] **A stopped scan made a poor "compare with".** The changed-pages scan took every page
      of the compared scan as tested, including pages its active pass never reached (it
      stopped, or ran out of time) and inputs its policy left out: neither scan attacked
      them. Now an unchanged page's input is skipped only if that scan attacked it; the rest
      go to the active pass like any input, and those attacked are counted
      (`inputs_unchanged_untested`) and named in the note. If that scan cannot say what it attacked
      (its lists overflowed, it was itself a changed-pages scan, it recorded no active
      pass), every page is attacked and the note says why (`AppState._unattacked`).
- [x] **A large site could see findings on unchanged pages called fixed.** Unchanged
      inputs went into the left-out key list, capped at 5,000, and the diff ignored the
      overflow flag. Unchanged pages are now recorded by page
      (`inputs_unchanged_pages`), a parameter finding there is never fixed, and past the
      cap no parameter finding is. A parameter finding on the site root no longer skips the
      input check through the host-wide shortcut.
- [x] **Destructive checks were carried over** into a changed-pages scan with no new
      opt-in, unlike a rerun or retest. Not carried now.
- [x] **A changed-pages scan could be compared with another one,** losing the first scan's
      carried findings. Refused (409); the button is hidden on such scans.
- [x] **A target that stopped answering cost every probe 75 s** (15 s + the 60 s resend).
      After 5 resends in a row that also go unanswered, probes are counted without a resend
      until the target answers again (`UNANSWERED_GIVE_UP_AFTER`); the note says how many.
- [x] **Out-of-band probes were not marked as expected to hang:** SSRF, remote file
      inclusion and XXE (and SQL injection's shorter confirming sleep). A target that hangs
      fetching the collaborator got each resent with 60 s and fetched twice. Marked; a test
      now holds every probe that carries the collaborator's address or a sleep to it.
- [x] **Under a payload limit, every active finding was held back,** including checks that
      ignore the limit (reflected XSS, IDOR), so those were never called fixed. Only checks
      flagged `payload_limited` are held back; a test matches the flag to the code.
- [x] **Home-page fetches after bulk authorization were cancelled at 60 s** while the
      answer said they were still going. They now carry on in the background; the UI says
      so.
- [x] **A resend refused by the rate limiter** went back to the check as the answer. It now
      goes through the 429/503 retry and its counts.
- [ ] **Kept: a timed-out POST is still resent once.** The reviewer noted a request that
      timed out may already have been processed, so a resend can submit a form twice. The
      resend repeats one probe the scan already chose to send, among hundreds per form; the
      case it exists for is a POST (DVWA's command-injection form, queued behind PHP's
      session lock), so limiting resends to GET would bring that miss back. Revisit if a
      real target shows harm.

Tests: `tests/test_incremental_scan.py` (stopped baseline, unattacked inputs, plan by page,
diff on unchanged pages and past the cap, API refusals, destructive opt-in),
`tests/test_throttle_retry.py` (target goes dark, intermittent answers, 429 on the resend,
note), `tests/test_expecting_delay_class.py` (every collaborator or sleep probe marked),
`tests/test_attack_settings.py` (payload-limit flag matches the code),
`tests/test_discovery_workspace.py` (fetches carry on). The stopped-baseline and
left-out-cap tests were run against the code before these fixes and fail there.

Full suite on the fixed tree: 3534 passed, 2 skipped. Recall and precision suites re-run on
the fixed tree (2026-12-08, fresh containers): recall DVWA 14/14 and Juice Shop 7/7; precision
7/7 apps with no finding at Medium or above. The resend breaker never tripped (0 probes not
resent in 9 scans); DVWA's 35 unanswered probes were all answered on the resend.

- [ ] Found by that run, not caused by these fixes: WordPress's active pass was cut by the
      30-minute limit at 10 of 169 inputs (also 10 and 13 on 2026-11-23 and 11-28). Its
      comment form answers 429 to a second comment within 15 seconds (core comment-flood
      check); the engine treats that as a host-wide rate limit, so each comment payload
      costs a ~16 s back-off plus a resend, and the serial active pass spent 16 minutes on
      that one input. An endpoint's own throttle should not stall the rest of the host.
