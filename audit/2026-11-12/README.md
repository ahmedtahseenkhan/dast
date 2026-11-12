# NovaScan accuracy audit — 2026-11-12

**Why this exists.** NexusLine's owner re-tested a NovaScan report of `app.nexusline.io`
finding by finding. Every raw observation held up, but most of what the report *claimed*
about them did not, and two scans with identical settings returned 82 and 10 findings.
This audit asks the general question: how much of NovaScan behaves that way?

**Method.** Six read-only audits ran in parallel over the whole codebase, each with the
same defect classes and output format: injection checks, access-control/API checks,
login/session checks, config/passive/recon checks, the report layer, and scan
reproducibility. Several auditors reproduced defects with in-process simulations against
the real check classes; no traffic was sent to any target, and nothing in the repo was
changed by the audit. Severity calibration was done centrally from the check registry.
Claims marked **(verified)** below were re-checked directly against the code before this
summary was written; the rest carry file:line references in the detail files and should
be re-confirmed as each is fixed.

## The answer

Not everything is wrong — but far more than the five examples in the NexusLine review.

| layer | audited | sound | defective |
|---|---|---|---|
| Detection logic, per finding type | 125 | **47** | **78**: 15 wrong · 45 false-positive under common conditions (CDN, SPA, throttling) · 16 over-claim · 2 misclassified |
| Severity / CVSS (registered checks) | 81 | 35 | **46** where the CVSS disagrees with the check's own severity |
| Report statements, numbers, mappings | whole report layer | — | **44** defective claims + ~45 wrong mapping rows |
| Scan execution | whole pipeline | — | **24** sources of run-to-run variance or silent coverage loss |

Earlier in this session I said detection was correct and only the claims about it were
wrong. **That was too optimistic**: detection has real defects too. The good news is
that the defects are not 78 independent bugs. They come from about eleven shared root
causes, and most can be fixed once in shared code.

Sound and worth keeping as-is: command injection (nonce-wrapped), the OOB callback
mechanics, jwt-signature-not-verified (replay-proven), IDOR/BOLA detection logic (real
negative control), directory listing, phpinfo, websocket cleartext, mobile manifest
checks, and others listed per file.

## What actually happened on NexusLine

1. The malformed-input check sent a **20,000-character** query value. nginx refused the
   URL; Cloudflare returned its own **520** page with `Retry-After: 60`. **(verified)**
2. The engine treats **any** response carrying `Retry-After` as rate limiting
   (engine.py:393) and paused 60 s before the next request, twice per input: **54 pauses,
   ~54 of the 60 test minutes asleep**. **(verified)**
3. So only 27 of 153 inputs were tested, the time limit hit, and the **site-wide and flow
   checks never ran** (pass order is passive → active → flow → site; a stop skips the rest).
4. The 27 Cloudflare 520s were reported as application errors (27 false positives), and
   two site-wide headers were reported once per page (**52 of the 82 findings**).
5. The report told you "the target rate-limited the scanner 54 times (429/503)". The
   target never rate-limited anything; the scanner throttled itself.
6. The later scans logged in fine but read the dashboard while it still said "Loading…"
   (fixed 400 ms wait vs. two API round-trips), found no links, tested 2 pages, and
   reported "completed" with no warning. They *did* run the site checks, which is why they
   show three issue types the long scan lacks.

Net: across all runs, the real issues on NexusLine are TLS 1.0/1.1 at **Cloudflare's
edge**, CSP `unsafe-inline` (one site-wide finding), and DMARC `p=none`, plus security.txt
as a note. That matches the owner's own analysis. Nothing about the application itself
was established either way, because no run tested it properly.

## Root causes (fix once, in shared code)

| # | root cause | example instances | fix once at |
|---|---|---|---|
| RC1 | **No "who answered?" layer.** Throttle pages, CDN error pages, WAF blocks and challenge pages reach checks as ordinary app responses; `Retry-After` on any status pauses the scan. | malformed-input, api-server-error, SQLi/NoSQL/XPath/LDAP boolean oracles, user-enumeration, reset-enumeration, default-credentials **(verified)**, weak-lockout, OTP, admin-path WAF 403, security.txt, CORS, HTTP methods (~20 ids + engine) | executor/engine: classify every response once; checks gate on it |
| RC2 | **No catch-all / soft-404 / SPA-shell baseline**, and login state is inferred from "no password field on the page". | sensitive-file-exposure HIGH on SPA HTML **(verified)**, file-upload "code execution" from a 404 echo **(verified)**, SSTI/code-injection digits in JS chunk names, authorization-bypass, api-auth-not-enforced **(verified)**, vertical-privilege, logout, registration (~16 ids) | per-host baseline computed once, passed to checks |
| RC3 | **Oracle design flaws**: unwrapped digit oracles, differentials without a stable baseline, `SequenceMatcher` autojunk, timing cohorts sampled in sequence, `elapsed_ms` including the scanner's own sleeps, context-blind reflection, greedy regexes, CSP parsed without nonce/strict-dynamic semantics. | ~25 ids | per check, each with a regression test |
| RC4 | **"Verified" and "proof" mean different things per check.** `verified=True` with no replayable transaction; report wording ("confirmed", "out-of-band", "Expected: HTTP 520") not derived from how the finding was proved. | idor, user-enum, reset-timing, stored-xss, all passive checks; report R5, R23–R25 | finding model: an explicit provenance field |
| RC5 | **CVSS is a class template**, stamped regardless of the branch that fired. 46/81 disagree with severity; notes get 5.3; the same flaw is rated differently by route. | see severity-calibration.md | per-branch vectors + a registry-wide consistency test |
| RC6 | **Notes carry vulnerability weight, and mappings are wrong.** Compliance marks a gap for any mapped finding at any severity **(verified)**; CWE-284/269 map to nothing, so access-control bypasses show "A01: No issues observed" **(verified)**; MITRE chosen by substring. | auth-coverage note, security.txt, X-XSS; R15–R17, R27–R29 | `kind` field (vulnerability / hardening / note); corrected tables |
| RC7 | **Aggregation and dedup.** Site-wide conditions emitted once per page; the dedup key drops distinct findings (a PHP CRITICAL hidden behind an Apache finding); totals mix instances and groups. | 52/82 on NexusLine; R1, R2, R40 | site-level finding key; dedup key with component/secret type |
| RC8 | **Intermediaries are attributed to the app.** TLS, banners, smuggling and cache checks measure the CDN edge; global bucket names; DNS failure read as "record missing". | tls-configuration, smuggling, server-version, cloud buckets, email-* | an "observed at" field using the stack detector |
| RC9 | **Scan execution is non-deterministic and loses coverage silently.** Render timing, pass order under a deadline, first-N caps in event order, timeouts that discard findings, DOM checks run without the session, no WAF detection in browser mode. | 24 sources in scan-reproducibility.md | scheduler + crawler |
| RC10 | **Report integrity on partial runs.** "Fixed" for things not re-tested; stopped/failed scans read "Clean"; the authorization attestation is read at render time, so it can post-date the test (20:50 grant on a 17:19 scan); triage ignored by totals, compliance and SARIF. | R13, R18, R32–R36 | snapshot at scan start; comparability check vs baseline |
| RC11 | **Safety.** Probes that can harm the target or its users. | see below | — |

## Safety issues — fix first, regardless of the rest

- **Cache poisoning** sends a constant marker in an unkeyed header to the real URL with no
  cache-buster, on every scan. On a genuinely vulnerable site this can get the marker
  cached and served to real users. **(verified)**
- **User enumeration** sends real wrong-password logins to admin/administrator/test/root/
  user on every deep scan; it is not behind the destructive-checks switch. **(verified)**
- **Session fixation** and **logout invalidation** perform real logins (and hit up to 10
  guessed logout URLs) on every authenticated scan, also ungated.
- **Default credentials / lockout / OTP bursts** keep sending after the target has
  started answering 423/429, and default-credentials then reports the lockout page as a
  Critical "logged in". **(verified)**

## Status of the patches made earlier today (uncommitted, untested)

| patch | verdict |
|---|---|
| Crawler waits for network idle instead of 400 ms | keep; not sufficient — needs a content-stability check (link count stable, no "Loading") |
| Warning for a signed-in crawl with no links | keep; misses token-auth scans, stray links, 3-page shells, partial collapse |
| "Out-of-band" wording only for real OOB findings | keep the fix; the replacement wording keyed on `location` is wrong in places (R24) → replace with provenance |
| "Dominant category" by count | **wrong units** (R2) → redo |
| Diff: trailing slash, "not re-tested" on stopped scans | partial (R33, R35) → extend to a coverage comparability test |
| Malformed-input: 4 KB cap, CDN 5xx ignored | instance-level; bare 503 and other vendors still pass → replace with the RC1 classifier |
| TLS 1.0/1.1 → Medium, edge-aware remediation and fix snippets | keep; title/target/evidence still attribute the edge's TLS to the app (RC8) |
| Description grammar | keep; "confirmed" still printed for everything (R23) |

## Proposed fix order

0. **Safety** (small): cache-buster; gate user-enumeration; stop bursts at the first
   lockout/throttle; document or gate the real-login probes.
1. **Response classification (RC1, RC2):** one classifier on every transaction (app ·
   throttled · edge-error · challenge · catch-all) with per-host baselines; honour
   `Retry-After` only on 429/503; retry a throttled probe once, then mark it lost; every
   check's positive gate requires an app response. This alone addresses ~35 finding types.
2. **Finding model (RC4–RC7):** `kind`, `provenance`, `observed_at`; verified only with
   replayable proof; per-branch CVSS with a test that severity and CVSS agree across the
   registry; site-level aggregation; corrected dedup key.
3. **Oracles (RC3, RC8):** the ~25 individual fixes, each with a regression test built
   from the auditors' simulations.
4. **Reports (RC6, RC10):** rewrite every R-row against the new model; corrected
   MITRE/STRIDE/compliance tables; compliance computed once with a kind/severity floor;
   authorization snapshot at scan start; honest partial/failed wording; triage respected.
5. **Scan execution (RC9):** site/flow passes get reserved budget; canonical ordering;
   timeouts that keep partial findings; coverage comparability against the previous scan;
   WAF detection and session reuse in browser mode.
6. **Proof:** a NexusLine-like fixture SPA (slow "Loading…" shell, 520 on long URLs, a
   rate limiter) run repeatedly to assert identical finding sets; the full test suite; then
   DVWA and Juice Shop (known ground truth) and — with your go-ahead — NexusLine, each
   twice, comparing finding sets.

## Files

| file | contents |
|---|---|
| checks-injection.md | 27 finding types: SQLi family, XSS family, command/code injection, SSTI, traversal, upload, SSRF/OOB, XXE, deserialization, malformed input |
| checks-access-control-api.md | 23 types: authorization, IDOR, BOPLA, mass assignment, API auth/read-only/pagination/versions/docs/errors, GraphQL, business logic, LLM, CSRF |
| checks-auth-session.md | 20 types: JWT, session, registration, password reset, enumeration, lockout, OTP, default credentials, fixation, logout — plus every check that can lock accounts |
| checks-config-passive-recon.md | 55 blocks: headers, CSP, CORS, host, methods, TLS, server config, sensitive files, discovery, info disclosure, components, client side, SRI, takeover, cache poisoning, email, cloud, recon, mobile |
| report-claims.md | R1–R44 and the mapping tables |
| scan-reproducibility.md | V1–V24, why the long scan ran 61 minutes, a reproducibility test design |
| severity-calibration.md | the registry table (generated) and proposed calibration |
| catalog.py | regenerates the registry table: `.venv/bin/python audit/2026-11-12/catalog.py` |

This folder is outside `tools/package_client.sh`'s allowlist, so it never ships in a client
bundle.
