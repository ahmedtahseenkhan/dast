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

## Still open (in order)

1. RC2 remainder: digit-based template/code-evaluation oracles (per-run nonce);
   reflection checks that confirm in the wrong context; css-injection; API-auth check
   on SPA shells; OOB sink disambiguation.
2. Login-burst checks read throttle phrases on any status, so a login page whose
   bundle contains "try again later" makes them stand down (safe, but a false
   negative). Compare against the first response instead.
3. Phase 2 — finding model: kind (vulnerability / hardening / note), provenance,
   per-branch CVSS with a registry-wide consistency test, site-level aggregation.
4. Phase 3–5 — remaining oracle fixes, report statements and mappings, scan execution
   (pass order under a deadline, coverage comparability, attestation snapshot).
