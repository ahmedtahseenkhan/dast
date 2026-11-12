# Audit: login, session and identity checks

Scope: detection/checks/ jwt_flaws, jwt_active, session_hygiene, session_token_quality,
identity_flows, password_reset, user_enumeration, weak_lockout, otp_bruteforce,
default_credentials, _login_probe, rate_limit; plus the api/state.py producers of
`session-fixation` and `logout-not-invalidated`. Read-only. Line numbers are against the
working tree on 2026-11-12.

Verdict tally (20 finding ids): 7 SOUND · 10 FP-PRONE · 1 OVER-CLAIMS · 2 WRONG.

## Shared facts

- `finding_for_input` / `Finding.__post_init__` set `verified=True` iff a proving
  transaction is attached, unless the check passes `verified` itself
  (detection/engine.py:113-140, base.py:99-141).
- Destructive gating (orchestrator.py:546-553) covers default-credentials, weak-lockout,
  missing-rate-limiting, otp-no-rate-limit, registration-weaknesses, weak-password-policy,
  password-reset-abuse. **UserEnumerationCheck and SessionTokenQualityCheck are in the
  always-on site list (534, 544)**, and user-enumeration sends real wrong-password logins.
  *(Verified directly.)*
- `_scored` (orchestrator.py:379-395) stamps the class CVSS on any finding whose own cvss
  is None, regardless of the severity branch the check chose.
- The engine backs off on 429/503/Retry-After (engine.py:392-412) but **hands the
  throttle/block page to the check as an ordinary transaction**. The only C1 guard is
  `record.waf_challenge` (api/state.py:3239), set only when the crawl's seed was a
  challenge page.
- reverify (detection/verify.py:132) only replays HIGH/CRITICAL marker findings that carry
  a transaction; most findings here are MEDIUM/LOW or transaction-less.

## Per finding id

| id | file:line | severity · CVSS | positive condition (short) | verdict | main defect |
|---|---|---|---|---|---|
| jwt-weakness (5 variants) | jwt_flaws.py:111 | alg-none / weak-secret HIGH, jku/x5u & kid MEDIUM, no-exp LOW · AUTH_BYPASS stamped on all | token decoded from req/resp/body | OVER-CLAIMS | LOW "no exp" variant scored C:H/I:H/A:H 9.8; tokens harvested from any body text (third-party / docs tokens attributed to the app) |
| jwt-signature-not-verified | jwt_active.py:109 | CRITICAL · AUTH_BYPASS | forged token gets the valid-token response shape after an oracle check | SOUND | the one replay-proven claim in scope |
| persistent-session-cookie | session_hygiene.py:73 | LOW · WEAK_HARDENING | session-named cookie has Max-Age/Expires | SOUND | — |
| sensitive-response-cacheable | session_hygiene.py:105 | LOW · INFO_DISCLOSURE | session Set-Cookie + no no-store/private | SOUND | detail text claims "read back after logout", not demonstrated |
| session-token-entropy | session_token_quality.py:133 | HIGH if proven else MEDIUM | same cookie value seen on independent GETs → "reused" (verified) | FP-PRONE | an app that re-sends one cookie, or a sticky edge cookie, is reported HIGH verified "non-unique session id"; no fresh-session isolation |
| session-token-expiry | session_token_quality.py:221 | LOW | Max-Age ≥ 1 day or JWT without exp | SOUND | honestly unverified |
| registration-weaknesses | identity_flows.py:294 | MEDIUM · CREDENTIAL_ATTACK_ENABLER | `_looks_registered`: 2xx without password field and no error word, or a redirect | FP-PRONE | SPA 200 shells and redirects to a challenge page read as "account created"; creates real accounts (gated) |
| weak-password-policy | identity_flows.py:366 | MEDIUM | same `_looks_registered` for 3 weak passwords | FP-PRONE | as above; creates up to 3 accounts (gated) |
| password-reset-enumeration | password_reset.py:278 | MEDIUM · INFO_DISCLOSURE | stable baseline, admin@host response differs | FP-PRONE | admin@host is the 3rd sequential probe: a per-IP limit tripping there fakes enumeration; **verified=True with no transaction** |
| password-reset-host-header | password_reset.py:328 | MEDIUM · AUTH_BYPASS 9.8 | <400 and forged host reflected | SOUND | correctly "Potential", but scored 9.8 |
| password-reset-rate-limit | password_reset.py:383 | MEDIUM | 6 requests, none throttled, all similar | SOUND | misses 423/CDN-block as throttle (safe direction) |
| password-reset-timing | password_reset.py:437 | MEDIUM | 4+4 samples, ≥120 ms median gap, non-overlap | **WRONG** | cohorts sampled sequentially; the engine's own backoff ramps latency monotonically, which satisfies "non-overlapping"; emitted **verified=True** with no transaction |
| password-reset-token-quality | password_reset.py:511 | HIGH if proven else MEDIUM | token regex in body/Location; reused/sequential → verified | FP-PRONE | `_RESET_TOKEN_RE` matches `token=`/`code=`/`t=` anywhere (CSRF, analytics, cache-busters) |
| user-enumeration | user_enumeration.py:103 | MEDIUM · INFO_DISCLOSURE | stable baseline, a later candidate differs | FP-PRONE | **un-gated**, real wrong-password logins on every deep scan; later candidates hit by per-IP limits/lockout look like "account exists"; **verified=True with no transaction** |
| weak-lockout | weak_lockout.py:89 | MEDIUM | 6 wrong logins, none a "lockout", all similar | FP-PRONE | `_is_lockout` misses HTTP 423; an already-locked account (uniform 423s) is reported as "no lockout"; locks `admin` (gated) |
| otp-no-rate-limit | otp_bruteforce.py:84 | HIGH · AUTH_BYPASS 9.8 | 10 wrong codes, none throttled | FP-PRONE | `_OTP_FIELD` matches `token`/`code`/`pin` (CSRF or promo fields); 423/CDN blocks not treated as throttling |
| default-credentials | default_credentials.py:101 | CRITICAL · AUTH_BYPASS | response lacks a password field while the failed baseline had one | **WRONG** | a 423/429/Cloudflare lockout page has no password field → **CRITICAL "default credentials accepted", verified**. NexusLine locks after 5 failures; the check sends 12. *(Verified directly, default_credentials.py:85-99.)* |
| missing-rate-limiting | rate_limit.py:55 | LOW | 15 GETs, none throttled, all <400 | SOUND | — |
| session-fixation | api/state.py:2454 | MEDIUM · AUTH_BYPASS | a pre-login cookie value unchanged after login | FP-PRONE | `_SESSION_COOKIE_NAMES` substring-matches `auth`/`token`/`sess`/`sid` (CSRF, next-auth, CDN cookies); performs a real login, un-gated |
| logout-not-invalidated | api/state.py:2372 | MEDIUM · BROKEN_ACCESS_CONTROL | still "authenticated" after logout + replay | FP-PRONE | `_looks_authenticated` falls back to "no password field" — always true on an SPA shell; logout is guessed from 10 paths and may never have happened; un-gated real login |

## Ranked problems in scope

1. default-credentials: CRITICAL verified from a lockout/throttle/challenge page.
2. password-reset-timing: verified timing claim produced by the scanner's own backoff gradient.
3. user-enumeration: un-gated wrong-password logins; throttle/lockout read as enumeration; verified with nothing to replay.
4. password-reset-enumeration: same ordering-triggered throttle defect.
5. session-token-entropy "reused" branch: HIGH verified without independent sessions.
6. password-reset-token-quality: greedy token regex.
7. logout-not-invalidated: SPA-blind auth-state inference + guessed logout.
8. weak-lockout: 423 not recognised; locked account reported as "no lockout".
9. jwt-weakness no-exp: LOW scored as full auth bypass.
10. session-fixation: over-broad session-cookie name match.

## Shared-helper defects

- **Throttle / lockout / CDN responses are read as application behaviour.** No helper
  tags a transaction as throttled or challenged, so every burst or before/after check
  (user-enum, reset-enum, reset-timing, reset-rate-limit, weak-lockout, otp,
  default-credentials) can mistake throttling for an app signal.
- **Authentication state is inferred from "absence of `<input type=password>`"**
  (_login_probe.py:49-54, state.py:246-255, identity_flows.py:242-263). SPA-blind and
  lockout-blind; root cause of default-credentials, logout and registration FPs.
- **`verified=True` with no proving transaction** (user-enumeration, reset-enumeration,
  reset-timing). "Verified" means "the check decided", and reverify can never re-test them.
- **`_SESSION_COOKIE_NAMES` substring matching** (state.py:202-206).

## Checks that lock accounts or change server state

| check | what it sends | gating |
|---|---|---|
| user-enumeration | 1 wrong-password login each to admin, administrator, test, root, user | **always on** |
| session-fixation | a real login on a fresh engine | **always on** (active, non-WAF scans) |
| logout-not-invalidated | a real login + GETs to up to 10 guessed logout paths | **always on** (form logins with verify_url) |
| weak-lockout | 6 consecutive wrong passwords to `admin` | allow_destructive |
| default-credentials | 12 logins with common pairs | allow_destructive |
| otp-no-rate-limit | 10 wrong codes | allow_destructive |
| registration-weaknesses / weak-password-policy | create 1 / up to 3 real accounts | allow_destructive |
| password-reset-abuse (5 ids) | ~20 reset submissions incl. admin@host and a forged Host; can email real users | allow_destructive |
| missing-rate-limiting | 15 GETs | allow_destructive |
| jwt-signature-not-verified | replays forged tokens (no writes) | always on |

Note on the NexusLine scan that failed with "Invalid credentials" (6dafa78a, 20:07 UTC):
NexusLine answers a locked account with 423 "Account locked", not "Invalid credentials",
and those scans ran with destructive checks off and never targeted the scan account's
username. So that failure was a genuinely wrong password for that run, not a lockout the
scanner caused.
